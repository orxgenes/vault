& {
# LinkGuard 3 | Interactive Windows PowerShell 5.1
# The confirmation timer runs in this window. Keep it open until confirmed.
$ErrorActionPreference='Stop'
$historyPath='SOFTWARE\LinkGuard3\History'
$lockPath='SOFTWARE\LinkGuard3\Protected'
$presetPath='Software\LinkGuard3\Presets'
$marker='LinkGuard 3 / local block / '
$machine=[Environment]::MachineName
$profileNames=@('Domain','Private','Public','All')
$profileIds=@(1,2,4,2147483647)
$lgSession=@{warningText='';history=@();lockedIds=@();rows=@();skipped=0}
$changeFields='Direction','Protocol','Port','Profiles','Address'
# Portable profiles hold final block definitions only, never executable actions.
$portablePath='Software\LinkGuard3\PortableProfiles'
$lgSession.recording=''
$lgSession.touched=@{}
function Assert-PortableName($name){
    if($name -isnot [string] -or $name -notmatch '^[\p{L}\p{N}][\p{L}\p{N} _.-]{0,59}\z'){
        throw 'Usa hasta 60 letras, números, espacios, guiones o puntos. Empieza por una letra o un número.'
    }
}
function Get-RuleSignature($e){
    @($e.Direction,$e.Protocol,$e.Port,$e.Profiles,$e.Address) -join '|'
}
function Assert-Fields($value,[string[]]$expected){
    if($value -isnot [pscustomobject]){throw 'Se esperaba un objeto JSON.'}
    $actual=@($value.PSObject.Properties.Name)
    if($actual.Count -ne $expected.Count){throw 'Campos de perfil incorrectos.'}
    foreach($key in $expected){if($key -cnotin $actual){throw "Falta el campo $key."}}
}
function Assert-Portable($doc){
    Assert-Fields $doc @('Format','Name','Rules')
    Assert-PortableName $doc.Name
    if($doc.Format -isnot [string] -or $doc.Format -cne 'LinkGuard.Blocks.1' -or
       $doc.Rules -isnot [array] -or $doc.Rules.Count -gt 500){
        throw 'Formato de perfil no válido o más de 500 reglas.'
    }
    $seen=@{}
    foreach($r in $doc.Rules){
        Assert-Fields $r @('Source','Direction','Protocol','Port','Profiles','Address','Enabled')
        if($r.Source -isnot [string] -or [string]::IsNullOrWhiteSpace($r.Source) -or
           $r.Source.Length -gt 256 -or $r.Source -match '[\p{Cc}\p{Cf}]' -or
           $r.Enabled -isnot [bool] -or $r.Address -isnot [string]){
            throw 'Adaptador, estado o dirección no válidos.'
        }
        foreach($field in 'Direction','Protocol','Port','Profiles'){
            if($r.$field -isnot [int] -and $r.$field -isnot [long]){throw "Número inválido en $field."}
        }
        if($r.Direction -notin 1,2 -or $r.Protocol -notin 6,17 -or $r.Port -lt 1 -or $r.Port -gt 65535 -or
           $r.Profiles -notin $profileIds){throw 'Revisa dirección, protocolo, puerto y perfil de red.'}
        if($r.Address -ne '*' -and ($r.Address.Contains('%') -or
            [Net.IPAddress]::Parse($r.Address).ToString() -ne $r.Address)){throw 'Dirección IP no válida.'}
        $sig=$r.Source+'|'+(Get-RuleSignature $r)
        if($seen.ContainsKey($sig)){throw "Regla duplicada en $($r.Source)."}
        $seen[$sig]=$true
    }
}
function New-Portable($name,$items){
    $rows=foreach($e in $items){
        if($e.After -lt 0){continue}
        [pscustomobject][ordered]@{
            Source=[string]$e.Alias;Direction=[int]$e.Direction;Protocol=[int]$e.Protocol
            Port=[int]$e.Port;Profiles=[int]$e.Profiles;Address=[string]$e.Address;Enabled=($e.After -eq 1)
        }
    }
    $doc=[pscustomobject]@{Format='LinkGuard.Blocks.1';Name=$name;Rules=@($rows)}
    if($null -eq $rows){$doc.Rules=@()}
    Assert-Portable $doc
    $doc
}
function Get-PortableNames{
    $k=[Microsoft.Win32.Registry]::CurrentUser.OpenSubKey($portablePath)
    if($k){try{$k.GetValueNames() | Sort-Object}finally{$k.Dispose()}}
}
function Read-Portable($name){
    Assert-PortableName $name
    $k=[Microsoft.Win32.Registry]::CurrentUser.OpenSubKey($portablePath)
    if(!$k){throw 'Guarda o importa un perfil primero.'}
    try{
        $raw=$k.GetValue($name)
        if(!$raw){throw 'Selecciona un perfil guardado.'}
        $doc=ConvertFrom-Json -InputObject $raw
        Assert-Portable $doc
        if($doc.Name -ne $name){throw 'Nombre de perfil inconsistente.'}
        $doc
    }finally{$k.Dispose()}
}
function Save-Portable($doc){
    Assert-Portable $doc
    $data=ConvertTo-Json -InputObject $doc -Depth 5 -Compress
    $k=[Microsoft.Win32.Registry]::CurrentUser.CreateSubKey($portablePath)
    try{$k.SetValue($doc.Name,$data);$k.Flush()}finally{$k.Dispose()}
}
function Save-Recording($changedKey){
    if(!$lgSession.recording){return}
    if($changedKey){$lgSession.touched[$changedKey]=$true}
    $latest=@{}
    foreach($h in @(Read-History)){
        if($h.Confirmed -and $lgSession.touched.ContainsKey($h.Key)){$latest[$h.Key]=$h}
    }
    $doc=New-Portable $lgSession.recording @($latest.Values | Sort-Object Key)
    Save-Portable $doc
}
function Update-Recording($key){
    if(!$lgSession.recording){return}
    try{Save-Recording $key}
    catch{$lgSession.warningText="El cambio local se realizó, pero el perfil no se actualizó: $_"}
}
function Get-PortablePlan($doc,$mapping,$live,$locks){
    Assert-Portable $doc
    $used=@{}
    foreach($sourceName in @($doc.Rules | ForEach-Object {$_.Source} | Sort-Object -Unique)){
        $nic=$mapping[$sourceName]
        if(!$nic -or !$nic.Id){throw "Asigna un adaptador de destino para $sourceName."}
        if($used.ContainsKey($nic.Id)){throw 'Selecciona adaptadores de destino distintos.'}
        $used[$nic.Id]=$true
    }
    foreach($r in $doc.Rules){
        $nic=$mapping[$r.Source]
        $e=New-Entry
        $e.Key='LinkGuard3-'+[guid]::NewGuid().ToString('N')
        $e.Alias=$nic.Name;$e.AdapterId=$nic.Id
        foreach($f in $changeFields){$e.$f=$r.$f}
        $e.After=[int]$r.Enabled
        Assert-Rule $e
        $sig=Get-RuleSignature $e
        $existing=@($live | Where-Object {$_.AdapterId -eq $nic.Id -and (Get-RuleSignature $_) -eq $sig})
        $proposal=$null
        if($existing.Count -gt 1){throw "Hay reglas locales duplicadas para $(Format-Rule $e)."}
        if($existing.Count -eq 1){
            if($existing[0].Alias -cne $nic.Name){throw 'El adaptador cambió de nombre. Actualiza la lista.'}
            if($existing[0].After -ne $e.After){
                $proposal=New-Revision $existing[0] $null $e.After
            }
        }else{$proposal=$e}
        $action='Ya coincide'
        if($proposal){
            if($e.After -eq 1 -and $nic.Id -in $locks){$action='Bloqueado por el seguro';$proposal=$null}
            elseif($proposal.Before -eq -1){$action=if($proposal.After){'Crear activa'}else{'Crear pausada'}}
            else{$action=if($proposal.After){'Reanudar'}else{'Pausar'}}
        }
        [pscustomobject]@{Source=$r.Source;Action=$action;Rule=$e;Change=$proposal}
    }
}


function New-Entry {
    [pscustomobject][ordered]@{
        Token='';Key='';AdapterId='';Alias='';Address='*';Seal=''
        Direction=1;Protocol=6;Port=443;Profiles=1;Before=-1;After=1
        Confirmed=$false;Deadline=0L;Prior=$null
    }
}
function Copy-Entry($entry) {
    $copy=New-Entry
    foreach($name in $copy.PSObject.Properties.Name) {
        if($name -ne 'Prior'){$copy.$name=$entry.$name}
    }
    return $copy
}
function Write-EntryNode($node,$entry) {
    foreach($name in (New-Entry).PSObject.Properties.Name) {
        if($null -eq $entry.$name){continue}
        $child=$node.OwnerDocument.CreateElement($name)
        if($name -eq 'Prior'){Write-EntryNode $child $entry.Prior}
        elseif($name -eq 'Confirmed'){$child.InnerText=[Xml.XmlConvert]::ToString([bool]$entry.Confirmed)}
        else{$child.InnerText=[string]$entry.$name}
        [void]$node.AppendChild($child)
    }
}
function ConvertTo-EntryXml($entry) {
    $doc=[xml]'<Edit/>'
    Write-EntryNode $doc.DocumentElement $entry
    $doc.OuterXml
}
function Read-EntryNode($node) {
    $entry=New-Entry
    foreach($child in $node.ChildNodes) {
        $name=$child.LocalName
        switch($name){
            'Prior' {$entry.Prior=Read-EntryNode $child}
            'Confirmed' {$entry.Confirmed=[Xml.XmlConvert]::ToBoolean($child.InnerText)}
            'Deadline' {$entry.Deadline=[long]$child.InnerText}
            default {
                if($name -in 'Direction','Protocol','Port','Profiles','Before','After'){$entry.$name=[int]$child.InnerText}
                elseif($name -in 'Token','Key','AdapterId','Alias','Address','Seal'){$entry.$name=$child.InnerText}
            }
        }
    }
    $entry
}
function ConvertFrom-EntryXml([string]$value) {
    $doc=[xml]::new();$doc.XmlResolver=$null;$doc.LoadXml($value)
    if($doc.DocumentElement.LocalName -ne 'Edit'){throw 'Invalid LinkGuard history.'}
    Read-EntryNode $doc.DocumentElement
}
function Read-History {
    $k=[Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($historyPath)
    if(!$k){return}
    try {
        foreach($key in ($k.GetValueNames() | Sort-Object)){
            $item=ConvertFrom-EntryXml $k.GetValue($key)
            if($item.Token -cne $key -or $key -notmatch '^\d{16}-[0-9a-f]{32}$'){throw 'Invalid history ID.'}
            Assert-Rule $item
            $item
        }
    } finally {$k.Dispose()}
}
function Save-History($item,[switch]$Drop) {
    $k=[Microsoft.Win32.Registry]::LocalMachine.CreateSubKey($historyPath)
    try{
        if($Drop){$k.DeleteValue($item.Token)}
        else{$k.SetValue($item.Token,(ConvertTo-EntryXml $item))}
        $k.Flush()
    } finally {$k.Dispose()}
}
function Get-Locks {
    $k=[Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($lockPath)
    if($k){try{$k.GetValueNames()}finally{$k.Dispose()}}
}
function Invoke-Exclusive([scriptblock]$Work) {
    if(!$admin){throw 'Run Windows PowerShell as administrator to make changes.'}
    $mutex=[Threading.Mutex]::new($false,'Global\LinkGuard3_Write')
    try{
        try{if(!$mutex.WaitOne(15000)){throw 'Another change is in progress.'}}
        catch [Threading.AbandonedMutexException]{}
        try{& $Work}finally{$mutex.ReleaseMutex()}
    }finally{$mutex.Dispose()}
}
function Get-ProfileText([int]$number){
    if($number -eq 2147483647 -or $number -eq 7){return 'All'}
    (@(for($i=0;$i -lt 3;$i++){if($number -band $profileIds[$i]){$profileNames[$i]}}) -join ', ')
}
function Format-Rule($entry) {
    $direction=if($entry.Direction -eq 1){'Inbound'}else{'Outbound'}
    $proto=if($entry.Protocol -eq 6){'TCP'}else{'UDP'}
    "$($entry.Alias) | $direction $proto | destination port $($entry.Port) | remote $($entry.Address) | $(Get-ProfileText $entry.Profiles)"
}
function Get-ChangeText($entry) {
    if($entry.After -eq -1){return 'Delete rule'}
    if($entry.Prior){return 'Edit rule'}
    if($entry.Before -eq -1){if($entry.After){return 'Add block'}else{return 'Add paused rule'}}
    if($entry.After){return 'Resume rule'}
    'Pause rule'
}
function Get-StateName($state){@('Missing','Paused','Enabled')[[int]$state+1]}
function Format-Change($entry){
    $old=if($entry.Prior){$entry.Prior}else{$entry}
    $lines=@((Get-ChangeText $entry),$entry.Key)
    if($entry.Before -ge 0){$lines+="Before ($(Get-StateName $entry.Before))  $(Format-Rule $old)"}
    if($entry.After -ge 0){$lines+="After ($(Get-StateName $entry.After))  $(Format-Rule $entry)"}
    $lines -join [Environment]::NewLine
}
function Assert-Rule($entry) {
    if($entry.Key -cnotmatch '^LinkGuard3-[a-f0-9]{32}$' -or !($entry.AdapterId -as [guid]) -or
        [string]::IsNullOrWhiteSpace($entry.Alias) -or $entry.Alias.IndexOfAny([char[]]'*?[]') -ge 0 -or
        $entry.Protocol -notin 6,17 -or $entry.Direction -notin 1,2 -or $entry.Profiles -notin $profileIds -or
        $entry.Port -lt 1 -or $entry.Port -gt 65535 -or $entry.After -notin -1,0,1 -or $entry.Before -notin -1,0,1){
        throw 'Invalid LinkGuard block or adapter ID.'
    }
    if($entry.Address -ne '*' -and ($entry.Address.Contains('%') -or
        [Net.IPAddress]::Parse($entry.Address).ToString() -ne $entry.Address)){throw 'Enter a single IP address.'}
    if($entry.Prior){
        if($entry.Prior.Prior -or $entry.Prior.Key -cne $entry.Key -or $entry.Prior.AdapterId -ne $entry.AdapterId -or
           $entry.Prior.Alias -cne $entry.Alias -or $entry.Prior.After -ne $entry.Before){throw 'Invalid edit identity.'}
        Assert-Rule $entry.Prior
    }
}
function New-Revision($old,$target,[int]$state) {
    $change=Copy-Entry $old
    $change.Confirmed=$false;$change.Before=$old.After;$change.After=$state
    if($target){
        if($old.AdapterId -ne $target.AdapterId -or $old.Alias -cne $target.Alias){throw 'Adapter changed.'}
        foreach($field in $changeFields){
            if($old.$field -ne $target.$field){
                $change.Prior=Copy-Entry $old;$change.Seal=''
                $change.$field=$target.$field
            }
        }
    }
    if(!$change.Prior -and $change.Before -eq $state){throw 'No fields changed.'}
    Assert-Rule $change
    $change
}
function Get-ValueText($value){if([string]::IsNullOrEmpty([string]$value)){'*'}else{[string]$value}}
function Get-Seal($rule){
    $values=@($rule.Name,$rule.Description,$rule.Direction,$rule.Protocol,$rule.LocalPorts,$rule.RemotePorts,
        $rule.LocalAddresses,$rule.RemoteAddresses,$rule.Profiles,$rule.Action,$rule.InterfaceTypes,$rule.ApplicationName,
        $rule.ServiceName,$rule.EdgeTraversal,$rule.Grouping,($rule.Interfaces -join '|'))
    $parts=foreach($v in $values){$t=Get-ValueText $v;[string]$t.Length+':'+$t}
    $parts -join ''
}
function Assert-Match($rule,$entry){
    $scope=@($rule.Interfaces)
    $port=if($entry.Direction -eq 1){$rule.LocalPorts}else{$rule.RemotePorts}
    $address=Get-ValueText $rule.RemoteAddresses
    $ip=$entry.Address
    if($rule.Name -cne $entry.Key -or $rule.Description -cne ($marker+$entry.Key) -or
       $rule.Action -ne 0 -or $scope.Count -ne 1 -or $scope[0] -cne $entry.Alias -or
       $rule.Protocol -ne $entry.Protocol -or $rule.Direction -ne $entry.Direction -or
       $rule.Profiles -ne $entry.Profiles -or [string]$port -ne [string]$entry.Port -or
       $address -notin $ip,"$ip/32","$ip/128","$ip/255.255.255.255" -or
       ($entry.Seal -and (Get-Seal $rule) -cne $entry.Seal)){
        throw "Rule changed outside LinkGuard. Check $($entry.Key) in Windows Firewall."
    }
}
function Get-RuleState($entry){
    $state=-1
    foreach($rule in $policy.Rules){
        if($rule.Name -ne $entry.Key){continue}
        if($state -ne -1){throw 'Duplicate rule name. Review Windows Firewall.'}
        Assert-Match $rule $entry
        $state=[int][bool]$rule.Enabled
    }
    $state
}
function Get-NativeBlock($name){$policy.Rules.Item($name)}
function Add-NativeBlock($rule){$policy.Rules.Add($rule)}
function Remove-NativeBlock($name){$policy.Rules.Remove($name)}
function New-NativeBlock { New-Object -ComObject HNetCfg.FWRule }
function Set-RuleState($entry,[int]$from,[int]$to){
    if((Get-RuleState $entry) -ne $from){throw 'Rule state changed. Refresh first.'}
    if($to -eq -1){Remove-NativeBlock $entry.Key}
    elseif($from -eq -1){
        $r=New-NativeBlock
        $r.Name=$entry.Key;$r.Description=$marker+$entry.Key
        $r.Protocol=[int]$entry.Protocol;$r.Direction=[int]$entry.Direction
        if($entry.Direction -eq 1){$r.LocalPorts=[string]$entry.Port}else{$r.RemotePorts=[string]$entry.Port}
        $r.RemoteAddresses=$entry.Address;$r.Profiles=[int]$entry.Profiles
        $r.Interfaces=[object[]]@([string]$entry.Alias);$r.Action=0;$r.Enabled=($to -eq 1)
        Add-NativeBlock $r
    }else{
        $r=Get-NativeBlock $entry.Key
        Assert-Match $r $entry
        $r.Enabled=($to -eq 1)
    }
    if((Get-RuleState $entry) -ne $to){throw 'Change could not be verified.'}
    if($from -eq -1){$entry.Seal=Get-Seal (Get-NativeBlock $entry.Key)}
}
function Invoke-RuleChange($entry){
    if($entry.Prior){
        Set-RuleState $entry.Prior $entry.Before -1
        Set-RuleState $entry -1 $entry.After
    }else{Set-RuleState $entry $entry.Before $entry.After}
}
function Undo-RuleChange($entry){
    if($entry.Prior){
        try{$now=Get-RuleState $entry}
        catch{if((Get-RuleState $entry.Prior) -eq $entry.Before){return};throw}
        if($now -eq -1 -and $entry.Confirmed){throw 'Edited rule was removed externally.'}
        if($now -ne -1){Set-RuleState $entry $entry.After -1}
        Set-RuleState $entry.Prior -1 $entry.Before
    }elseif((Get-RuleState $entry) -ne $entry.Before){Set-RuleState $entry $entry.After $entry.Before}
}

# Checksummed JSON files. Only administrators and SYSTEM can write to the vault.
function Initialize-Vault{
    $admins=[Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
    $system=[Security.Principal.SecurityIdentifier]::new('S-1-5-18')
    if(![IO.Directory]::Exists($vault)){
        $acl=[Security.AccessControl.DirectorySecurity]::new()
        $acl.SetAccessRuleProtection($true,$false);$acl.SetOwner($admins)
        foreach($sid in $admins,$system){
            $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
                $sid,'FullControl','ContainerInherit, ObjectInherit','None','Allow'))
        }
        [void][IO.Directory]::CreateDirectory($vault,$acl)
    }
    $security=[IO.Directory]::GetAccessControl($vault)
    $type=[Security.Principal.SecurityIdentifier]
    if(([IO.File]::GetAttributes($vault) -band [IO.FileAttributes]::ReparsePoint) -or
       !$security.AreAccessRulesProtected -or $security.GetOwner($type) -notin $admins,$system){
        throw "Check backup folder owner and permissions at $vault."
    }
    foreach($ace in $security.GetAccessRules($true,$true,$type)){
        if($ace.AccessControlType -eq 'Allow' -and $ace.IdentityReference -notin $admins,$system){
            throw 'Unexpected access to the backup folder.'
        }
    }
}
function Get-Digest([byte[]]$bytes){
    $hash=[Security.Cryptography.SHA256]::Create()
    try{[BitConverter]::ToString($hash.ComputeHash($bytes)).Replace('-','')}finally{$hash.Dispose()}
}
function Write-Record($folder,$kind,$record){
    $bytes=[Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $record -Depth 10 -Compress))
    if($bytes.Length -gt 16MB){throw 'JSON file exceeds 16 MiB.'}
    $name=[DateTime]::UtcNow.ToString('yyyyMMdd-HHmmss-fffffff')+"-$kind-$(Get-Digest $bytes).json"
    $target=[IO.Path]::Combine($folder,$name)
    $temp=[IO.Path]::Combine($folder,[guid]::NewGuid().ToString('N')+'.tmp')
    $f=[IO.File]::Open($temp,'CreateNew','Write','None')
    try{$f.Write($bytes,0,$bytes.Length);$f.Flush($true)}finally{$f.Dispose()}
    [IO.File]::Move($temp,$target)
    $target
}
function Read-Record($path){
    $f=[IO.File]::Open($path,'Open','Read','Read')
    try{
        if($f.Length -lt 2 -or $f.Length -gt 16MB){throw 'Invalid JSON file size.'}
        $bytes=[IO.BinaryReader]::new($f).ReadBytes([int]$f.Length)
    }finally{$f.Dispose()}
    if(!$path.EndsWith("-$(Get-Digest $bytes).json",[StringComparison]::OrdinalIgnoreCase)){
        throw 'Checksum mismatch. Use an intact copy with its original filename.'
    }
    ConvertFrom-Json -InputObject ([Text.Encoding]::UTF8.GetString($bytes))
}
function Write-Audit($action,$entry,$detail,[switch]$Required){
    try{
        Initialize-Vault
        $record=[ordered]@{Utc=[datetime]::UtcNow.ToString('o');User=$account;Machine=$machine
            Event=$action;Detail=$detail;Change=$entry}
        [void](Write-Record $vault 'event' $record)
    }catch{
        if($Required){throw}
        $lgSession.warningText="Audit write failed: $_"
    }
}
function Get-CurrentRules($list){
    $map=@{}
    foreach($e in $list){$map[$e.Key]=$e}
    foreach($item in $map.Values){
        $state=Get-RuleState $item
        if($state -ge 0){
            $copy=Copy-Entry $item;$copy.After=$state;$copy
        }
    }
}
function Assert-Snapshot($snapshot){
    if($snapshot.Version -ne 1 -or $snapshot.Machine -ne $machine -or
        $snapshot.Rules -isnot [array] -or $snapshot.ProtectedAdapters -isnot [array] -or
        $snapshot.Rules.Count -gt 10000){throw 'Invalid snapshot or different computer.'}
    $used=@{}
    foreach($rule in $snapshot.Rules){
        Assert-Rule $rule
        if($rule.After -notin 0,1 -or !$rule.Seal -or $used.ContainsKey($rule.Key)){
            throw 'Invalid or duplicate snapshot rule.'
        }
        $used[$rule.Key]=$true
    }
    foreach($id in $snapshot.ProtectedAdapters){if(!($id -as [guid])){throw 'Invalid adapter ID.'}}
}
function Save-Snapshot($reason){
    Initialize-Vault
    $snapshot=[pscustomobject]@{Version=1;Machine=$machine;Utc=[datetime]::UtcNow.ToString('o')
        User=$account;Reason=$reason;ProtectedAdapters=@(Get-Locks);Rules=@(Get-CurrentRules @(Read-History))}
    Assert-Snapshot $snapshot
    $file=Write-Record $vault snapshot $snapshot
    Assert-Snapshot (Read-Record $file)
    $file
}
function Get-RecoveryPlan($snap,$live){
    Assert-Snapshot $snap
    $current=@{}
    foreach($r in $live){$current[$r.Key]=$r}
    foreach($target in $snap.Rules){
        $old=$current[$target.Key]
        if(!$old){
            $new=New-Entry
            foreach($name in ($changeFields+@('AdapterId','Alias','Key','After'))){$new.$name=$target.$name}
            if((Get-RuleState $new) -ne -1){throw 'Rule exists without matching LinkGuard history.'}
            $new
        }else{
            if($old.AdapterId -ne $target.AdapterId -or $old.Alias -cne $target.Alias){throw 'Conflicting adapter identity.'}
            $diff=$old.After -ne $target.After
            foreach($name in $changeFields){if($old.$name -ne $target.$name){$diff=$true}}
            if($diff){New-Revision $old $target $target.After}
            $current.Remove($target.Key)
        }
    }
    foreach($extra in $current.Values){if($extra.After -eq 1){New-Revision $extra $null 0}}
}
function Assert-Adapter($entry){
    foreach($adapter in [Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()){
        if($adapter.Id -eq $entry.AdapterId -and $adapter.Name -ceq $entry.Alias){return}
    }
    throw 'Adapter identity changed. Refresh or review Windows Firewall.'
}
function Restore-Entry($entry,$reason){
    if($entry.Confirmed){
        try{[void](Save-Snapshot 'Before rollback')}catch{Write-Audit 'backup failed' $entry "$_"}
    }
    $inverse=Copy-Entry $entry
    if($entry.Prior){
        $inverse=Copy-Entry $entry.Prior;$inverse.Token=$entry.Token;$inverse.Prior=Copy-Entry $entry
    }
    $inverse.Before=$entry.After;$inverse.After=$entry.Before
    Write-Audit 'rollback requested' $inverse $reason
    try{
        if($entry.Before -eq 1 -or $entry.Prior -or $entry.After -eq -1){Assert-Adapter $entry}
        Undo-RuleChange $entry
        Save-History $entry -Drop
        Write-Audit 'rolled back' $inverse $reason
    }catch{Write-Audit 'rollback failed' $inverse "$_";throw}
}
function Finish-Change($token,[bool]$keep,[switch]$Timer){
    Invoke-Exclusive {
        $top=@(Read-History)[-1]
        if(!$top -or $top.Token -ne $token -or ($Timer -and $top.Confirmed)){
            if($Timer){return}
            throw 'History changed or the countdown expired. Refresh.'
        }
        if(!$keep){
            $why=if($Timer){'timer'}else{'manual'}
            Restore-Entry $top $why
            return
        }
        if($top.Confirmed){throw 'Already confirmed.'}
        if([datetime]::UtcNow.Ticks -ge $top.Deadline -or (Get-RuleState $top) -ne $top.After){
            Restore-Entry $top 'confirmation rejected'
            throw 'Could not confirm in time. Review the current rules.'
        }
        $top.Confirmed=$true;Save-History $top
        Write-Audit 'kept' $top (Get-ChangeText $top)
        try{[void](Save-Snapshot "After $(Get-ChangeText $top)")}
        catch{Write-Audit 'backup failed' $top "$_";$lgSession.warningText="Kept, but snapshot failed: $_"}
    }
}
function Start-Change($entry,[int]$seconds,$source){
    Invoke-Exclusive {
        Assert-Rule $entry
        Assert-Adapter $entry
        if($entry.After -eq 1 -and $entry.AdapterId -in @(Get-Locks)){throw 'New blocks are locked on this adapter.'}
        $list=@(Read-History);$top=$list[-1]
        if($top -and !$top.Confirmed){throw 'Resolve the pending change first.'}
        if($entry.Before -ge 0){
            $old=@($list | Where-Object Key -eq $entry.Key)[-1]
            if(!$old -or $old.Token -ne $entry.Token){throw 'Stale selection. Refresh.'}
        }
        $before=if($entry.Prior){$entry.Prior}else{$entry}
        if((Get-RuleState $before) -ne $entry.Before){throw 'Rule changed. Refresh.'}
        $order=if($top){[long]$top.Token.Split('-')[0]+1}else{1L}
        $entry.Token=$order.ToString('D16')+'-'+[guid]::NewGuid().ToString('N')
        $file=Save-Snapshot "Before $(Get-ChangeText $entry)"
        $entry.Deadline=[datetime]::UtcNow.AddSeconds($seconds).Ticks
        Write-Audit requested $entry ($source+' / '+[IO.Path]::GetFileName($file)) -Required
        Save-History $entry
        try{
            Invoke-RuleChange $entry
            Save-History $entry
            Write-Audit 'applied pending confirmation' $entry $source -Required
        }catch{
            Write-Audit 'apply failed' $entry "$_"
            Restore-Entry $entry 'failed application'
            throw
        }
    }
}

if($env:OS -ne 'Windows_NT' -or $PSVersionTable.PSEdition -ne 'Desktop' -or
   ![Environment]::Is64BitProcess -or [Threading.Thread]::CurrentThread.GetApartmentState() -ne 'STA'){
    throw 'Paste into a 64-bit Windows PowerShell 5.1 console in STA mode.'
}
$identity=[Security.Principal.WindowsIdentity]::GetCurrent()
$account=$identity.Name
$admin=[Security.Principal.WindowsPrincipal]::new($identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$vault=Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'LinkGuard3-Backups'
$policy=New-Object -ComObject HNetCfg.FwPolicy2
Add-Type -AssemblyName System.Windows.Forms,System.Drawing
[Windows.Forms.Application]::EnableVisualStyles()
$nl=[Environment]::NewLine
$font=[Drawing.Font]::new('Segoe UI',10)
function New-Dialog($title,$w,$h){
    $f=[Windows.Forms.Form]::new()
    $f.Text=$title;$f.Font=$font;$f.StartPosition='CenterScreen'
    $f.AutoScaleMode='None';$f.AutoScroll=$true;$f.BackColor=[Drawing.Color]::FromArgb(242,246,249)
    $f.ClientSize=[Drawing.Size]::new($w,$h)
    $f.AutoScrollMinSize=$f.ClientSize
    $f
}
function Add-Widget($parent,$kind,$x,$y,$w,$h,$caption=''){
    $control=New-Object ("System.Windows.Forms."+$kind)
    $control.SetBounds($x,$y,$w,$h)
    if($caption){$control.Text=$caption}
    if($kind -eq 'Label'){$control.TextAlign='MiddleLeft';$control.AutoEllipsis=$true}
    if($kind -eq 'Button'){$control.UseVisualStyleBackColor=$true}
    $parent.Controls.Add($control)
    $control
}
function Add-Button($parent,$x,$y,$width,$caption,[scriptblock]$action){
    $button=Add-Widget $parent Button $x $y $width 34 $caption
    if($action){$button.Add_Click($action)}
    $button
}
function Add-Choice($parent,$x,$y,$w,$values){
    $combo=Add-Widget $parent ComboBox $x $y $w 30
    $combo.DropDownStyle='DropDownList'
    $combo.Items.AddRange([object[]]$values);$combo.SelectedIndex=0
    $combo
}
function Add-Grid($parent,$x,$y,$w,$h,$columns){
    $g=Add-Widget $parent ListView $x $y $w $h
    $g.View='Details';$g.FullRowSelect=$true;$g.MultiSelect=$false
    $g.HideSelection=$false;$g.ShowItemToolTips=$true
    foreach($pair in $columns){$c=$pair.Split('|');[void]$g.Columns.Add($c[0],[int]$c[1])}
    $g
}
function Add-GridRow($grid,[string[]]$values,$tag){
    $row=[Windows.Forms.ListViewItem]::new($values)
    $row.Tag=$tag;$row.ToolTipText=$values -join ' | '
    [void]$grid.Items.Add($row)
    $row
}
function Get-Selected($grid){if($grid.SelectedItems.Count){$grid.SelectedItems[0].Tag}}
function Show-Notice($message){
    [void][Windows.Forms.MessageBox]::Show([string]$message,'LinkGuard PowerShell','OK','Information')
}
function Confirm-Step($message){
    [Windows.Forms.MessageBox]::Show($message,'Review change','YesNo','Warning','Button2') -eq 'Yes'
}
function Show-Details($title,$text){
    $box=New-Dialog $title 890 525
    try{
        $memo=Add-Widget $box TextBox 10 10 870 505
        $memo.Multiline=$true;$memo.Height=505;$memo.ReadOnly=$true;$memo.ScrollBars='Vertical'
        $memo.Text=$text;$memo.Select(0,0)
        [void]$box.ShowDialog($main)
    }finally{$box.Dispose()}
}
function Invoke-UI([scriptblock]$task,[switch]$Refresh){
    try{& $task}catch{Show-Notice $_.Exception.Message}
    finally{
        if($Refresh){try{Update-Inventory}catch{Show-Notice $_.Exception.Message}}
        if($lgSession.warningText){Show-Notice $lgSession.warningText;$lgSession.warningText=''}
    }
}
function Confirm-Connectivity($entry){
    $d=New-Dialog 'Check connectivity' 690 185
    $clock=[Windows.Forms.Timer]::new()
    try{
        $msg=Add-Widget $d Label 14 10 660 98
        $back=Add-Button $d 14 126 165 'Roll back now'
        $keep=Add-Button $d 195 126 165 'Keep change'
        $back.DialogResult='Cancel';$keep.DialogResult='OK';$d.CancelButton=$back;$d.AcceptButton=$back
        $clock.Interval=250
        $clock.Add_Tick({
            $left=[math]::Ceiling(($entry.Deadline-[datetime]::UtcNow.Ticks)/10000000)
            $msg.Text="$(Format-Rule $entry)$nl$nl Verify connectivity. Automatic rollback in $left seconds."
            if($left -le 0){$d.DialogResult='Cancel'}
        })
        $clock.Start()
        return ($d.ShowDialog($main) -eq 'OK')
    }finally{$clock.Stop();$clock.Dispose();$d.Dispose()}
}
function Request-Change($entry,$origin='UI'){
    $delay=[int]$timeoutBox.Text
    $note=if($entry.Prior){"$nl Replacement may briefly interrupt enforcement."}else{''}
    $msg=(Format-Change $entry)+"$nl$note$nl Use a local console. Keep PowerShell open for timed rollback.$nl Confirm within $delay seconds. Continue?"
    if(!(Confirm-Step $msg)){return}
    Start-Change $entry $delay $origin
    $completed=$false
    try {
        $keep=([datetime]::UtcNow.Ticks -lt $entry.Deadline) -and (Confirm-Connectivity $entry)
        $expired=[datetime]::UtcNow.Ticks -ge $entry.Deadline
        if($expired){Finish-Change $entry.Token $false -Timer}
        else{Finish-Change $entry.Token $keep}
        $completed=$true
        $lgSession.kept=$keep -and !$expired
        if($lgSession.kept){Update-Recording $entry.Key}
    }finally{
        # Recheck the token under the shared lock. Never undo a confirmed change.
        if(!$completed){Finish-Change $entry.Token $false -Timer}
    }
}
function Request-Undo{
    $last=$lgSession.history[-1]
    if($last -and (Confirm-Step ("Reverse this change immediately?"+$nl+(Format-Change $last)))){
        Finish-Change $last.Token $false
        Update-Recording $last.Key
    }
}
function Set-Lock{
    $card=Get-Selected $cards
    if(!$card){return}
    $lock=$card.Id -notin $lgSession.lockedIds
    $action=if($lock){'Lock new blocks'}else{'Unlock new blocks'}
    if(!(Confirm-Step "$action on $($card.Name)?$nl This does not disconnect the adapter.")){return}
    Invoke-Exclusive {
        if(($card.Id -in @(Get-Locks)) -eq $lock){throw 'Lock changed. Refresh first.'}
        $file=Save-Snapshot 'Before adapter lock change'
        Write-Audit "requested $action" $null "$($card.Id) / $file" -Required
        $k=[Microsoft.Win32.Registry]::LocalMachine.CreateSubKey($lockPath)
        try{
            if($lock){$k.SetValue($card.Id,1)}else{$k.DeleteValue($card.Id,$false)}
            Write-Audit $action $null $card.Id
        }catch{Write-Audit "$action failed" $null "$_";throw}finally{$k.Dispose()}
    }
}
function Show-RuleEditor($old){
    $card=Get-Selected $cards
    if(!$card){return}
    $title=if($old){'Edit selected rule'}else{'New block'}
    $d=New-Dialog $title 670 395
    try{
        [void](Add-Widget $d Label 18 10 630 45 "$($card.Name)   |   $($card.Id)")
        [void](Add-Widget $d Label 18 58 120 30 'Direction')
        $direction=Add-Choice $d 132 60 160 @('Inbound','Outbound')
        [void](Add-Widget $d Label 322 58 90 30 'Protocol')
        $protocol=Add-Choice $d 414 60 180 @('TCP','UDP')
        [void](Add-Widget $d Label 18 104 114 30 'Dest. port')
        $port=Add-Widget $d NumericUpDown 132 106 160 30
        $port.Minimum=1;$port.Maximum=65535;$port.Value=443
        [void](Add-Widget $d Label 322 104 90 30 'Profile')
        $profiles=Add-Choice $d 414 106 180 $profileNames
        [void](Add-Widget $d Label 18 151 110 30 'Remote IP')
        $remote=Add-Widget $d TextBox 132 153 462 30
        [void](Add-Widget $d Label 18 188 636 53 'Leave remote IP blank for any address. Inbound uses the local port. Outbound uses the remote port. Edits keep the enabled or paused state.')
        $presets=Add-Widget $d ComboBox 18 262 245 30
        $pk=[Microsoft.Win32.Registry]::CurrentUser.OpenSubKey($presetPath)
        if($pk){try{foreach($key in $pk.GetValueNames()){[void]$presets.Items.Add($key)}}finally{$pk.Dispose()}}
        $populate={
            param($e)
            $direction.SelectedIndex=$e.Direction-1
            $protocol.SelectedIndex=[int]($e.Protocol -eq 17)
            $profiles.SelectedIndex=[array]::IndexOf($profileIds,[int]$e.Profiles)
            $port.Value=$e.Port
            $remote.Text=if($e.Address -eq '*'){''}else{$e.Address}
        }
        if($old){& $populate $old}
        $readForm={
            $e=New-Entry;$e.Key='LinkGuard3-'+[guid]::NewGuid().ToString('N')
            $e.Alias=$card.Name;$e.AdapterId=$card.Id
            $e.Direction=$direction.SelectedIndex+1;$e.Protocol=@(6,17)[$protocol.SelectedIndex]
            $e.Profiles=$profileIds[$profiles.SelectedIndex];$e.Port=[int]$port.Value
            $address=$remote.Text.Trim()
            if($address){
                $e.Address=[Net.IPAddress]::Parse($address).ToString()
                if(!$address.Contains(':') -and $address -ne $e.Address){throw 'Enter a complete IPv4 address.'}
            }
            Assert-Rule $e
            $e
        }
        [void](Add-Button $d 276 258 145 'Save preset' {
            try{
                $name=$presets.Text.Trim()
                if(!$name -or $name.Length -gt 60){throw 'Enter a short preset name.'}
                $e=& $readForm
                $pk=[Microsoft.Win32.Registry]::CurrentUser.CreateSubKey($presetPath)
                try{
                    if($pk.GetValue($name) -and !(Confirm-Step "Replace preset $name?")){return}
                    $pk.SetValue($name,(ConvertTo-EntryXml $e))
                    if(!$presets.Items.Contains($name)){[void]$presets.Items.Add($name)}
                }finally{$pk.Dispose()}
            }catch{Show-Notice $_.Exception.Message}
        })
        [void](Add-Button $d 433 258 145 'Load preset' {
            try{
                $pk=[Microsoft.Win32.Registry]::CurrentUser.OpenSubKey($presetPath)
                if(!$pk){throw 'No presets saved.'}
                try{& $populate (ConvertFrom-EntryXml $pk.GetValue($presets.Text.Trim()))}finally{$pk.Dispose()}
            }catch{Show-Notice $_.Exception.Message}
        })
        $cancel=Add-Button $d 18 330 130 'Cancel';$cancel.DialogResult='Cancel';$d.CancelButton=$cancel
        [void](Add-Button $d 160 330 182 'Preview changes' {
            try{
                $next=& $readForm
                if($old){$next=New-Revision $old $next $old.After}
                $d.Tag=$next;$d.DialogResult='OK'
            }catch{Show-Notice $_.Exception.Message}
        })
        if($d.ShowDialog($main) -eq 'OK'){Request-Change $d.Tag}
    }finally{$d.Dispose()}
}
function Show-Recovery{
    Initialize-Vault
    $open=[Windows.Forms.OpenFileDialog]::new()
    try{
        $open.InitialDirectory=$vault;$open.Filter='LinkGuard snapshots|*-snapshot-*.json'
        $open.Title='Choose a trusted snapshot from this computer'
        if($open.ShowDialog($main) -ne 'OK'){return}
        $file=$open.FileName
    }finally{$open.Dispose()}
    $snap=Read-Record $file
    $plan=@(Invoke-Exclusive {Get-RecoveryPlan $snap @(Get-CurrentRules @(Read-History))})
    $d=New-Dialog 'Restore one change' 970 478
    try{
        $info="$($snap.Utc)   $($snap.Reason)$nl$($plan.Count) changes. Extra blocks can be paused. Locks are shown for reference only.$nl Saved locks: $($snap.ProtectedAdapters -join ', ')$nl Current locks: $($lgSession.lockedIds -join ', ')"
        [void](Add-Widget $d Label 14 8 930 100 $info)
        $g=Add-Grid $d 14 118 938 282 @('Action|155','Scope|540','Rule|345')
        foreach($e in $plan){[void](Add-GridRow $g @((Get-ChangeText $e),(Format-Rule $e),$e.Key) $e)}
        $cancel=Add-Button $d 14 416 120 'Close';$cancel.DialogResult='Cancel'
        [void](Add-Button $d 145 416 215 'Preview selected change' {
            $d.Tag=Get-Selected $g
            if($d.Tag){$d.DialogResult='OK'}
        })
        if($d.ShowDialog($main) -eq 'OK'){Request-Change $d.Tag ([IO.Path]::GetFileName($file))}
    }finally{$d.Dispose()}
}
function Show-PortableContents{
    $portableGrid.Items.Clear()
    if($portableNames.SelectedIndex -lt 0){return}
    $doc=Read-Portable $portableNames.Text
    foreach($r in $doc.Rules){
        $direction=if($r.Direction -eq 1){'Entrada'}else{'Salida'}
        $proto=if($r.Protocol -eq 6){'TCP'}else{'UDP'}
        $state=if($r.Enabled){'Activa'}else{'Pausada'}
        [void](Add-GridRow $portableGrid @($r.Source,$direction,$proto,$r.Port,$r.Address,(Get-ProfileText $r.Profiles),$state) $r)
    }
}
function Update-PortableList($name){
    $portableNames.Items.Clear();$portableGrid.Items.Clear()
    foreach($n in @(Get-PortableNames)){[void]$portableNames.Items.Add($n)}
    if($name -and $portableNames.Items.Contains($name)){$portableNames.SelectedItem=$name}
    elseif($portableNames.Items.Count){$portableNames.SelectedIndex=0}
}
function Request-ProfileName($suggestion,[switch]$NewOnly){
    $d=New-Dialog 'Nombre del perfil' 490 157
    try{
        [void](Add-Widget $d Label 12 9 455 30 'Nombre para guardar en este PC')
        $box=Add-Widget $d TextBox 15 46 450 29 $suggestion
        $box.MaxLength=60
        $cancel=Add-Button $d 15 98 127 'Cancelar';$cancel.DialogResult='Cancel';$d.CancelButton=$cancel
        $save=Add-Button $d 158 98 128 'Guardar';$save.DialogResult='OK';$d.AcceptButton=$save
        if($d.ShowDialog($main) -ne 'OK'){return}
        $n=$box.Text.Trim()
        Assert-PortableName $n
        if($NewOnly -and $n -in @(Get-PortableNames)){throw 'Elige un nombre nuevo para grabar.'}
        if($n -in @(Get-PortableNames) -and !(Confirm-Step "¿Reemplazar el perfil local $n?")){return}
        $n
    }finally{$d.Dispose()}
}
function Switch-Recording{
    if($lgSession.recording){
        Save-Recording ''
        $savedName=$lgSession.recording
        $lgSession.recording=''
        $lgSession.touched=@{}
        $tabsLabel.Text='Perfil guardado. Puedes exportarlo o revisar la aplicación en este equipo.'
    }else{
        $savedName=Request-ProfileName '' -NewOnly
        if(!$savedName){return}
        if($savedName -in @(Get-PortableNames)){throw 'Usa un nombre nuevo para grabar sin borrar perfiles existentes.'}
        Save-Portable (New-Portable $savedName @())
        $lgSession.touched=@{}
        $lgSession.recording=$savedName
        $tabsLabel.Text="Grabando en $savedName. Haz cambios en Firewall rules, confírmalos y vuelve para finalizar."
    }
    Update-PortableList $savedName
    Update-Buttons
}
function Select-ProfileRules{
    $live=@(Get-CurrentRules @(Read-History))
    if(!$live.Count){throw 'Todavía no hay reglas propias de LinkGuard 3.'}
    $d=New-Dialog 'Guardar reglas actuales' 940 476
    try{
        [void](Add-Widget $d Label 15 10 900 40 'Marca las reglas de LinkGuard que deseas incluir. Se conserva el estado activo o pausado.')
        $g=Add-Grid $d 15 60 905 335 @('Estado|140','Regla|730')
        $g.CheckBoxes=$true
        foreach($e in $live){
            $state=if($e.After){'Activa'}else{'Pausada'}
            [void](Add-GridRow $g @($state,(Format-Rule $e)) $e)
        }
        [void](Add-Button $d 15 414 170 'Marcar todas' {foreach($it in $g.Items){$it.Checked=$true}})
        $go=Add-Button $d 205 414 170 'Guardar selección';$go.DialogResult='OK'
        if($d.ShowDialog($main) -ne 'OK'){return}
        $chosen=@($g.CheckedItems | ForEach-Object {$_.Tag})
        if(!$chosen.Count){throw 'Selecciona al menos una regla.'}
    }finally{$d.Dispose()}
    $n=Request-ProfileName ''
    if($n){Save-Portable (New-Portable $n $chosen);Update-PortableList $n}
}
function Export-Portable{
    $doc=Read-Portable $portableNames.Text
    if(!$doc.Rules.Count){throw 'Este perfil está vacío.'}
    $pick=[Windows.Forms.FolderBrowserDialog]::new()
    try{
        $pick.Description='Carpeta donde se guardará el perfil JSON'
        if($pick.ShowDialog($main) -ne 'OK'){return}
        $file=Write-Record $pick.SelectedPath ('profile-'+$doc.Name) $doc
        Assert-Portable (Read-Record $file)
        Show-Notice "Copia este archivo al otro PC sin cambiar el nombre:$nl$file"
    }finally{$pick.Dispose()}
}
function Import-Portable{
    $pick=[Windows.Forms.OpenFileDialog]::new()
    try{
        $pick.Filter='Perfil de LinkGuard|*-profile-*.json';$pick.RestoreDirectory=$true
        if($pick.ShowDialog($main) -ne 'OK'){return}
        $doc=Read-Record $pick.FileName
        Assert-Portable $doc
        if(!$doc.Rules.Count){throw 'El perfil está vacío.'}
        $n=Request-ProfileName $doc.Name
        if(!$n){return}
        $doc.Name=$n
        Save-Portable $doc
        Update-PortableList $n
        $tabsLabel.Text='Perfil importado. El firewall sigue sin cambios. Revisa las reglas antes de aplicarlas.'
    }finally{$pick.Dispose()}
}
function Show-PortablePlan{
    $doc=Read-Portable $portableNames.Text
    if(!$doc.Rules.Count){throw 'El perfil está vacío.'}
    $targets=@([Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() | Sort-Object Name)
    if(!$targets.Count){throw 'No se encontraron adaptadores.'}
    $map=@{}
    $d=New-Dialog 'Asociar adaptadores' 880 460
    try{
        [void](Add-Widget $d Label 13 10 845 36 'Selecciona cada fila y asigna un adaptador local distinto. No se modifica la red en este paso.')
        $g=Add-Grid $d 14 55 835 236 @('Origen|270','Destino en este PC|522')
        foreach($src in @($doc.Rules | ForEach-Object {$_.Source} | Sort-Object -Unique)){
            [void](Add-GridRow $g @($src,'Sin asignar') $src)
        }
        $g.Items[0].Selected=$true
        $dest=Add-Choice $d 14 310 620 @($targets | ForEach-Object {"$($_.Name)  /  $($_.OperationalStatus)  /  $($_.Description)"})
        $dest.SelectedIndex=-1
        [void](Add-Button $d 655 306 175 'Asignar a la fila' {
            if(!$g.SelectedItems.Count -or $dest.SelectedIndex -lt 0){Show-Notice 'Selecciona el origen y el destino.';return}
            $sel=$g.SelectedItems[0]
            $map[$sel.Tag]=$targets[$dest.SelectedIndex]
            $sel.SubItems[1].Text=$dest.Text
        })
        $cancel=Add-Button $d 14 384 125 'Cancelar';$cancel.DialogResult='Cancel'
        [void](Add-Button $d 151 384 184 'Revisar cambios' {
            if($map.Count -ne $g.Items.Count){Show-Notice 'Falta asignar algún adaptador.';return}
            if(@($map.Values | ForEach-Object {$_.Id} | Sort-Object -Unique).Count -ne $map.Count){
                Show-Notice 'Usa un destino diferente para cada origen.';return
            }
            $d.DialogResult='OK'
        })
        if($d.ShowDialog($main) -ne 'OK'){return}
    }finally{$d.Dispose()}
    $plan=@(Invoke-Exclusive {Get-PortablePlan $doc $map @(Get-CurrentRules @(Read-History)) @(Get-Locks)})
    $d=New-Dialog "Revisar perfil: $($doc.Name)" 995 502
    try{
        [void](Add-Widget $d Label 14 6 950 65 'Solo se propondrán cambios en reglas de LinkGuard. Cada cambio requiere confirmación. Al cancelar se detiene la serie y se conservan los cambios ya confirmados.')
        $g=Add-Grid $d 14 78 953 320 @('Acción|185','Origen|165','Destino y regla|565')
        $g.CheckBoxes=$true
        foreach($step in $plan){
            $it=Add-GridRow $g @($step.Action,$step.Source,(Format-Rule $step.Rule)) $step
            if($step.Change){$it.Checked=$true}else{$it.ForeColor=[Drawing.Color]::DimGray}
        }
        $cancel=Add-Button $d 14 422 150 'Cerrar';$cancel.DialogResult='Cancel'
        $apply=Add-Button $d 179 422 222 'Aplicar seleccionadas';$apply.DialogResult='OK'
        $apply.Enabled=@($plan | Where-Object {$_.Change}).Count -gt 0
        if($d.ShowDialog($main) -ne 'OK'){return}
        $jobs=@($g.CheckedItems | ForEach-Object {if($_.Tag.Change){$_.Tag.Change}})
    }finally{$d.Dispose()}
    $done=0
    foreach($job in $jobs){
        $lgSession.kept=$false
        Request-Change $job ('Perfil: '+$doc.Name)
        if(!$lgSession.kept){break}
        $done++
    }
    Show-Notice "Cambios confirmados: $done de $($jobs.Count). Puedes deshacerlos de uno en uno con Roll back last."
}


function Show-Audit{
    Initialize-Vault
    $lines=foreach($path in ([IO.Directory]::GetFiles($vault,'*-event-*.json') | Sort-Object -Descending | Select-Object -First 250)){
        try{
            $rec=Read-Record $path
            "$($rec.Utc) | $($rec.User) | $($rec.Event)"
            if($rec.Change){Format-Change $rec.Change}
            "$($rec.Detail)$nl"
        }catch{"$path : $_"}
    }
    Show-Details 'Recent 250 audit events / UTC' ($lines -join $nl)
}

function Update-Buttons{
    $card=Get-Selected $cards
    $row=Get-Selected $grid
    $top=$lgSession.history[-1]
    $allowed=$admin -and (!$top -or $top.Confirmed)
    $locked=$card -and $card.Id -in $lgSession.lockedIds
    $owned=$card -and $row.Managed -and $row.Managed.AdapterId -eq $card.Id
    $canEdit=$allowed -and $owned
    $addButton.Enabled=$allowed -and $card -and !$locked
    $editButton.Enabled=$canEdit -and (!$locked -or !$row.On)
    $toggleButton.Enabled=$canEdit -and (!$locked -or $row.On)
    $toggleButton.Text=if($row -and !$row.On){'Resume rule'}else{'Pause rule'}
    $deleteButton.Enabled=$canEdit
    $undoButton.Enabled=$admin -and $null -ne $top
    $lockButton.Enabled=$allowed -and $null -ne $card
    $lockButton.Text=if($locked){'Unlock new blocks'}else{'Lock against new blocks'}
    $adapterStatus.Text=if($card){"$($card.Name)   |   $($card.OperationalStatus)   |   $($card.Id)"}else{'Select an adapter above.'}
    $recording=[bool]$lgSession.recording
    $recordButton.Enabled=$allowed -or $recording
    $recordButton.Text=if($recording){'Finalizar grabación'}else{'Grabar cambios'}
    $selectButton.Enabled=$allowed -and !$recording
    $importButton.Enabled=!$recording
    $applyProfile.Enabled=$allowed -and !$recording
    $portableNames.Enabled=!$recording
    $exportButton.Enabled=!$recording
    $main.Text=if($recording){"LinkGuard 3 | Grabando: $($lgSession.recording)"}else{'LinkGuard 3 | Sesión directa'}
    $backupButton.Enabled=$allowed;$restoreButton.Enabled=$allowed
    $auditButton.Enabled=$admin;$folderButton.Enabled=$admin
    $hint=if(!$row){'Select a rule. Double-click a managed rule to edit.'}
        elseif(!$owned){'Read-only rule. Review it in Windows Firewall.'}
        elseif(!$admin){'Run as administrator to edit.'}
        elseif($locked -and $row.On){'Unlock new blocks to edit this enabled rule.'}
        else{'Managed by LinkGuard 3.'}
    $details.Text=$hint+'   '+$row.Extra
}
function Update-Grid{
    $card=Get-Selected $cards
    $enabledCount=0
    $grid.BeginUpdate()
    try{
        $grid.Items.Clear()
        if($card){
            foreach($row in $lgSession.rows){
                if($row.Shared){if(!$shared.Checked){continue}}
                elseif($card.Name -notin $row.Aliases){continue}
                if($row.On -and $row.Block){$enabledCount++}
                $mode=$filter.SelectedIndex
                if(($mode -eq 0 -and !$row.On) -or ($mode -lt 2 -and !$row.Block) -or
                   ($mode -eq 3 -and !$row.Managed)){continue}
                if($row.Search.IndexOf($search.Text,[StringComparison]::OrdinalIgnoreCase) -lt 0){continue}
                $item=Add-GridRow $grid $row.Values $row
                if($row.Managed){$item.BackColor=[Drawing.Color]::FromArgb(213,241,234)}
                if(!$row.On){$item.ForeColor=[Drawing.Color]::DimGray}
            }
        }
        $countLabel.Text="$enabledCount enabled blocks in interface scope    |    $($grid.Items.Count) shown    |    $($lgSession.skipped) unreadable    |    Other conditions may apply."
    }finally{$grid.EndUpdate();Update-Buttons}
}
function Read-FirewallRows($known){
    foreach($r in $policy.Rules){
        try{
            $name=[string]$r.Name
            $aliases=@($r.Interfaces | Where-Object {$_})
            $globalScope=(!$aliases.Count -or '*' -in $aliases)
            $scope=if($globalScope){'All interfaces'}else{$aliases -join ', '}
            $block=($r.Action -eq 0);$on=[bool]$r.Enabled
            $kind=if($block){'Block'}else{'Allow'}
            $state=if($on){'On'}else{'Off'}
            $dir=if($r.Direction -eq 1){'In'}else{'Out'}
            $proto=switch([int]$r.Protocol){6{'TCP'} 17{'UDP'} 256{'Any'} default{[string]$r.Protocol}}
            $localPort='-';$remotePort='-'
            if($r.Protocol -in 6,17){$localPort=Get-ValueText $r.LocalPorts;$remotePort=Get-ValueText $r.RemotePorts}
            $extra="App $(Get-ValueText $r.ApplicationName) | Service $(Get-ValueText $r.ServiceName) | Local IP $(Get-ValueText $r.LocalAddresses) | Types $($r.InterfaceTypes)"
            $managed=$null
            if($known[$name]){
                try{
                    Assert-Match $r $known[$name]
                    if($known[$name].After -eq [int]$on){$managed=$known[$name]}
                }catch{$extra+=' | Changed externally'}
            }
            $values=[string[]]@($kind,$state,$dir,$proto,$localPort,$remotePort,(Get-ValueText $r.RemoteAddresses),
                (Get-ProfileText $r.Profiles),$scope,$name)
            [pscustomobject]@{Values=$values;On=$on;Block=$block;Aliases=$aliases;Shared=$globalScope
                Managed=$managed;Extra=$extra;Search=($values -join ' ')+' '+$extra}
        }catch{$lgSession.skipped++}
    }
}
function Update-Inventory{
    $previous=(Get-Selected $cards).Id
    $main.UseWaitCursor=$true
    $summary.Text='Reading firewall settings...'
    $lgSession.rows=@();$lgSession.history=@();$lgSession.skipped=0
    $cards.Items.Clear()
    try{
        $lgSession.history=@(Read-History)
        if($lgSession.recording){Update-PortableList $lgSession.recording}
        $lgSession.lockedIds=@(Get-Locks)
        $known=@{}
        foreach($e in $lgSession.history){$known[$e.Key]=$e}
        $lgSession.rows=@(Read-FirewallRows $known)
        $states=foreach($p in 1,2,4){
            $label=Get-ProfileText $p
            try{if($policy.FirewallEnabled($p)){"$label on"}else{"$label OFF"}}catch{"$label unknown"}
        }
        $access=if($admin){'Administrator'}else{'Read only'}
        $summary.Text="  $access   |   Active: $(Get-ProfileText $policy.CurrentProfileTypes)   |   $($states -join '    ')"
        foreach($nic in ([Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() | Sort-Object Name)){
            $ip='';$gate=''
            try{
                $props=$nic.GetIPProperties()
                $ip=($props.UnicastAddresses | ForEach-Object {$_.Address.ToString()}) -join ', '
                $gate=($props.GatewayAddresses | ForEach-Object {$_.Address.ToString()}) -join ', '
            }catch{$ip='Unavailable'}
            $lock=if($nic.Id -in $lgSession.lockedIds){'Locked'}else{'Unlocked'}
            $item=Add-GridRow $cards @($nic.Name,$nic.OperationalStatus,$lock,$ip,$gate,$nic.Description) $nic
            if($previous -eq $nic.Id){$item.Selected=$true}
        }
        if(!$cards.SelectedItems.Count -and $cards.Items.Count){$cards.Items[0].Selected=$true}
        $top=$lgSession.history[-1]
        $lastLabel.Text=if(!$top){'No LinkGuard changes to undo.'}else{
            $status=if($top.Confirmed){'Last change'}else{'Pending recovery'}
            "$status   |   $(Get-ChangeText $top)   |   $(Format-Rule $top)"
        }
    }catch{$summary.Text='Unable to refresh. Check Windows Firewall and history.';throw}
    finally{$main.UseWaitCursor=$false;Update-Grid}
    if($admin -and $top -and !$top.Confirmed -and $top.Deadline -le [datetime]::UtcNow.Ticks){
        Show-Notice 'A previous change is overdue. Use Roll back last to review and recover it.'
    }
}
$main=New-Dialog 'LinkGuard 3 | Direct session' 1120 746
$summary=Add-Widget $main Label 14 10 960 38
$summary.BackColor=[Drawing.Color]::FromArgb(22,52,72);$summary.ForeColor=[Drawing.Color]::White
[void](Add-Button $main 985 12 120 'Refresh' {Invoke-UI {Update-Inventory}})
$cards=Add-Grid $main 14 60 1090 157 @('Adapter|190','Status|103','New blocks|106','IP addresses|285','Gateways|140','Description|340')
$tabs=Add-Widget $main TabControl 14 230 1090 415
foreach($title in 'Firewall rules','Network adapters','Backups','Activity log','Perfiles'){$tabs.TabPages.Add($title)}
$rulesTab,$networkTab,$backupTab,$activityTab,$portableTab=$tabs.TabPages
$filter=Add-Choice $rulesTab 10 12 173 @('Enabled blocks','All blocks','Allow and block','LinkGuard 3')
$filter.SelectedIndex=1
[void](Add-Widget $rulesTab Label 195 10 60 28 'Search')
$search=Add-Widget $rulesTab TextBox 255 12 220 28
$shared=Add-Widget $rulesTab CheckBox 495 10 315 28 'Include all-interface rules';$shared.Checked=$true
[void](Add-Button $rulesTab 860 8 190 'Windows Firewall...' {
    Invoke-UI {Start-Process -FilePath (Join-Path ([Environment]::SystemDirectory) 'mmc.exe') -ArgumentList ('"'+[IO.Path]::Combine([Environment]::SystemDirectory,'wf.msc')+'"')}
})
$countLabel=Add-Widget $rulesTab Label 10 46 1040 25
$grid=Add-Grid $rulesTab 10 74 1055 204 @('Action|70','State|59','Dir|48','Protocol|74','Local port|94','Remote port|105','Remote IP|150','Profile|110','Scope|158','Name|375')
$details=Add-Widget $rulesTab Label 10 282 1040 45
$addButton=Add-Button $rulesTab 10 334 174 'New block / presets' {Invoke-UI {Show-RuleEditor $null} -Refresh}
$editButton=Add-Button $rulesTab 198 334 142 'Edit rule' {Invoke-UI {Show-RuleEditor (Get-Selected $grid).Managed} -Refresh}
$toggleButton=Add-Button $rulesTab 354 334 145 'Pause rule' {
    Invoke-UI {$selected=(Get-Selected $grid).Managed;Request-Change (New-Revision $selected $null (1-$selected.After))} -Refresh
}
$deleteButton=Add-Button $rulesTab 512 334 140 'Delete rule' {
    Invoke-UI {Request-Change (New-Revision (Get-Selected $grid).Managed $null -1)} -Refresh
}
$adapterStatus=Add-Widget $networkTab Label 20 18 975 44
$lockButton=Add-Button $networkTab 20 70 245 'Lock against new blocks' {Invoke-UI {Set-Lock} -Refresh}
[void](Add-Widget $networkTab Label 20 110 975 66 'The lock prevents new, resumed and edited active blocks in LinkGuard. The adapter stays connected. Pause, delete and rollback remain available.')
[void](Add-Button $networkTab 20 188 280 'Enable or disable in Windows...' {
    Invoke-UI {Start-Process -FilePath (Join-Path ([Environment]::SystemDirectory) 'control.exe') -ArgumentList 'ncpa.cpl'}
})
[void](Add-Widget $networkTab Label 20 235 975 65 'Disabling an adapter interrupts its traffic. Windows changes are outside LinkGuard backups and rollback.')
$backupButton=Add-Button $backupTab 20 25 166 'Back up JSON' {
    Invoke-UI {
        $saved=Invoke-Exclusive {
            $file=Save-Snapshot 'Manual backup'
            Write-Audit backup $null $file -Required
            $file
        }
        Show-Notice "Verified snapshot: $saved"
    }
}
$restoreButton=Add-Button $backupTab 200 25 166 'Restore JSON' {Invoke-UI {Show-Recovery} -Refresh}
$folderButton=Add-Button $backupTab 380 25 170 'Backup folder' {
    Invoke-UI {Initialize-Vault;Invoke-Item -LiteralPath $vault}
}
[void](Add-Widget $backupTab Label 20 86 990 110 "Snapshots store LinkGuard 3 blocks. Restore one reviewed change at a time.$nl Use trusted copies with original filenames. Checksums cannot authenticate the file source.$nl$nl$vault")
$auditButton=Add-Button $activityTab 20 25 160 'Audit log' {Invoke-UI {Show-Audit}}
[void](Add-Button $activityTab 195 25 165 'History' {
    Invoke-UI {
        $lines=foreach($e in ($lgSession.history | Sort-Object Token -Descending)){(Format-Change $e)+$nl}
        Show-Details 'Undo history / newest first' ($lines -join $nl)
    }
})
[void](Add-Widget $activityTab Label 20 78 975 80 'Audit log shows up to 250 recent events including rollbacks. History lists changes available to undo, newest first.')
$portableNames=Add-Choice $portableTab 14 12 275 @('Seleccionar perfil')
$portableNames.Items.Clear()
$recordButton=Add-Button $portableTab 305 9 170 'Grabar cambios' {Invoke-UI {Switch-Recording}}
$selectButton=Add-Button $portableTab 489 9 206 'Guardar reglas actuales' {Invoke-UI {Select-ProfileRules}}
$importButton=Add-Button $portableTab 710 9 151 'Importar JSON' {Invoke-UI {Import-Portable}}
$exportButton=Add-Button $portableTab 873 9 175 'Exportar JSON' {Invoke-UI {Export-Portable}}
$tabsLabel=Add-Widget $portableTab Label 14 50 1035 43 'Graba cambios confirmados o guarda una selección de reglas. Importar un perfil no modifica el firewall.'
$portableGrid=Add-Grid $portableTab 14 96 1035 213 @('Adaptador de origen|220','Dirección|100','Protocolo|95','Puerto|80','IP remota|226','Red|128','Estado|105')
$applyProfile=Add-Button $portableTab 14 327 216 'Asignar y aplicar perfil' {Invoke-UI {Show-PortablePlan} -Refresh}
[void](Add-Widget $portableTab Label 244 322 800 50 'Solo reglas propias. No se transfieren identificadores, bloqueos del adaptador, historial ni reglas de Windows.')
$portableNames.Add_SelectedIndexChanged({Invoke-UI {Show-PortableContents}})


$lastLabel=Add-Widget $main Label 15 650 1085 34
$undoButton=Add-Button $main 15 695 168 'Roll back last' {Invoke-UI {Request-Undo} -Refresh}
[void](Add-Widget $main Label 206 697 217 30 'Confirmation time (seconds)')
$timeoutBox=Add-Choice $main 425 699 105 @('60','90','120','180')
$lgSession.rows=@();$lgSession.history=@();$lgSession.lockedIds=@();$lgSession.skipped=0
$cards.Add_SelectedIndexChanged({Update-Grid})
$grid.Add_SelectedIndexChanged({Update-Buttons})
$grid.Add_DoubleClick({if($editButton.Enabled){$editButton.PerformClick()}})
$filter.Add_SelectedIndexChanged({Update-Grid})
$search.Add_TextChanged({Update-Grid})
$shared.Add_CheckedChanged({Update-Grid})
$main.Add_Shown({Invoke-UI {Update-Inventory};Invoke-UI {Update-PortableList $null}})
$main.Add_FormClosing({
    $pending=$lgSession.history[-1]
    if($pending -and !$pending.Confirmed -and $_.CloseReason -eq 'UserClosing'){
        if(!(Confirm-Step 'A change is still pending. Closing stops this session. Exit without recovery?')){
            $_.Cancel=$true
        }
    }
})
Update-Buttons
$area=[Windows.Forms.Screen]::PrimaryScreen.WorkingArea
$main.Size=[Drawing.Size]::new([math]::Min($main.Width,$area.Width),[math]::Min($main.Height,$area.Height))
try{[void]$main.ShowDialog()}finally{$main.Dispose();$font.Dispose()}
}
