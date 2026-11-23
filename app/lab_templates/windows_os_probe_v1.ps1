# Fixed, reviewed, strictly read-only Windows guest OS identity & package-manager probe.
$ErrorActionPreference='Stop'
$u=[Text.UTF8Encoding]::new($false);[Console]::InputEncoding=$u;[Console]::OutputEncoding=$u;$OutputEncoding=$u
$raw=[Console]::In.ReadToEnd();if($raw.Length -gt 8192){throw 'Input budget'}
$q=ConvertFrom-Json -InputObject $raw
if($q.schema -ne 'rea.lab-os-probe-query/1' -or [string]::IsNullOrEmpty($q.nonce)){throw 'Bad query'}
$errs=New-Object Collections.Generic.List[string]
$complete=$true
function Safe-File([string]$p){
    if([string]::IsNullOrEmpty($p) -or $p.Length -lt 3){return $null}
    if(!(Test-Path -LiteralPath $p -PathType Leaf)){return $null}
    $c=$p
    while($c.Length -gt 3){
        $it=Get-Item -LiteralPath $c -Force -ErrorAction SilentlyContinue
        if($null -eq $it -or (($it.Attributes -band 1024) -ne 0)){return $null}
        $c=[IO.Path]::GetDirectoryName($c);if(!$c){break}
    }
    return $p
}
$os=$null;$sys=$null;$cv=$null
try{$os=Get-CimInstance Win32_OperatingSystem -OperationTimeoutSec 10}catch{$complete=$false;$errs.Add('Win32_OperatingSystem failed')}
try{$sys=Get-CimInstance Win32_ComputerSystem -OperationTimeoutSec 10}catch{$errs.Add('Win32_ComputerSystem failed')}
try{$cv=Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction Stop}catch{$errs.Add('Registry CurrentVersion unavailable')}
$arch=$env:PROCESSOR_ARCHITEW6432;if(!$arch){$arch=$env:PROCESSOR_ARCHITECTURE}
$ubr=$null;if($null -ne $cv -and $null -ne $cv.UBR){try{$ubr=[int]$cv.UBR}catch{}}
$pt=$null;if($null -ne $os -and $null -ne $os.ProductType){try{$pt=[int]$os.ProductType}catch{}}
$pms=@{}
$wgPaths=@('C:\Program Files\WindowsApps\winget.exe')
if(![string]::IsNullOrEmpty($env:LOCALAPPDATA)){$wgPaths=@((Join-Path $env:LOCALAPPDATA 'Microsoft\WindowsApps\winget.exe'))+$wgPaths}
$scPaths=@('C:\ProgramData\scoop\shims\scoop.cmd')
if(![string]::IsNullOrEmpty($env:USERPROFILE)){$scPaths=@((Join-Path $env:USERPROFILE 'scoop\shims\scoop.cmd'))+$scPaths}
$pmDefs=@(
    @{id='choco';paths=@('C:\ProgramData\chocolatey\bin\choco.exe')},
    @{id='winget';paths=$wgPaths},
    @{id='scoop';paths=$scPaths}
)
foreach($pm in $pmDefs){
    $found=$null
    foreach($cand in $pm.paths){$ok=Safe-File $cand;if($ok){$found=$ok;break}}
    $pms[$pm.id]=@{available=($null -ne $found);path=$found}
}
$data=@{
    os='Windows'
    caption=$(if($null -ne $os){[string]$os.Caption}else{$null})
    version=$(if($null -ne $os){[string]$os.Version}else{$null})
    build=$(if($null -ne $os){[string]$os.BuildNumber}elseif($null -ne $cv){[string]$cv.CurrentBuildNumber}else{$null})
    ubr=$ubr
    product_type=$pt
    os_architecture=$(if($null -ne $os){[string]$os.OSArchitecture}else{$null})
    architecture=[string]$arch
    product_name=$(if($null -ne $cv -and $null -ne $cv.ProductName){[string]$cv.ProductName}else{$null})
    edition_id=$(if($null -ne $cv -and $null -ne $cv.EditionID){[string]$cv.EditionID}else{$null})
    display_version=$(if($null -ne $cv -and $null -ne $cv.DisplayVersion){[string]$cv.DisplayVersion}else{$null})
    release_id=$(if($null -ne $cv -and $null -ne $cv.ReleaseId){[string]$cv.ReleaseId}else{$null})
    host_name=[string]$env:COMPUTERNAME
    cpu_count=$(if($null -ne $sys){[long]$sys.NumberOfLogicalProcessors}else{$null})
    ram_bytes=$(if($null -ne $sys){[long]$sys.TotalPhysicalMemory}else{$null})
    account=[Security.Principal.WindowsIdentity]::GetCurrent().Name
    elevated=([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(544)
    package_managers=$pms
}
$resp=@{
    schema='rea.lab-os-probe/1'
    nonce=[string]$q.nonce
    echo=[string]$q.echo
    observed_utc=[DateTime]::UtcNow.ToString('o')
    powershell_version=$PSVersionTable.PSVersion.ToString()
    powershell_edition=[string]$PSVersionTable.PSEdition
    data=$data
    coverage=@{complete=$complete;truncated=$false;errors=@($errs.ToArray())}
}
[Console]::Write((ConvertTo-Json -InputObject $resp -Depth 10 -Compress))
