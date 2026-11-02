# W1 fixed, reviewed observer. Never invoke discovered programs or evaluate input.
$ErrorActionPreference = 'Stop'
$utf8 = New-Object System.Text.UTF8Encoding($false)
[Console]::InputEncoding = $utf8
[Console]::OutputEncoding = $utf8
$OutputEncoding = $utf8
$raw = [Console]::In.ReadToEnd()
if ($raw.Length -gt 65536) { throw 'Input budget exceeded' }
$request = ConvertFrom-Json -InputObject $raw
if ($request.schema -ne 'rea.lab-query/1' -or $request.section -notin @('host','tools','services','processes')) { throw 'Invalid fixed observer request' }
$errors = New-Object System.Collections.Generic.List[string]
$truncated = $false
$complete = $true
$data = @{}
function Safe-Item([string]$path) {
    if ($path.Length -lt 3 -or $path.Substring(0,2) -notmatch '^[A-Za-z]:$' -or [int][char]$path[2] -ne 92 -or $path.Contains('..') -or $path.IndexOfAny([char[]]'*?') -ge 0) { throw 'Unsafe literal path' }
    $cursor = $path
    while ($cursor.Length -gt 3) {
        try { $item = Get-Item -LiteralPath $cursor -Force -ErrorAction Stop }
        catch [System.Management.Automation.ItemNotFoundException] { return $null }
        if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'Reparse path refused' }
        $cursor = [IO.Path]::GetDirectoryName($cursor)
    }
    return Get-Item -LiteralPath $path -Force -ErrorAction Stop
}
if ($request.section -eq 'host') {
    try {
        $os = Get-CimInstance Win32_OperatingSystem -OperationTimeoutSec 10
        $system = Get-CimInstance Win32_ComputerSystem -OperationTimeoutSec 10
        $drive = Get-PSDrive -Name ($env:SystemDrive.TrimEnd(':'))
        $arch = $env:PROCESSOR_ARCHITEW6432
        if (-not $arch) { $arch = $env:PROCESSOR_ARCHITECTURE }
        $data = @{ os='Windows'; caption=[string]$os.Caption; version=[string]$os.Version; build=[string]$os.BuildNumber;
            architecture=[string]$arch; cpu_count=[long]$system.NumberOfLogicalProcessors; ram_bytes=[long]$system.TotalPhysicalMemory;
            free_disk_bytes=[long]$drive.Free; disk_scope=[string]$env:SystemDrive; gpu=@(); account=[Security.Principal.WindowsIdentity]::GetCurrent().Name;
            elevated=([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) }
        try { $data.gpu = @(Get-CimInstance Win32_VideoController -OperationTimeoutSec 5 | Select-Object -First 8 | ForEach-Object { @{name=[string]$_.Name; reported_ram_bytes=[long]$_.AdapterRAM} }) }
        catch { $errors.Add('GPU metadata blocked or unavailable') }
    } catch { $complete=$false; $errors.Add('Host metadata query failed') }
}
if ($request.section -eq 'tools') {
    $items = New-Object System.Collections.Generic.List[object]
    $remaining = [long]$request.budgets.hash_total_bytes
    foreach ($tool in $request.catalog.tools) {
        $candidates = New-Object System.Collections.Generic.List[object]
        foreach ($path in $tool.paths) {
            $row = @{ path=[string]$path; state='unknown'; reason=''; size_bytes=$null; version=$null; sha256=$null; hash_state='unknown' }
            try {
                $file = Safe-Item $path
                if ($null -eq $file) { $row.state='unavailable'; $row.reason='not_found_in_catalog_scope' }
                elseif ($file.PSIsContainer) { $row.reason='candidate_is_directory' }
                else {
                    $row.state='metadata_observed'; $row.size_bytes=[long]$file.Length; $row.version=[string]$file.VersionInfo.FileVersion
                    if ($file.Length -le [long]$request.budgets.hash_file_bytes -and $file.Length -le $remaining) {
                        try {
                            $beforeLength=$file.Length; $beforeWrite=$file.LastWriteTimeUtc
                            $row.sha256=(Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
                            $remaining -= $beforeLength
                            $after=Get-Item -LiteralPath $path -Force
                            if ($after.Length -ne $beforeLength -or $after.LastWriteTimeUtc -ne $beforeWrite) { $row.sha256=$null; $row.reason='changed_during_hash' }
                            else { $row.hash_state='metadata_observed' }
                        } catch { $row.sha256=$null; $row.reason='hash_blocked' }
                    } else { $row.reason='hash_budget_exceeded' }
                }
            } catch [System.UnauthorizedAccessException] { $row.state='blocked'; $row.reason='access_denied' }
            catch [System.Security.SecurityException] { $row.state='blocked'; $row.reason='access_denied' }
            catch { $row.state='blocked'; $row.reason='path_refused_or_inaccessible: '+$_.FullyQualifiedErrorId }
            $candidates.Add($row)
        }
        $states=@($candidates | ForEach-Object { $_.state })
        $state='unknown'
        if ($states -contains 'metadata_observed') { $state='metadata_observed' }
        elseif ($states -contains 'blocked') { $state='blocked' }
        elseif ($states.Count -gt 0 -and @($states | Where-Object { $_ -ne 'unavailable' }).Count -eq 0) { $state='unavailable' }
        $items.Add(@{id=[string]$tool.id; state=$state; candidates=@($candidates.ToArray())})
    }
    $data=@{items=@($items.ToArray()); search_scope='approved_literal_candidates_only'; runtime_verified=$false}
}
if ($request.section -eq 'services') {
    $items=New-Object System.Collections.Generic.List[object]
    foreach ($name in $request.catalog.services) {
        $row=@{id=[string]$name; state='unknown'; status=$null; start_type=$null; account=$null}
        try {
            $service=Get-CimInstance Win32_Service -Filter ("Name='"+$name+"'") -OperationTimeoutSec 5
            if ($null -eq $service) { $row.state='unavailable' }
            else { $row.state='metadata_observed'; $row.status=[string]$service.State; $row.start_type=[string]$service.StartMode; $row.account=[string]$service.StartName }
        } catch { $row.state='blocked' }
        $items.Add($row)
    }
    $data=@{items=@($items.ToArray())}
}
if ($request.section -eq 'processes') {
    $items=New-Object System.Collections.Generic.List[object]
    $count=0
    foreach ($name in $request.catalog.processes) {
        $rows=New-Object System.Collections.Generic.List[object]
        $state='unknown'
        try {
            $found=@(Get-Process -Name $name -ErrorAction Stop)
            $state='unavailable'
            foreach ($process in $found) {
                if ($count -ge 256) { $truncated=$true; break }
                $start=$null
                $image=$null
                try { $start=$process.StartTime.ToUniversalTime().ToString('o') } catch { }
                try { $image=$process.Path } catch { }
                $rows.Add(@{pid=[long]$process.Id; name=[string]$process.ProcessName; session_id=[long]$process.SessionId; started_utc=$start; image_path=$image})
                $count++
                $state='metadata_observed'
            }
        } catch {
            if ($_.FullyQualifiedErrorId -like 'NoProcessFoundForGivenName*') { $state='unavailable' }
            else { $state='blocked' }
        }
        $items.Add(@{id=[string]$name; state=$state; processes=@($rows.ToArray())})
    }
    $data=@{items=@($items.ToArray())}
}
$response=@{schema='rea.lab-observation/1';section=[string]$request.section;nonce=[string]$request.nonce;
    echo=[string]$request.echo;observed_utc=[DateTime]::UtcNow.ToString('o');powershell_version=$PSVersionTable.PSVersion.ToString();
    powershell_edition=[string]$PSVersionTable.PSEdition;data=$data;coverage=@{complete=$complete;truncated=$truncated;errors=@($errors.ToArray())}}
[Console]::Write((ConvertTo-Json -InputObject $response -Depth 12 -Compress))
