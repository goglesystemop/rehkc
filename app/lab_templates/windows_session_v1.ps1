# Fixed, reviewed read-only Windows interactive session observer. Never runs commands or starts sessions.
$ErrorActionPreference = 'Stop'
$utf8 = New-Object System.Text.UTF8Encoding($false)
[Console]::InputEncoding = $utf8
[Console]::OutputEncoding = $utf8
$OutputEncoding = $utf8
$raw = [Console]::In.ReadToEnd()
if ($raw.Length -gt 8192) { throw 'Input budget exceeded' }
$request = ConvertFrom-Json -InputObject $raw
if ($request.schema -ne 'rea.lab-session-query/1') { throw 'Invalid fixed session observer request' }
$errors = New-Object System.Collections.Generic.List[string]
$complete = $true
$console_user = $null
$console_observed = $false
try {
    $system = Get-CimInstance Win32_ComputerSystem -OperationTimeoutSec 5
    $console_observed = $true
    if ($null -ne $system -and -not [string]::IsNullOrWhiteSpace([string]$system.UserName)) {
        $console_user = [string]$system.UserName
    }
} catch {
    $complete = $false
    $errors.Add('console_query_failed')
}
$session_ids = New-Object System.Collections.Generic.List[long]
$explorer_observed = $false
try {
    $found = @(Get-Process -Name explorer -ErrorAction Stop)
    $explorer_observed = $true
    foreach ($proc in $found) {
        $sid = [long]$proc.SessionId
        if ($sid -gt 0 -and -not $session_ids.Contains($sid) -and $session_ids.Count -lt 32) {
            $session_ids.Add($sid)
        }
    }
} catch {
    if ($_.FullyQualifiedErrorId -like 'NoProcessFoundForGivenName*') {
        $explorer_observed = $true
    } else {
        $complete = $false
        $errors.Add('explorer_query_failed')
    }
}
$response = @{
    schema = 'rea.lab-session-observation/1'
    nonce = [string]$request.nonce
    echo = [string]$request.echo
    observed_utc = [DateTime]::UtcNow.ToString('o')
    powershell_version = $PSVersionTable.PSVersion.ToString()
    powershell_edition = [string]$PSVersionTable.PSEdition
    data = @{
        console_user = $console_user
        console_observed = $console_observed
        interactive_session_ids = @($session_ids.ToArray())
        explorer_observed = $explorer_observed
    }
    coverage = @{
        complete = $complete
        truncated = $false
        errors = @($errors.ToArray())
    }
}
[Console]::Write((ConvertTo-Json -InputObject $response -Depth 8 -Compress))
