$ErrorActionPreference='Stop'
$u=[Text.UTF8Encoding]::new($false);[Console]::InputEncoding=$u;[Console]::OutputEncoding=$u;$OutputEncoding=$u
$raw=[Console]::In.ReadToEnd();if($raw.Length -gt 262144){throw 'Input budget'}
$q=ConvertFrom-Json $raw
if($q.schema -ne 'rea.x64dbg-gui-request/1' -or $q.version -ne '1'){throw 'Bad schema'}
$py='C:\Python313\python.exe'
if(!(Test-Path -LiteralPath $py -PathType Leaf)){throw 'Python313 unavailable'}
$sid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$dir=Join-Path $env:LOCALAPPDATA 'Temp\REA-X64DBG-GUI-BROKER'
if(!(Test-Path -LiteralPath $dir)){[void](New-Item -ItemType Directory -Path $dir -Force)}
& icacls.exe $dir /inheritance:r /grant:r "*${sid}:(OI)(CI)F" 2>$null | Out-Null
$bp=Join-Path $dir ('broker_'+[string]$q.broker_sha256.Substring(0,16)+'.py')
if(!(Test-Path -LiteralPath $bp -PathType Leaf)){
  if(![string]::IsNullOrEmpty([string]$q.broker_gz_b64)){
    $gz=[Convert]::FromBase64String([string]$q.broker_gz_b64)
    $gs=[IO.Compression.GzipStream]::new([IO.MemoryStream]::new($gz),[IO.Compression.CompressionMode]::Decompress)
    $ms=[IO.MemoryStream]::new();$gs.CopyTo($ms);$gs.Dispose();$bb=$ms.ToArray();$ms.Dispose()
  }elseif(![string]::IsNullOrEmpty([string]$q.broker_b64)){
    $bb=[Convert]::FromBase64String([string]$q.broker_b64)
  }else{throw 'Broker missing'}
  [IO.File]::WriteAllBytes($bp,$bb)
}
$bh=(Get-FileHash -LiteralPath $bp -Algorithm SHA256).Hash.ToLowerInvariant()
if($bh -ne [string]$q.broker_sha256){throw 'Broker SHA256 mismatch'}
$pi=[Diagnostics.ProcessStartInfo]::new($py,'"'+$bp+'"')
$pi.UseShellExecute=$false;$pi.RedirectStandardInput=$true;$pi.RedirectStandardOutput=$true;$pi.RedirectStandardError=$true;$pi.CreateNoWindow=$true
$pi.StandardOutputEncoding=$u;$pi.StandardErrorEncoding=$u
$p=[Diagnostics.Process]::Start($pi)
$inJson=ConvertTo-Json -InputObject $q.broker_request -Depth 12 -Compress
$sw=[IO.StreamWriter]::new($p.StandardInput.BaseStream,$u);$sw.Write($inJson);$sw.Flush();$sw.Dispose()
$ot=$p.StandardOutput.ReadToEndAsync();$et=$p.StandardError.ReadToEndAsync()
$tm=[int]$q.timeout_seconds;if($tm -lt 5 -or $tm -gt 120){$tm=60}
if(-not $p.WaitForExit($tm*1000)){try{$p.Kill()}catch{};throw 'Broker timeout'}
$ro=$ot.Result;$re=$et.Result;$ec=[int]$p.ExitCode;$p.Dispose()
if($ec -ne 0){$tail=if($re.Length -gt 1200){$re.Substring($re.Length-1200)}else{$re};throw ('Broker exit '+$ec+': '+$tail)}
$data=ConvertFrom-Json -InputObject $ro
$resp=@{
  schema='rea.x64dbg-gui-response/1'
  version='1'
  operation=[string]$q.operation
  operation_id=[string]$q.operation_id
  nonce=[string]$q.nonce
  echo=[string]$q.echo
  observed_utc=[DateTime]::UtcNow.ToString('o')
  host_name=$env:COMPUTERNAME
  account=[Security.Principal.WindowsIdentity]::GetCurrent().Name
  user_sid=$sid
  elevated=([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(544)
  broker_sha256=$bh
  data=$data
}
[Console]::Write((ConvertTo-Json -InputObject $resp -Depth 16 -Compress))
