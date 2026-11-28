$ErrorActionPreference='Stop'
$u=[Text.UTF8Encoding]::new($false);[Console]::InputEncoding=$u;[Console]::OutputEncoding=$u;$OutputEncoding=$u
$raw=[Console]::In.ReadToEnd();if($raw.Length -gt 8192){throw 'B'}
$q=ConvertFrom-Json $raw;if($q.schema -ne 'rea.lab-worker-discover-query/1' -or !$q.nonce){throw 'Q'}
$me=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
function H256([string]$p){(Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash.ToLowerInvariant()}
function OK([string]$p,[int]$d=0){
if($d){if(![IO.Directory]::Exists($p)){return 0}}elseif(![IO.File]::Exists($p)){return 0}
$c=$p;while($c.Length -gt 3){if(Test-Path -LiteralPath $c){if(((Get-Item -LiteralPath $c -Force).Attributes -band 1024) -ne 0){return 0}};$c=[IO.Path]::GetDirectoryName($c);if(!$c){break}}
try{$s=(Get-Acl -LiteralPath $p).GetOwner([Security.Principal.SecurityIdentifier]).Value;$s -eq 'S-1-5-18' -or $s -eq 'S-1-5-32-544' -or $s -eq $me}catch{0}}
$roots=@();$seen=@{}
foreach($s in @(Get-CimInstance Win32_Service -Filter "Name LIKE 'REA-Lab%'" -ErrorAction SilentlyContinue)){if($s.PathName -match '(?i)([A-Z]:\\ProgramData\\REA-Lab-[a-f0-9]{32})'){$rt=$Matches[1];$k=$rt.ToLowerInvariant();if(!$seen[$k] -and (OK $rt 1)){$seen[$k]=1;$roots+=$rt}}}
$cs=@();$ci=0;$pp='import json,sys;from pathlib import Path;r=Path(sys.argv[1]);sys.path.insert(0,str(r/"runtime/app"));from rea_lab_protocol import LabTransport;print(json.dumps(LabTransport(**json.loads((r/"client/client.json").read_text())).call("capabilities",{},timeout=5),ensure_ascii=True))'
foreach($rt in $roots){if(++$ci -gt 6){break}
$mf="$rt\manifest.json";$cf="$rt\client\client.json";$py="$rt\runtime\python.exe";$ap="$rt\runtime\app\rea_lab_protocol.py"
if(!(OK $mf) -or !(OK $py)){continue}
$w=@{root=$rt;ready=$false;relay_present=$false;services=@{};scm_verified=$true}
try{
$w.manifest_sha256=H256 $mf;$m=ConvertFrom-Json ([IO.File]::ReadAllText($mf,$u))
$w.pair="$($m.pair)";$w.test_profile=[bool]$m.test_profile;$w.analysis_profile=$m.analysis_profile;$w.source_input_sha256=$m.source_input_sha256
if($m.roles){foreach($n in @('control','executor')){$rd=$m.roles.$n;if($rd -and $rd.name){$sv=Get-Service -Name "$($rd.name)" -ErrorAction SilentlyContinue;$w.services[$n]=@{name="$($rd.name)";status=if($sv){"$($sv.Status)"}else{'NotFound'}}}}}
$rf="$rt\runtime\app\rea_lab_ssh_relay.py";if(OK $rf){$w.relay_present=$true;$w.relay_sha256=H256 $rf}
$hf="$rt\runtime\app\rea_lab_windows_hash.py";if(OK $hf){$w.hash_helper_sha256=H256 $hf}
if((OK $cf) -and (OK $ap)){
$w.client_profile_sha256=H256 $cf
$si=[Diagnostics.ProcessStartInfo]::new($py,('-I -S -B -c "'+$pp.Replace('"','\"')+'" "'+$rt+'"'))
$si.UseShellExecute=0;$si.RedirectStandardOutput=1;$si.RedirectStandardError=1;$si.CreateNoWindow=1;$si.StandardOutputEncoding=$u
$pr=[Diagnostics.Process]::Start($si);$ot=$pr.StandardOutput.ReadToEndAsync();$et=$pr.StandardError.ReadToEndAsync()
if($pr.WaitForExit(10000) -and $pr.ExitCode -eq 0){$cp=ConvertFrom-Json $ot.Result;$w.expected_worker_id="$($cp.worker_id)";$w.expected_machine_id="$($cp.machine_id)";$w.expected_worker_manifest="$($cp.manifest_sha256)";$w.ready=($cp.readiness.ready -and !$cp.readiness.draining)}
else{try{if(!$pr.HasExited){$pr.Kill()}}catch{};$w.error='Pipe offline'}
$pr.Dispose()
}else{$w.error='client/ACL'}
}catch{$w.error=$_.Exception.Message}
$cs+=$w
}
$ho=@{os='Windows';architecture=$env:PROCESSOR_ARCHITECTURE;host_name=$env:COMPUTERNAME;account=$env:USERNAME}
[Console]::Write((ConvertTo-Json @{schema='rea.lab-worker-discover/1';nonce="$($q.nonce)";echo="$($q.echo)";observed_utc=[DateTime]::UtcNow.ToString('o');powershell_version="$($PSVersionTable.PSVersion)";host_os=$ho;candidates=$cs} -Depth 12 -Compress))
