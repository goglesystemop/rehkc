$ErrorActionPreference='Stop'
$u=[Text.UTF8Encoding]::new($false);[Console]::InputEncoding=$u;[Console]::OutputEncoding=$u;$OutputEncoding=$u
$raw=[Console]::In.ReadToEnd();if($raw.Length -gt 196608){throw 'Input budget'}
$q=ConvertFrom-Json $raw;if($q.schema -ne 'rea.lab-tools-request/1' -or $q.version -ne '1'){throw 'Bad schema'}
$op=[string]$q.operation;$pm=$q.parameters;$data=$null
function FSP([string]$p){
if([string]::IsNullOrEmpty($p) -or $p.Length -lt 3 -or $p.Length -gt 512){throw 'Bad path'}
if($p.Substring(0,2) -notmatch '^[A-Za-z]:$' -or [int][char]$p[2] -ne 92){throw 'Drive path required'}
if($p.IndexOf('/') -ge 0 -or $p.Substring(2).IndexOf(':') -ge 0){throw 'Bad sep/ADS'}
if($p.IndexOfAny([char[]]('*?"<>|'+[char]0+[char]10+[char]13)) -ge 0){throw 'Bad char'}
if($p -match '(?i:~|[. ]($|\\)|\\(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(\\.|\\|$)|\\\\)'){throw 'Noncanonical segment'}
$c=$p.TrimEnd('\');if($c.Length -eq 2){$c+='\'}
while($c.Length -gt 3){if(Test-Path -LiteralPath $c){if(((Get-Item -LiteralPath $c -Force).Attributes -band 1024) -ne 0){throw 'Reparse'}};$c=[IO.Path]::GetDirectoryName($c);if(!$c){break}}
[IO.Path]::GetFullPath($p)}
# HELPER:hash
function H256([string]$p){(Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash.ToLowerInvariant()}
# HELPER:state
function FST([string]$p){
if(!(Test-Path -LiteralPath $p)){return @{exists=$false;type='absent';size_bytes=$null;sha256=$null;mtime_utc=$null}}
$it=Get-Item -LiteralPath $p -Force;if(($it.Attributes -band 1024) -ne 0){throw 'Reparse'}
if($it.PSIsContainer){return @{exists=$true;type='directory';size_bytes=$null;sha256=$null;mtime_utc=$it.LastWriteTimeUtc.ToString('o')}}
@{exists=$true;type='file';size_bytes=[long]$it.Length;sha256=$(if($it.Length -le 67108864){H256 $p}else{$null});mtime_utc=$it.LastWriteTimeUtc.ToString('o')}}
# HELPER:write
$pr=@();if($null -ne $q.protected_paths){$pr=@($q.protected_paths|%{([string]$_).TrimEnd('\').ToLowerInvariant()})}
$ar=@();if($null -ne $q.allowed_write_roots){$ar=@($q.allowed_write_roots|%{([string]$_).TrimEnd('\').ToLowerInvariant()})}
function FUP([string]$a,[string]$b){($a -eq $b) -or $a.StartsWith($b+'\')}
function FAW([string]$p,[bool]$anc=$false){
$f=FSP $p;$n=if($f.Length -gt 3){$f.TrimEnd('\').ToLowerInvariant()}else{$f.ToLowerInvariant()}
if($n -match '^[a-z]:\\?$'){throw 'Root write'}
foreach($s in @('c:\windows','c:\program files','c:\program files (x86)','c:\programdata\ssh')){if(FUP $n $s){throw 'System path'}}
if($n.StartsWith('c:\programdata\rea-lab-')){throw 'Worker protected'}
foreach($x in $pr){if($x){if(FUP $n $x){throw 'Protected'};if($anc -and (FUP $x $n)){throw 'Protected ancestor'}}}
if($ar.Count -gt 0){$ok=$false;foreach($r in $ar){if($n -ne $r -and $n.StartsWith($r+'\')){$ok=$true;break}};if(!$ok){throw 'Outside root'}}
$f}
# HELPER:exec
function FCT([string]$s,[int]$l){if(!$s){$s=''};$b=$u.GetBytes($s);$h=[BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($b)).Replace('-','').ToLowerInvariant();@{t=$(if($b.Length -le $l){$s}else{$u.GetString($b,0,$l)});n=$b.Length;tr=($b.Length -gt $l);h=$h}}
function FRC([string]$e,[string]$a,[string]$wd,[int]$tm){
$i=[Diagnostics.ProcessStartInfo]::new($e,$a);$i.UseShellExecute=$false;$i.RedirectStandardOutput=$true;$i.RedirectStandardError=$true;$i.CreateNoWindow=$true;$i.StandardOutputEncoding=$u;$i.StandardErrorEncoding=$u
if($wd){$w=FSP $wd;if(!(Test-Path -LiteralPath $w -PathType Container)){throw 'No workdir'};$i.WorkingDirectory=$w}
$sw=[Diagnostics.Stopwatch]::StartNew();$s0=[DateTime]::UtcNow.ToString('o');$p=[Diagnostics.Process]::Start($i);$pv=[long]$p.Id
$ot=$p.StandardOutput.ReadToEndAsync();$et=$p.StandardError.ReadToEndAsync();$to=-not $p.WaitForExit($tm*1000)
if($to){try{& taskkill.exe /PID $pv /T /F 2>$null|Out-Null}catch{};try{if(!$p.HasExited){$p.Kill()}}catch{};[void]$p.WaitForExit(3000)}
$sw.Stop();$e0=[DateTime]::UtcNow.ToString('o');$ro='';$re='';try{if($ot.Wait(2000)){$ro=$ot.Result}}catch{};try{if($et.Wait(2000)){$re=$et.Result}}catch{}
$ec=$(if($to){$null}else{[int]$p.ExitCode});$p.Dispose();$co=FCT $ro 65536;$ce=FCT $re 32768
@{executable=$e;pid=$pv;working_dir=$i.WorkingDirectory;started_utc=$s0;ended_utc=$e0;elapsed_ms=[long]$sw.ElapsedMilliseconds;timed_out=$to;exit_code=$ec;stdout=$co.t;stdout_bytes=$co.n;stdout_truncated=$co.tr;stdout_sha256=$co.h;stderr=$ce.t;stderr_bytes=$ce.n;stderr_truncated=$ce.tr;stderr_sha256=$ce.h}}
# OP:lab_terminal_exec
if($op -ne 'lab_terminal_exec'){throw 'Op'}
$in=[string]$pm.interpreter;$tm=[int]$pm.timeout_seconds;if($tm -lt 1 -or $tm -gt 60){throw 'Timeout'}
if($in -eq 'powershell'){$r=FRC 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' ('-NoLogo -NoProfile -NonInteractive -EncodedCommand '+[string]$q.ps_encoded) ([string]$pm.working_dir) $tm}
elseif($in -eq 'cmd'){$tx=[string]$pm.input_text;if($tx.IndexOfAny([char[]]([char]0,[char]10,[char]13)) -ge 0){throw 'CMD multiline'};$r=FRC 'C:\Windows\System32\cmd.exe' ('/d /c '+$tx) ([string]$pm.working_dir) $tm}
else{throw 'Interpreter'}
$r.interpreter=$in;$data=$r
# OP:lab_tool_run
if($op -ne 'lab_tool_run'){throw 'Op'}
$e=FSP ([string]$q.resolved_executable);if(!(Test-Path -LiteralPath $e -PathType Leaf)){throw 'Missing exe'}
$eh=H256 $e
if($q.expected_executable_sha256 -and $eh -ne ([string]$q.expected_executable_sha256).ToLowerInvariant()){throw 'Executable SHA256 mismatch'}
$tm=[int]$pm.timeout_seconds;if($tm -lt 1 -or $tm -gt 60){throw 'Timeout'}
$r=FRC $e ([string]$q.arg_string) ([string]$pm.working_dir) $tm
$r.tool_id=[string]$pm.tool_id;$r.args=@($pm.args);$r.executable_sha256=$eh;$data=$r
# OP:lab_fs_list
if($op -ne 'lab_fs_list'){throw 'Op'}
$f=FSP ([string]$pm.path);$mx=[int]$pm.max_entries;if($mx -lt 1 -or $mx -gt 200){throw 'Max'}
if(!(Test-Path -LiteralPath $f -PathType Container)){throw 'No dir'}
$all=@(Get-ChildItem -LiteralPath $f -Force);$it=New-Object Collections.Generic.List[object]
for($i=0;$i -lt [Math]::Min($all.Count,$mx);$i++){$x=$all[$i];$k=if(($x.Attributes -band 1024) -ne 0){'reparse'}elseif($x.PSIsContainer){'directory'}else{'file'};$it.Add(@{name=$x.Name;path=$x.FullName;type=$k;size_bytes=$(if($k -eq 'file'){[long]$x.Length}else{$null});mtime_utc=$x.LastWriteTimeUtc.ToString('o')})}
$data=@{path=$f;entries=@($it.ToArray());total_count=[int]$all.Count;truncated=($all.Count -gt $mx)}
# OP:lab_fs_stat
if($op -ne 'lab_fs_stat'){throw 'Op'}
$f=FSP ([string]$pm.path);$st=FST $f;$at=$null;$ro=$null
if($st.exists){$x=Get-Item -LiteralPath $f -Force;$at=[string]$x.Attributes;$ro=(($x.Attributes -band 1) -ne 0)}
$st.path=$f;$st.attributes=$at;$st.readonly=$ro;$data=$st
# OP:lab_fs_read
if($op -ne 'lab_fs_read'){throw 'Op'}
$f=FSP ([string]$pm.path);$mx=[int]$pm.max_bytes;$en=[string]$pm.encoding;if($mx -lt 1 -or $mx -gt 65536){throw 'Max'}
$st=FST $f;if(!$st.exists -or $st.type -ne 'file'){throw 'No file'}
$fs=[IO.File]::OpenRead($f);try{$tr=[int][Math]::Min([long]$mx,$fs.Length);$b=New-Object byte[] $tr;$rd=0;while($rd -lt $tr){$n=$fs.Read($b,$rd,$tr-$rd);if($n -le 0){break};$rd+=$n}}finally{$fs.Dispose()}
if($rd -lt $b.Length){$b=$b[0..($rd-1)]}
$ct=if($en -eq 'base64'){[Convert]::ToBase64String($b)}elseif($en -eq 'utf8'){$u.GetString($b)}else{throw 'Enc'}
$data=@{path=$f;encoding=$en;bytes_read=[int]$rd;file_size=$st.size_bytes;truncated=($st.size_bytes -gt $rd);sha256=$st.sha256;content=$ct}
# OP:lab_fs_hash
if($op -ne 'lab_fs_hash'){throw 'Op'}
$f=FSP ([string]$pm.path);$st=FST $f;if(!$st.exists -or $st.type -ne 'file'){throw 'No file'}
if($null -eq $st.sha256){throw 'Too large'}
$data=@{path=$f;size_bytes=$st.size_bytes;sha256=$st.sha256;mtime_utc=$st.mtime_utc}
# OP:lab_fs_write
if($op -ne 'lab_fs_write'){throw 'Op'}
$f=FAW ([string]$pm.path) $false;$en=[string]$pm.encoding;$ov=[bool]$pm.overwrite
$b=if($en -eq 'base64'){[Convert]::FromBase64String([string]$pm.content)}elseif($en -eq 'utf8'){$u.GetBytes([string]$pm.content)}else{throw 'Enc'}
if($b.Length -gt 65536){throw 'Too big'};$bf=FST $f
if($bf.exists -and $bf.type -eq 'directory'){throw 'Is dir'};if($bf.exists -and !$ov){throw 'Exists'}
$par=[IO.Path]::GetDirectoryName($f);if(!(Test-Path -LiteralPath $par)){[void](FAW $par $false);[void](New-Item -ItemType Directory -Path $par -Force)}
[IO.File]::WriteAllBytes($f,$b);$data=@{path=$f;bytes_written=[int]$b.Length;before=$bf;after=(FST $f)}
# OP:lab_fs_copy
if($op -ne 'lab_fs_copy'){throw 'Op'}
$s=FSP ([string]$pm.source_path);$d=FAW ([string]$pm.dest_path) $false;$ov=[bool]$pm.overwrite
$ss=FST $s;if(!$ss.exists -or $ss.type -ne 'file'){throw 'No src'};$db=FST $d
if($db.exists -and $db.type -eq 'directory'){throw 'Dest dir'};if($db.exists -and !$ov){throw 'Exists'}
$par=[IO.Path]::GetDirectoryName($d);if(!(Test-Path -LiteralPath $par)){[void](FAW $par $false);[void](New-Item -ItemType Directory -Path $par -Force)}
[IO.File]::Copy($s,$d,$ov);$data=@{source_path=$s;dest_path=$d;source=$ss;dest_before=$db;dest_after=(FST $d)}
# OP:lab_fs_move
if($op -ne 'lab_fs_move'){throw 'Op'}
$s=FAW ([string]$pm.source_path) $true;$d=FAW ([string]$pm.dest_path) $false;$ov=[bool]$pm.overwrite
$sb=FST $s;if(!$sb.exists -or $sb.type -ne 'file'){throw 'No src'};$db=FST $d
if($db.exists -and $db.type -eq 'directory'){throw 'Dest dir'};if($db.exists -and !$ov){throw 'Exists'}
$par=[IO.Path]::GetDirectoryName($d);if(!(Test-Path -LiteralPath $par)){[void](FAW $par $false);[void](New-Item -ItemType Directory -Path $par -Force)}
if($db.exists){[IO.File]::Delete($d)};[IO.File]::Move($s,$d)
$data=@{source_path=$s;dest_path=$d;source_before=$sb;source_after=(FST $s);dest_before=$db;dest_after=(FST $d)}
# OP:lab_fs_remove
if($op -ne 'lab_fs_remove'){throw 'Op'}
$f=FAW ([string]$pm.path) $true;$bf=FST $f;if(!$bf.exists){throw 'Missing'}
if($bf.type -eq 'file'){[IO.File]::Delete($f)}elseif($bf.type -eq 'directory'){if(@(Get-ChildItem -LiteralPath $f -Force).Count -gt 0){throw 'Not empty'};[IO.Directory]::Delete($f,$false)}
$data=@{path=$f;before=$bf;after=(FST $f)}
# OP:lab_tools_discover
if($op -ne 'lab_tools_discover'){throw 'Op'}
$dp=$q.dp
function TR([string]$p){$l=$p.Trim(' "\').ToLowerInvariant();if($l -match $dp.bad_re){return 0};foreach($r in $dp.roots){if($l -eq $r -or $l.StartsWith("$r\")){return 1}};$l -match $dp.root_re}
$mp=@();try{foreach($d in ((Get-ItemProperty -LiteralPath $dp.env_key).Path -split ';')){$d=$d.Trim(' "\');if($d.Length -gt 2 -and (TR $d) -and [IO.Directory]::Exists($d)){$mp+=$d}}}catch{}
$rg=@();foreach($k in $dp.reg_keys){foreach($v in (Get-ItemProperty -Path $k -ErrorAction SilentlyContinue)){$l="$($v.InstallLocation)".Trim(' "\');if($l.Length -gt 2 -and (TR $l)){$rg+=@{n="$($v.DisplayName)".ToLowerInvariant();l=$l;v="$($v.DisplayVersion)"}}}}
$it=@();foreach($en in $q.catalog){
$cs=@();$fp=$fs=$fv=$fh=$null;$sn=@{};$cd=@();foreach($cp in @($en.paths)){$cd+=@{p="$cp";s='catalog_literal';v=''}}
if($en.exe_names -and $en.reg_hints){foreach($r in $rg){$hm=0;foreach($h in $en.reg_hints){if($r.n.Contains($h)){$hm=1;break}};if($hm){foreach($e in $en.exe_names){foreach($sb in $dp.subdirs){$c=if($sb){"$($r.l)\$sb\$e"}else{"$($r.l)\$e"};if([IO.File]::Exists($c)){$cd+=@{p=$c;s='uninstall_registry';v=$r.v}}}}}}}
foreach($d in $mp){foreach($e in $en.exe_names){$c="$d\$e";if([IO.File]::Exists($c)){$cd+=@{p=$c;s='trusted_path';v=''}}}}
$bl=0;foreach($ci in $cd){$p=$ci.p;$pk=$p.ToLowerInvariant();if($sn[$pk]){continue};$sn[$pk]=1;$w=@{path=$p;state='unavailable';source=$ci.s};try{$x=FSP $p;if([IO.File]::Exists($x)){$f=Get-Item -LiteralPath $x -Force;$o=[IO.File]::OpenRead($x);try{$mz=($o.ReadByte()-eq 77 -and $o.ReadByte()-eq 90)}finally{$o.Dispose()};if(($f.Attributes -band 1024)-eq 0 -and $mz){$w.path=$x;$w.state='available';$w.size_bytes=[long]$f.Length;$w.version="$($f.VersionInfo.FileVersion)";if($f.Length -le 67108864){$w.sha256=H256 $x};if(!$fp){$fp=$x;$fs=$ci.s;$fv=if($w.version){$w.version}else{$ci.v};$fh=$w.sha256}}else{$w.state='blocked';$bl=1}}}catch{$w.state='blocked';$bl=1};$cs+=$w}
$it+=@{id="$($en.id)";category="$($en.category)";state=if($fp){'available'}elseif($bl){'blocked'}else{'unavailable'};resolved_path=$fp;discovery_source=$fs;version=$fv;sha256=$fh;candidates=$cs}}
$data=@{tools=$it;runtime_executed=$false}
# FOOTER
$resp=@{schema='rea.lab-tools-response/1';version='1';operation=$op;operation_id=[string]$q.operation_id;nonce=[string]$q.nonce;echo=[string]$q.echo;observed_utc=[DateTime]::UtcNow.ToString('o');host_name=$env:COMPUTERNAME;account=[Security.Principal.WindowsIdentity]::GetCurrent().Name;elevated=([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(544);powershell_version=$PSVersionTable.PSVersion.ToString();data=$data}
[Console]::Write((ConvertTo-Json -InputObject $resp -Depth 12 -Compress))
