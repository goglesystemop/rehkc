# W1 — Salt okunur Windows Lab Registry ve SSH Inventory

**W1 uygulama durumu:** metadata-only modüller/CLI, schema, durable görevler ve
gerçek Windows PowerShell 5.1 doğrulaması eklendi; ayrıntılar
[WINDOWS-LAB-W1.md](WINDOWS-LAB-W1.md). Aşağıdaki metin `ab5ca70` ile onaylanan
uygulama sözleşmesidir; ileriki zamanla yazılmış dosya/faz tanımları tarihsel
planı korur. Endpoint+credential referanslarıyla alias olmadan erişim de desteklenir.
Gözlem bitmişse resume onu yeniden çalıştırmaz; TTL güncel uygunluk view'ında
ayrıca denetlenir. Kaynak başlangıcı `ab5ca70` olarak doğrulandı.
[Mimari](WINDOWS-LAB-ARCHITECTURE.md) ve [araç matrisi](WINDOWS-LAB-TOOLS.md)
bu işin kapsam/izin sınırlarıdır.

## 1. Amaç ve ilk çalışan dilim

REA mevcut Windows lab'a mevcut SSH yetkisiyle bağlanıp OS/build/arch, erişilebilir
kaynaklar, kurulu araç metadata'sı ve sınırlı service/process durumunu çıkarsın.
Kaynak/yetki/araç gereksinimlerini birleştirerek kanıt referanslı **uygun / eksik /
belirsiz** raporu üretsin. Eksik tool otomatik kurulmaz; sonraki typed preparation
task'ının ihtiyacı olarak raporlanır. İlk E2E işi bir **laboratuvar uygunluk görevi**,
henüz yeni bir Windows-native executable analizi değildir.

Kurulum, servis start/stop/install, registry write, file transfer, GUI, driver,
debug/attach, paket update, reboot, VM/snapshot/ağ değişikliği ve bilinmeyen EXE
yürütmesi bu ilk fazın dışında. Salt okunur gözlem sırasında OS audit/log ve
geçici SSH/PowerShell process'leri oluşabilir; makine bit düzeyinde değişmez denmez.

## 2. Dosyalar ve sorumluluklar

| Önerilen yeni dosya | Sorumluluk / sınır |
|---|---|
| `app/rea_lab_registry.py` | Sürüm kontrollü profile/schema, stable lab/machine ID, endpoint/auth ref, snapshot normalize/freshness. Envanter evidence'dan okunur; ikinci görev DB'si yok |
| `app/rea_lab_ssh.py` | Sadece izinli read templates; existing SSH alias/host-key validation, bounded I/O, typed response. `run_command(text)` gibi halka açık bir araç yok |
| `app/lab_templates/windows_inventory_v1.ps1` | İncelenmiş sabit PowerShell; sürüm/hash ile pin. Typed `section` ve catalog verisini JSON olarak alır, literal metadata sorgular; expression/command üretmez |
| `app/rea_lab_manager.py` | `OperationRegistry` için beş dar operation, discovery/recover hooks, gereksinim uygunluğu, evidence atıfları. İkinci scheduler/LLM döngüsü yazmaz |
| `app/rea_lab_manage.py` | Opt-in CLI; immutable request file + profile → RunCoordinator/TaskStore/EvidenceStore; JSON rapor ve aynı RUN_ID resume |
| `docs/examples/windows-lab-profile.example.json` | Secret içermeyen örnek ve şema açıklaması; gerçek IP/kullanıcı/key kayıtları commit edilmez |
| `tests/test_lab_registry.py`, `tests/test_lab_ssh.py`, `tests/test_lab_manager.py` | Fixture metadata/transport, policy, snapshot ve durable resume testleri |
| `tests/windows_lab_inventory_live.py` | İsteğe bağlı **gerçek** read-only Windows testi. Bağlantı yoksa unit başarıyı live başarı saymaz |

Mevcut `rea_operations.py`, `rea_run_coordinator.py`, `rea_task_store.py`,
`rea_orchestrator.py` API'leri kullanılır; W1 için yeni Worker journal/RPC
management protokolü yazılmaz. `rea_lab_client.py` ve IDA/Ghidra default yolları
genel inventory için gevşetilmez. Test listesine ilgili dosyalar eklenebilir;
release/version/kurulu GUI değişmez.

## 3. Kimlik, input ve schema

**Operator profile `rea.lab-profile/1`:**

- `lab_id`, `machine_id`: enrolled UUID; isim/IP'den türetilmez. İlk VM116 ref'i
  `provider=proxmox, node=<profile>, vmid=116` metadata'sıdır; SSH hedefi Proxmox
  host root hesabı değildir. Fiziksel host için provider ref opsiyonel.
- `transport`: yalnız W1 `ssh`, existing `ssh_alias`, `known_hosts_file` reference,
  expected host-key fingerprint, account/credential reference. Model endpoint,
  key path veya ProxyCommand ekleyemez; profile trusted/operator input'tur.
- `catalog`: izinli root/path/candidate ID'leri, file metadata probes, sınırlı
  service/process name scope. Modelden raw PowerShell/regex/glob alınmaz.
- `authority`: machine üzerinde izinli operation/privilege, explicit section ve
  parameter restrictions. OS hesabının fiilî yetkisi ayrıca raporlanır; admin
  hesabıyla SSH yapılması modelin tüm admin işlemlerine yetkili olduğu anlamına gelmez.
- `budgets`: timeout/output/item/attempt caps, snapshot TTL (öneri 300 s),
  CPU/RAM/disk minimumları. Secret değerleri profile raporuna kopyalanmaz.
- `isolation_class=research_lab`, `disposable=false`,
  `unknown_executable_execution=false`. Normal internet bağlantısı korunur.

**Immutable request `rea.lab-request/1`:** `request_id`, `lab_id`,
`requested_sections` enum array (max 4), `requirements` (OS/arch/tool capability
IDs + minimum resource), schema version. `additionalProperties=false`, bounded
string/array/number; command/script/URL/serbest remote path yok. Uygulama request'in
canonical JSON dosyasını oluşturur ve değiştirmeden tutar.

RunCoordinator bugün bir dosya/input SHA ister. W1'de **bu request dosyası**
coordinator input'udur; binary gibi header/string analizi yapılmaz. Evidence
payload'ları `input_scope=lab_request`, `request_sha256`, `lab_id`, `machine_id`
taşır. Mevcut `target` DB kolonu bu kapsamda request digest'idir; binary SHA
olduğu iddia edilmez. Böylece host-only işi için TaskStore yeniden yazılmaz.
Profile/catalog/template fingerprint'leri `configuration` içine pin edilir.
Gelecekteki binary analiz ayrı binary input/run ve açık validated context ref
ile bağlanır; EvidenceStore'un same-run/target parent kontrolü bypass edilmez.

**Snapshot `rea.lab-inventory/1`:** request/machine/source identity, observation
UTC, controller receipt UTC + monotonic elapsed, TTL, template/parser versions,
authenticated SSH fingerprint, OS/build/arch, accessible CPU/RAM/disk/GPU info,
tools/services/processes, declared privileges ve `coverage/errors/truncated`.
Her alan `observed/unknown/blocked` olabilir; erişilemeyen GPU/lisans/servis
“yok” sayılmaz. Metadata tool sonucu runtime health değildir. Raw stderr ve
remote strings güvenilmeyen veri; stdout hash ve parse edilmiş snapshot ayrı
SHA/evidence refs ile tutulur. Tam process command line/credential environment
toplanmaz. HMAC-native receipt veya host attestation varmış gibi etiketlenmez.

## 4. İlk operation sözleşmeleri

| Operation (öneri version 1) | Parametre / önkoşul | Sonkoşul / effect / recovery |
|---|---|---|
| `lab.host.inspect` | profile ID'den çözülmüş machine; input params boş, pinned SSH host key | OS/build/arch/resources + section coverage şema geçerli; `read`; incomplete gözlem completed olmaz |
| `lab.tools.discover` | approved catalog IDs enum, max 64; binary çalıştırma yok | Path/hash/file-version veya scoped not_found/blocked; `read`; tool runnable'a otomatik upgrade yok |
| `lab.services.inspect` | profile'da izinli service IDs, max 64 | Yalnız status/start type/account sınırlı metadata; service config değiştirilmez; `read` |
| `lab.processes.inspect` | profile'da izinli image IDs, max 64 | PID/image/session/start-time görülebiliyorsa; protected fields blocked; control/kill yok; `read` |
| `lab.requirements.evaluate` | Yukarıdaki evidence refs + request requirements | Deterministik suitability ve blockers, freshness/coverage gerekçesi; `compute`, remote çağrı yapmaz |

Invocation.machine logical machine ID, Authority grant aynı ID'ye bağlanır.
Model/prompt uygunluk yorumu isteyebilir; izinli operasyon listesi ve schema'nın
dışına çıkamaz. W1 registry'si analiz `OPERATIONS` listesini değiştirmez. İleriki
LLM özetleyicisi deterministic blockers'ı kaldırmaz veya tool metadata'sını
verified native capability yapmaz; ilk W1'de yeni LLM rolü zorunlu değildir.

Registry profile/config erişimi yerel private dosyadan; endpoint'ler farklı
kurulumlarda profile/enrollment ile çözülür. Snapshot tablosu gerekiyorsa sadece
index/cache olur; asıl kanıt append-only EvidenceStore'dur. İki REA istemcisinin
W1 read-only gözlem yapması global native resource lease verdiği iddiası taşımaz.

## 5. SSH/PowerShell transport kararları

Kubuntu'da `ssh` executable ve mevcut profile/known-hosts bulunur. Password/token
sohbette istenmez; BatchMode, strict host-key doğrulaması, connect deadline ve
no-PTY ile existing yetki kullanılır. Host-key uyuşmazlığı veya erişim yoksa
`blocked` raporu; otomatik accept-new, sshd config değişimi veya yeni key yetkisi
yok. Kullanıcı SSH komutunun terminalde çalışması Codex process'inde çalıştığı
varsayımına dönüşmez.

İlk transport **SSH exec üzerinden sabit Windows PowerShell template'i**dir.
`powershell.exe` / varsa `pwsh` version ayrı gözlenir. `Enter-PSSession -HostName`
farklı bir SSH subsystem/remoting kabiliyetidir; SSH shell var diye varsayılmaz.
Microsoft [PowerShell SSH remoting belgesi](https://learn.microsoft.com/en-us/powershell/scripting/security/remoting/ssh-remoting-in-powershell?view=powershell-7.5)
ayrı kurulum/subsystem gereksinimini açıklar. W1 bunları kurmaz/değiştirmez.

Local subprocess `shell=False`; validated alias ve sabit launcher. Güvenilir
template `-NoProfile -NonInteractive -EncodedCommand <fixed-template>` şeklinde
aktarılabilir; base64 bir güvenlik sınırı değil sadece encoding'dir. Bounded JSON
catalog verisi stdin'den gelir; `Get-Item -LiteralPath` gibi read API'larına veri
olarak gider. `Invoke-Expression`, model script'i, `& $candidatePath`, pipeline
string birleştirme, arbitrary `-Command`, execution-policy bypass yoktur.
OS policy script'i engelliyorsa blocked; policy otomatik gevşetilmez.

Probe process geçici user context'te çalışır; yalnız trusted read cmdlet'ler ve
CIM/registry metadata kullanır. Version/help executable çalıştırması dahi ilk
fazın discovery'si değildir. SDK/MCP runtime smoke ayrı W3 grant/test'tir.

Önerilen başlangıç limitleri: connect 5 s, tek remote query toplam local deadline
30 s, stdout 2 MiB, stderr 64 KiB, tools 64/services 64/processes 256 rows; en çok
2 attempt ve aynı host'ta tek local SSH admission. Remote query/observation
snapshot'ları ayrı kalır; yeni okuma eski gözlemi overwrite etmez.
Hash okuması da bounded olmalı (başlangıçta dosya başına 64 MiB, toplam 256 MiB);
büyük araç hash'i atlanırsa o alan coverage/budget nedeniyle unknown kalır,
metadata kaydı doğrulanmış runnable capability'ye yükseltilmez.

UTF-8/UTF-16, BOM, Türkçe/spaces/unicode paths ve Windows quoting test edilir;
stdout'ta tek strict JSON nesnesi, duplicate key/NaN/extra output reddi, schema
version kontrolü. JSON parse olması tek başına authenticated content doğrulaması
değildir; SSH pin/host eşlemesi ve template/output provenance birlikte gerekir.

**SSH kopması/timeout:** local SSH process cleanup yapılır; remote PowerShell'in
öldüğü veya cancellation'ın doğrulandığı iddia edilmez. W1 kısa, salt okunur
gözlem için explicit recover hook, aynı host/policy/template doğrulanınca en çok
bir yeni observation attempt'ine izin verebilir. Eski incomplete kayıt korunur.
Kurulum, uzun native çalışma veya servis start/stop için bu retry kuralı
kullanılmaz; bunlar W2 executor journal'ını gerektirir. Model yeni sınırsız
retry döngüsü oluşturamaz; bütçeler resume ile sıfırlanmaz.

## 6. CLI ve görev akışı — gelecekte uygulanacak

```text
rea_lab_manage inventory --profile PRIVATE_PROFILE --request IMMUTABLE_REQUEST --state DEV_SQLITE
rea_lab_manage inventory --profile SAME_PROFILE --request SAME_REQUEST --state SAME_SQLITE --resume RUN_ID
```

Mevcut kullanım `python3 app/rea_lab_manage.py inventory ...` şeklindedir;
ayrı global launcher kurulmaz. CLI profile/request/schema/grant'i doğrular,
immutable request SHA/config ile RunCoordinator açar, host inspection ve istenen
section task'larını mevcut Task scheduler'da yürütür. Sections host inventory'ye,
evaluate bütün section'lara bağımlıdır. Aynı host SSH resource sıraya alınır;
bağımsız host'lar mevcut bounded scheduler içinde paralel olabilir. Final rapor
RUN_ID, task/attempt/evidence refs, metadata-only tools, blockers, unknown alanlar,
source timestamp/TTL ve hiçbir native analysis başlatılmadığını açıkça verir.

İlk task completed olması yalnız observation/report işinin bitmesidir; makinenin
her tool için hazır olduğu veya analiz hedefinin çözüldüğü anlamına gelmez.

## 7. Kabul testleri ve teslimat kapısı

**Kubuntu unit/simülasyon:** başka IP/alias, unknown provider, strict identity pin;
missing/denied tool, catalog outside roots, x86/x64 views, Unicode/space/UNC/reparse
scope reddi; Windows PowerShell 5.1/pwsh fixtures, invalid JSON/oversize output,
stdout extra lines, duplicate keys, stale snapshot/remote clock farkı; credentials
redaction ve sahte metadata'nın runtime_verified sayılmaması. Injection payload'ı
command'e dönüşmemeli; no `shell=True` veya generic command endpoint.

**Gerçek yerel process + fixture transport:** coordinator'ı observation receipt'i
sonrası kes, aynı RUN_ID resume tamamlanmış task'ı tekrarlamasın. Query sırasında
kesinti incomplete kalsın, izinli bounded read retry ayrı attempt olsun. Duplicate
task, concurrent SQLite append, stale owner/fence, changed request/profile/template
ve repeated completed resume kayıtları doğrulansın. Gerçek Windows testi diye
etiketlenmez. Önce mevcut **397** baseline test, sonra yeni suite'ler ve gerekli
regresyonlar; failing eski testler maskelenmez.

**Opt-in gerçek Windows, mevcut erişim hazırsa:** Windows VM 116'nın mevcut
profile'ı keşfedilip host key pin'i doğrulanır; sadece read-only inventory alınır.
OS/build/arch, operator'ın bildiği bir kurulu tool metadata'sı, bulunmayan fixture
candidate'ın scoped not_found'u ve bir denied/unknown alan ayrı raporlanır.
Snapshot/task/evidence refs ve output/template SHA'ları saklanır. Completed task
resume tekrar gözlem başlatmaz; tazeleme yeni observation task/isteğidir. Gerçek
kurulu program çalıştırma/native smoke/SSH servis kesme/VM reboot yoktur. Erişim
yoksa canlı test blocked olarak bırakılır; fixture sonucu live başarı sayılmaz.

**Bitiş şartı:** generic, tek IP/VM116/ad/kullanıcıya gömülmemiş profile sistemi;
mevcut yetkiyle doğru envanter + durable suitability raporu; unknown/blocked ayrımı;
read-only resume ve tüm eski testlerin korunması. Çalışan 0.4.0, VM/snapshot/ağ/
servisler değişmemiş; GitHub push/release yok. Başarılı kod aynı dalda yerel commit
ve yeni/gerçek/simüle testleri ayrı raporla. Henüz Windows-native Worker kurulmuş
veya admin operasyonları yapılabilir denmez.

## 8. W1 sonrasındaki typed admin sözleşmeleri

Bu liste sonraki W4 için tasarım sınırıdır; W1'de register edilmez:

| Operation ailesi | Grant / önkoşul | Postcondition / recovery / rollback |
|---|---|---|
| `lab.file.stage/hash/export` | Catalog artifact SHA, approved root/size, no arbitrary UNC/system path | Hostta SHA+byte match; temp→atomic publish; receipt olmadan yeniden overwrite yok. Rollback yalnız kendi staging dosyası |
| `lab.package.install` | Approved package ID/version/source/hash/signer/OS/disk, exact elevated privilege | Exit code + install version + health birlikte. 3010 vb reboot-needed normal final ready değildir; incomplete install/reboot sonrası explicit reconcile. Uninstall/rollback garanti değil, katalogda tanımlanır |
| `lab.config.apply` | Template ID, expected-current hash, path/service scope, version | Diff+backup+postcondition; concurrent change varsa dur. Geri alma yalnız bu operation'ın değişikliğine ve grant'e bağlı |
| `lab.service.ensure` | Approved service ID ve desired state, target machine, privilege | SCM gerçek state/config doğrulaması; reconnect sonrası query before action. sshd/IDA/shared services default allowlist'te değil |
| `lab.process.start/wait/stop` | Fixed program catalog, benign/sandbox policy, owned creation identity, budget | Executor journal + handles/job + adapter receipt. Stop yalnız kendi child'ı; PID varlığı success değil. Unknown input normal lab'da çalıştırılmaz |

Rutin bu sınırlar içindeki izinli işler tekrar tekrar onay istemez. Yıkıcı veri
silme, yetki/kapsam dışı target, reboot veya kalıcı riskli değişiklikler mevcut
approval/policy kapılarına gider. Tek bir sınırsız PowerShell endpoint'i hiçbir
fazın teslimatı değildir.

**Bir sonraki Codex görevine başlangıç:** “W1'i bu belgeye göre uygula; önce gerçek
HEAD ve 397-test baseline'ını kontrol et. Registry, fixed read-only SSH inventory,
durable rapor/resume ve testlerini ekle. Windows servisi veya admin handler'ı
kurma; mevcut SSH yetkisini kullan, erişim eksikse credential istemeden fixture
ve yerel işleri tamamlayıp canlı testi ayrı blocked raporla.”
