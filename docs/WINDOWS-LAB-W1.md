# W1 — Windows metadata inventory, durable resume ve tazelik

2026-11-02; başlangıç `ab5ca70`, dal `feat/local-orchestration-core`, temiz ağaç.
Önce **397 baseline testi** yeniden geçti. Yeni 42 test ile **439 test / 29 suite**
geçti. Gerçek testler aşağıdadır; [JSON kanıt manifesti](WINDOWS-LAB-W1-EVIDENCE.json).
W1, yalnız metadata discovery'dir. Hiçbir tool runtime smoke/analiz için
başlatılmadı, hiçbir sonuç `probe_verified`/`operation_verified` yapılmadı.

## Kaynaklar ve sınırlar

- [rea_lab_registry.py](../app/rea_lab_registry.py): strict profile/request schema,
  UUID enrollment, katalog/grant/scope, private/canonical immutable request,
  freshness ve deterministik metadata suitability.
- [rea_lab_ssh.py](../app/rea_lab_ssh.py): mevcut alias **veya direct endpoint**,
  existing credential reference/agent, enrolled host-key pin, strict SSH,
  bounded local process/I/O, JSON/Unicode doğrulaması. Genel command API'si yok.
- [windows_inventory_v1.ps1](../app/lab_templates/windows_inventory_v1.ps1): sabit
  reviewed read observer; host CIM/file metadata/services/process metadata.
  Candidate'lar `Get-Item -LiteralPath`/FileVersion/Get-FileHash ile okunur;
  executable, plugin, script, help/version komutu olarak çalıştırılmaz.
- [rea_lab_manager.py](../app/rea_lab_manager.py): beş Operation/Authority, aynı
  Task scheduler + RunCoordinator/TaskStore/EvidenceStore, bounded recovery.
- [rea_lab_manage.py](../app/rea_lab_manage.py): opt-in CLI; kurulu 0.4.0 yolu ve
  GUI varsayılanları değişmez. İstek manifest'i coordinator input'udur;
  `input_scope=lab_request`, SHA binary'nin hash'i gibi sunulmaz.

Keşif kapsamı operator'ın **literal candidate yolları** ve izinli service/process
ID'leridir; disk taraması veya bütün uninstall registry envanteri değildir.
32/64-bit konumlardaki literal adaylar aynı şekilde desteklenir; katalogda olmayan
bir araç için “kurulu değil” sonucu çıkarılmaz. Global uninstall registry/diğer
scope'lar bu sürümde keşfedilmiş kabul edilmez. File hash atlanırsa hash coverage
unknown kalabilir; dosya metadata_observed olması runtime doğrulama değildir.

## Kullanım

Proje Python ortamıyla, repo kökünden:

```bash
python3 app/rea_lab_manage.py inventory \
  --profile /private/windows-lab.json --request /private/inventory-request.json \
  --state /private/dev-inventory.sqlite

python3 app/rea_lab_manage.py inventory \
  --profile /private/windows-lab.json --request /private/inventory-request.json \
  --state /private/dev-inventory.sqlite --resume RUN_ID
```

[Profile örneği](examples/windows-lab-profile.example.json) ve
[request örneği](examples/windows-lab-request.example.json) secret içermez;
host/fingerprint/ID/path alanları placeholder'dır. Gerçek profile repo dışına
kopyalanıp operator bilgileriyle doldurulur, owner-only `0600` yapılır.
`mode=endpoint` için host/port/user ve varsa existing identity_file; alias gerekmez.
`mode=alias` için endpoint alanları kaldırılıp existing ssh_alias verilir.
Credential/known-hosts dosyaları salt okunur referanstır; key içerikleri okunup
raporlanmaz, ~/.ssh/config veya known_hosts değiştirilmez. Agent auth desteklenir;
BatchMode parola istemez. Enrolled pin mevcut known-hosts'ta yoksa blocked olur.

SSH çağrısı hedefe özel private temporary known-hosts dosyasında **yalnız pin'li
key'i** kullanır; StrictHostKeyChecking açık, UpdateHostKeys kapalıdır. Forwarding,
agent/X11 forwarding ve LocalCommand/RemoteCommand config sürprizleri kapatılır;
mevcut tünel/sshd/auth yetkisi değiştirilmez. Alias'ın trusted mevcut bağlantı
ayarları veya doğrudan endpoint kullanılır; hiçbir adres/kullanıcı/key koda
gömülmez. HTTPS/Windows service kurulumu bu W1 transportunun işi değildir.

## PowerShell taşıması ve güvenilmeyen çıktı

İlk canlı deneme Windows SSH shell'inde “command line is too long” verdi.
Çözüm: reviewed dosyadan yalnız enum ile seçilen sabit section'ı derle, sabit
literal gzip bytes'ı küçük bir sabit in-memory loader'a koy, loader'ı **UTF-16LE**
ile `-EncodedCommand` kodla. Command budget 7600 encoded karakterdir. Loader'daki
ScriptBlock sadece shipped section'ın sabit literal'inden oluşturulur; stdin,
catalog/path/LLM yanıtı hiçbir zaman code değildir. Genel script endpoint'i,
Invoke-Expression, model PowerShell'i veya remote dosyaya script kurma yoktur.
Tam template SHA ve uygulama identity'si durable config'e pin edilir.

Stdin UTF-8 JSON, stdout explicit UTF-8 JSON; Türkçe ve boşluklu yollar veri
olarak taşınır. BOM/UTF-16 çıktı parser'ı da desteklenir. Duplicate keys, NaN,
fazladan stdout, yabancı ID/path/state, runtime promotion ve eksik coverage
reddedilir. Her snapshot nonce/echo/template/host pin/output hash/controller
receipt time taşır. SSH authenticated transport'tur; bu host attestation veya
native tool completion receipt değildir. Remote saat TTL'yi uzatamaz.

İlk dosya metadata denemesinde Windows yol guard'ı regex escape hatası nedeniyle
bütün adayları blocked yaptı; sonuç başarı diye sunulmadı. Guard düzeltildikten
sonra aşağıdaki dört gerçek durum ayrı ayrı alındı. İlk deneme kayıtları repo
dışında korunur; son kod doğrulaması ayrı request/run kullanır.

## Resume ile freshness ayrı

Tamamlanan task receipt'leri aynı RUN_ID'de yeniden çalışmaz. Stored suitability
da değişmez; rapor her okunduğunda `current_assessment` yalnız mevcut snapshot'ın
controller receipt time/TTL'sinden yeni bir **view** üretir. TTL dolunca eski
snapshot yeni bir observation'a dönüştürülmez ve güncel “uygun” kanıtı sayılmaz;
status indeterminate olur. Tazeleme yeni `request_id` ve ayrı run'dır. Clock
rollback/future controller timestamp fail closed; remote timestamp freshness
için otorite değildir.

SSH/auth/timeout observation'ı incomplete kaydıyla unknown/paused bırakır;
completed snapshot receipt'i üretmez. Açık resume, aynı pinned config ile
salt okunur gözlemi en çok ikinci attempt'te yeniden alabilir. Eski incomplete
kanıt silinmez. Bozuk/deterministik çıktı unchanged retry edilmez. Yetki dışı
operation approval_required olur. Yerel SSH process temizliği remote PowerShell'in
öldüğü/iptal edildiği anlamına gelmez; `remote_cancellation_confirmed=false`.

## Gerçek Windows sonuçları

[windows_lab_inventory_live.py](../tests/windows_lab_inventory_live.py), mevcut
Windows VM 116 SSH endpoint/credential referanslarını özel profilden kullandı;
alias veya sistem yapılandırması oluşturulmadı. Envanter PowerShell sürümü
**5.1.19041.3803 / Desktop**. Test için özel profile TTL=5 s seçildi; kullanıcı
ayarına veya Windows'a TTL yazılmadı.

| Gözlem | Gerçek sonuç / sınır |
|---|---|
| Notepad ve IDA `idat.exe` dosyası | metadata_observed; dosya metadata/hash, çalıştırma yok. IDA candidate yolu izinli process metadata'sından gözlendi |
| Olmayan Türkçe/boşluklu literal aday | unavailable; sadece approved candidate kapsamı |
| Dizinin executable adayı olarak verilmesi | unknown, candidate_is_directory |
| Mevcut junction/reparse adayı | blocked, path_refused; link takibiyle hash alma yok |
| Host/services/processes | Bounded CIM/status/name/PID/session/start/image-path metadata; tam command line veya environment toplanmadı |
| UTF-16LE EncodedCommand + UTF-8 stdin/stdout | Gerçek 5.1 üzerinde dört section; Türkçe `ıİşŞğĞçÇöÖüÜ` ve Windows boşluklu yol verisi birebir roundtrip |
| Same-RUN completed resume | 0 yeni observation; evidence ve task kayıtları birebir aynı |
| Gerçek TTL beklemesi sonrası same-RUN resume | 0 yeni observation; stored sonuç korunur, current suitability indeterminate |
| Ayrı request refresh | Yeni run, 4 yeni observation; önceki evidence korunur |
| Gerçek deadline deneyi | Aynı fixed service metadata template'i, 64 bounded candidate, local deadline 1 s; ~1.02 s'de TimeoutError. Remote cancellation iddiası yok |

Run/evidence/attempt kimlikleri JSON manifestinde bulunur; gerçek ham stdout/stderr,
SQLite ve private profiller `../orchestration-windows-w1/` altında, repo dışındadır.
Gerçek IP/kullanıcı/key referansları source/example içine konmadı.
Doğrulanmış run `dcf33ddcde6846c0bc4e34184e696d24`, ayrı refresh
`4152eadd34a74b518243b03f494c48a4`. Dört snapshot + dört refresh sorgusu vardır;
ek deadline deneyi bunlardan ayrı tek metadata query attempt'idir.

## Test sınıfları ve kalan sınırlar

- **Gerçek Windows metadata:** 5.1/encoding/Unicode/candidate durumları, SSH pin'li
  endpoint, local deadline, same-run resume, TTL ve yeni request refresh.
- **Gerçek yerel süreç + simüle Windows metadata:** coordinator SIGKILL receipt
  sonrası host yeniden çalışmadı; query ortası kesintide bounded ikinci attempt.
  Bu Windows/native crash testi diye sunulmaz.
- **Unit/local parser:** schema/injection/private files, alias/exclusive endpoint,
  unknown capability, code/config drift, denial/budget, replay edilen gerçek
  stdout'a BOM/UTF-16/bozuk JSON ekleme. Bu BOM/bozuk JSON testleri remote host'a
  hata enjekte edildiği anlamına gelmez.
- **Henüz yok:** Windows-native service/executor, genel package/file/service
  yönetimi, GUI, exhaustive registry/tool discovery, W3 runtime smoke ve native
  tool operation recovery. W1, machine-global distributed resource lock sağlamaz.

Mevcut 0.4.0, IDA MCP/SSH/diğer servisler, VM/snapshot/ağ ve Faz 3A korumaları
değiştirilmedi. Yeni model/analiz motoru çalıştırılmadı. Push/release yapılmadı.
