# Worker crash recovery ve native işlem sahipliği

**Sonraki Windows doğrulaması:** [W2b-A](WINDOWS-LAB-W2BA.md) aynı control/
executor journal sözleşmesini gerçek Win32/NTFS/named-pipe backend'leriyle test
etti. SCM/service/reboot kapsamı ayrıdır; aşağıdaki POSIX raporu tarihsel kanıttır.

2026-11-02. Başlangıç `b58b489`, `feat/local-orchestration-core`, temiz ağaç.
Önce mevcut **381 test** yeniden geçti. Kurulu 0.4.0, VM/ağ/snapshot ve ortak
IDA MCP/SSH/LM Studio servisleri korunur. Bilinen Notepad yalnız statik okunur;
executable yürütülmez. Push/release yoktur.

## Sorumluluk ayrımı

```text
REA client / coordinator / evidence SQLite
       │ authenticated Lab RPC (aynı protokol)
Worker control gateway (serve; kesilebilir)
       │ private IPC; orijinal HMAC zarfı değiştirilmez
Bağımsız executor (executor; ayrı session/stdio/lifecycle)
       ├─ LabService / Authority / registry / resource locks
       ├─ LabStore FULL SQLite / operation journal / SHA256 receipts
       └─ mevcut AgentTools → IDA HTTP MCP / Ghidra stdio-headless / diğer statik araçlar
```

[rea_lab_execution.py](../app/rea_lab_execution.py) mevcut LabService/LabStore'u
yeniden kullanır. Control journal'ın ikinci yazarı değildir; executor tek writer
lock sahibidir. Control çökmesi native stdio pipe'larını veya HTTP request
sahipliğini kapatmaz. Control lease/fence, executor session/generation'dan ayrı
kalır. Aynı OPERATION_ID/immutable input yeniden submit edilince yeni native
dispatch yapılmaz. Yerel evidence'a atomik/idempotent aktarım değişmedi.

Native dispatch öncesinde `accepted → running` ve resource reservation
transaction'ı, ardından `native_dispatch` audit kaydı kalıcıdır. Executor final
handler yanıtını alınca target/hash/provenance kontrollerini ve mevcut provider
kurallarını uygular; fsync edilmiş artifact sonrası receipt commit edilir.
Receipt ayrıca `rea.executor/1` ownership metadata'sını taşır: config/code
fingerprint, boot ID/PID birth identity ve recovery capability profili.
PID/bağlantı/dosya varlığı **başarı kanıtı değildir**.

Control startup aynı private executor'a authenticated `capabilities` ile bağlanır.
Worker UUID, config+credential fingerprints, app code identity ve kernel process
birth identity denetlenir. Yanlış config/code sessiz reattach edilmez. Bootstrap
ve control lock'ları aynı profile paralel ikinci sahip oluşmasını engeller.
API erişim hatasında yeni executor ancak mevcut writer lock serbestse başlatılır;
yavaş/ulaşılamayan aktif executor üstüne ikinci executor açılmaz. Private IPC,
log ve lock dosyaları owner-checked; modelden komut/Python/executor path'i alınmaz.
Control final completion cevabını değiştiremez; HMAC executor'dan istemciye kadar
doğrulanır. Shared-secret güveni üçüncü taraf imzalı attestation değildir.

Executor yeniden başlarsa önceki receipt'siz `running` işler `unknown` olur,
reservation tutulur. Eski session geç observation/completion yazamaz. Native
process'in görünmesi veya IDA DB'nin attached olması bu durumu temizlemez.
Remote idempotency olmadan genel exactly-once garantisi verilmez.

## Araçların gerçek recovery yetenekleri

| Araç | Gerçek sahip | Güvenilir completion | Control kaybı | Executor kaybı |
|---|---|---|---|---|
| Ghidra stdio/headless | Executor ve AnalysisSessionPool | Final doğrulanmış adapter yanıtı + executor SHA256 receipt | Aynı stdio sahibi işi sürdürür | Bağımsız native receipt yok; receipt'siz unknown |
| IDA resmî HTTP MCP | Executor HTTP request'i, pinned instance + input SHA | Final doğrulanmış IDA yanıtı + executor receipt | HTTP sahibi yaşamaya devam eder | REA operation-ID/status/receipt API sözleşmesi yok; attached DB yetmez |
| Gelecek handler | Trusted registry | Somut capability ile tanımlanmalı | Varsayılan executor receipt | Otomatik native retry/adoption yok |

`RecoveryCapability` ile sunulan sürümlü `rea.native-recovery/1` profilleri
`server_operation_status=false`, `server_completion_receipt=false`,
`native_cancel_attested=false` varsayılanlarını korur. IDA pending marker'ı
yalnız gerçek final API cevabından sonra mevcut adapter kurallarıyla temizlenir.
Ghidra kesin engine hatası ancak kendi native cleanup doğrulanmışsa failed
receipt olur; timeout/disconnect belirsizliği sıradan başarı/başarısızlık sayılmaz.

## Kullanım ve kapanış

Yeni veya mevcut geliştirme profilinde normal `serve` ve `--lab-config` CLI'ları
aynıdır; [profil/istemci kullanımı](LAB-WORKER.md). İlk serve executor'ı detached
başlatır; sonraki serve aynı executor'ı kullanır. Control çıkınca executor'ın
çalışmaya devam etmesi tasarımdır. App/config fingerprint değişmişse eski işi
yeni koda taşımak için açık migration/inceleme gerekir.

```bash
python3 app/rea_lab_worker.py serve --config /tam/yol/lab/server.json
# Control kesintisinden sonra aynı serve; REA aynı args ve --resume RUN_ID.
# Native işleri normal drain edip yalnız kendi executor'ını kapatmak için:
python3 app/rea_lab_worker.py stop-executor --config /tam/yol/lab/server.json
```

`stop-executor` private authenticated endpoint ve OS birth kimliğini doğrular;
native çocukları zorla öldürmez. Timeout draining durumunu açıkça bildirir.
Control ayrıca kapatılır. OS service/autostart kurulmadı. Tarihsel
`lab_native_live_probe.py` ayrı executor gördüğünde güvenli biçimde reddeder;
eski probe'un executor PID'sini control sanıp yönetmesi engellenir.
Yeni canlı probe [worker_crash_live_probe.py](../tests/worker_crash_live_probe.py).

## Test sınıfları

**Gerçek süreç kesintisiyle fixture üzerinde doğrulandı:**
[test_lab_execution.py](../tests/test_lab_execution.py), kaynak kodu bilinen inert
[child fixture](../tests/lab_executor_fixture.py), gerçek product gateway/executor:

- Control submit öncesi ve kuyrukta accepted iş varken ölür.
- Control native child sürerken SIGKILL olur; aynı executor receipt üretir.
- Tamamlanmış sonuç/client fetch öncesi control tekrar tekrar kesilir.
- Aynı operation ID tekrar gönderilir; tek native dispatch/child kalır.
- Native child SIGKILL ayrı testtir: kesin final exit -9, failed receipt.
- Executor SIGKILL ayrı testtir: receipt'siz iş unknown, reservation korunur;
  native child'ın varlığından başarı çıkarılmaz.
- Bozuk receipt/artifact, config drift, yanlış process birth ve ikinci control
  sahibi reddedilir. Orderly executor restart tamamlanmış receipt'i korur.

**Yalnız birim/simülasyon testi:** mevcut stale-session completion/observation
fencing, grant/fence, network loss ve atomik import rollback regresyonları korunur.
Fixture native handler gerçek IDA/Ghidra öldürme testi değildir. Önceki live
receipt/evidence kayıtları korunur; yeni testler ayrı root'tadır.

Toplam **397 test / 26 suite** geçti: önceki 381 + yeni 16. Loglar ve JSON
özetleri repo dışında `../orchestration-worker-crash/` altında korundu.

## Gerçek native analizle doğrulandı

Son uygulama koduyla ana RUN_ID **`76c15d86cfd7413d94eb4d518d5e0ebf`**.
Worker `5a530f0f8f5f4576841d704d4cbde934`, machine
`6e9715c902d244b59843f669dde9a86d`; executor PID 53791, session
`6bb1d0b82a9f4e0cb9487d25bd12943c` iki control SIGKILL boyunca aynı kaldı.

- Gerçek LM Studio Gemma4 12B Q4_K_M, test alias `rea-worker-crash`, context
  16384/output 1024/parallel 2. Kullanılan transport mevcut localhost LM Studio
  HTTP adapter'ıdır. Model yanıtları mock değildir. API snapshot'ında flash
  attention=true. Bulut/OAuth kullanılmadı veya değiştirilmedi.
- Windows IDA Pro 9.5 mevcut resmî MCP/tünel `127.0.0.1:18737/mcp`, database
  `d5f62e1e51f5`; yerel Ghidra 12.1.4/JDK 21.0.13+9 mevcut adapter'lar üzerinden.
  Notepad SHA256 `baefafd4c558e8ec66a5772b8ac8dc18d51789ccaf97be5fc66cd63a71caf75c`,
  adres `0x14000ad5c`. Hedef çalıştırılmadı, DB patch/save/rename yapılmadı.
- Gerçek Ghidra AnalyzeHeadless JVM'i devam ederken yalnız yeni test gateway'i
  SIGKILL oldu. Bu noktada IDA pseudocode zaten tamamlanmıştı. REA istemcisi
  öldürülmeden transport kaybını gördü, yerel yarım görevi unknown bırakıp
  approval_required/paused döndü. Kontrol yeniden açıldığında executor ve native
  session değişmedi; Ghidra final receipt'ini kendisi üretti.
- Receipt'ler yazıldıktan sonra, istemci resume/import öncesinde gateway bir kez
  daha SIGKILL edildi. Yeniden açılıp aynı RUN_ID ile **tek resume** yeterli oldu.
  Model timeout'u/ek continuation gerekmedi. İlk Planner 24/Analyst 27 kararları
  ve tamamlanmış IDA görevi tekrar model/native çalıştırması olmadan korundu.

| Task | Native işlem | Operation ID | Yerel evidence | Native dispatch |
|---|---|---|---|---|
| `stage-001/analysis-tool-0` | IDA pseudocode | `8ba989546661ba1784c95e21f9d7ae98ce75bfbfe54c950cc5ab78a1131cddbc` | receipt 34, provider 35, result 36 | 1 |
| `stage-001/analysis-tool-1` | Ghidra pseudocode | `2cbcaf5a14e7ea217a2457d369e0e3b7994c429ebd225518877674f59aaed0ba` | receipt 44, result 45 | 1 |
| `stage-003/analysis-tool-2` | yeni IDA xrefs | `4436fe79684b8b47a1faf735a3c29480988ce2b9ad4ce6410d2134f76d3250ed` | receipt 78, provider 79, result 80 | 1 |

IDA 36, Ghidra 45 ve karşılaştırma 49'a Analyst-review 57 ve Critic 62 atıf yaptı.
Gerçek takip zinciri **Critic 62 → Planner 69 → Analyst 72 → IDA 79/80 → Critic 98**.
Entry xrefs 2 incoming / 1 outgoing, scope yalnız function entry. Karşılaştırma
49/85 korundu. Son Critic **insufficient**, `goal_verified=false`: Critic excerpt
kapsamını tam mantıksal karşılaştırma için yetersiz buldu. Model önerdi diye eski pseudocode
işleri bir daha yürütülmedi. Aynı Gemma rolleri bağımsız model doğrulaması sayılmaz;
IDA/Ghidra gözlemleri de davranış eşdeğerliği ispatı değildir.

113 evidence kaydı ve eski kayıtların birebir korunması doğrulandı. Native task
attempt'ları 1 kaldı. Tamamlanmış run'a ayrı tekrar-resume yeni task/evidence/native
operation üretmedi. Dispatch sayıları native analiz invocation sayısıdır;
initialize/list/reference gibi MCP protokol isteklerinin toplamı değildir.

**Ayrı gerçek IDA pending-request testi:** RUN_ID
**`87285ba5a85a4a2384f1fe33ad678657`**, [ida_worker_crash_probe.py](../tests/ida_worker_crash_probe.py).
Mevcut adapter'ın execute_python öncesi oluşturduğu pending marker gözlendiğinde
yalnız bu yeni profildeki kontrol gateway'i SIGKILL edildi. Pending marker kontrol
süreci tamamen çıktıktan sonra da mevcuttu; receipt bundan yaklaşık 86 ms sonra
yazıldı. Aynı executor final
yanıtı aldı; hash/input/database doğrulamalı receipt oluştu, kendi normal pending
marker'ı temizlendi, **tek dispatch** görüldü. Uzak IDA sunucusunun kendi operation
receipt desteği bulunduğu iddia edilmez. Executor/IDA/SSH zorla öldürülmedi.

Önceki başarılı geliştirme koşumları da saklandı: ana
`064b9b910a0f4582bfbc454f0b9dec22`, ayrı IDA `0072379100bb4dbc8365ba5e0c222397`.
Bunlar startup-cleanup düzeltmesinden önceki kodla çalıştı; son kaynak hash'lerine
ait kanıt olarak sunulmaz. İlk fixture geliştirmesinde executor kill sonrasında
connection reset yakalanmıyordu; writer lock kontrolü korunarak hata ele alındı.
Endpoint açılışı başarısızsa dispatch başlamadan writer/thread kaynaklarının
bırakılması ayrıca düzeltildi ve gerçek process testi eklendi.
Son kodla ayrı IDA `24d9060083ac41d5b316e92ef58184b8` koşumu da saklandı;
ardından yukarıdaki daha sıkı post-exit pending/timestamp kanıtı alındı.

Makine tarafından okunabilir [WORKER-CRASH-RECOVERY.json](WORKER-CRASH-RECOVERY.json)
son app code identity, source/artifact SHA256'ları, operation/receipt kimlikleri,
model/transport, evidence referansları ve test sınıflarını içerir. Raw SQLite,
artefaktlar ve private client profilleri repo dışındadır; secret dosyaları commit
edilmez. Test gateway/executor'ları normal cleanup ile kapatıldı; yalnız test
model alias'ı unload edildi, mevcut ortak servisler korundu.

## Henüz desteklenmiyor / insan incelemesi

- Executor da ölür ve native final receipt commit edilmemişse unknown korunur;
  orphan native PID/remote MCP request otomatik adopt edilmez. Fixture testleri
  bu güvenli duruşu doğrular; gerçek IDA/Ghidra executor ölümü denenmedi.
- Gerçek native araç ölümüyle otomatik recovery, OS reboot/OOM/disk kaybı,
  genel native cancel ve remote operation reconciliation henüz doğrulanmadı.
- Bozuk/missing receipt, changed code/config, stale session veya unconfirmed
  cleanup durumunda operator incelemesi gerekir; guard/karantina otomatik silinmez.
- Bu kontrollü koşumlarda tekrar native yürütme veya evidence kaybı görülmedi.
  Genel exactly-once veya tüm hata koşullarından kurtulma garantisi verilmez.

## Windows-native hazırlığı

| Sorumluluk | Yeniden kullanılacak | Windows'ta somutlaştırılacak |
|---|---|---|
| Process ownership | ExecutionHost protocol, UUID/session, immutable operations, birth identity | Service process handles/creation time + Job Objects; PID-only adoption yok |
| Background execution | Gateway/executor ayrımı, bounded drain | SCM service veya explicit background host |
| Auth/IPC | HMAC+nonce, Authority, fixed registry, HTTPS | Named pipe ACL veya doğrulamalı HTTPS; secret ACL |
| Durable journal | LabStore tabloları/receipts/artifacts, atomic import | POSIX flock/uid/directory fsync yerine Windows lock/ACL/durable-write backend |
| Tool kaynakları | RecoveryCapability, scheduler, leases/quarantine | OS/tool-specific verified session lifecycle |
| Tool/admin adapters | Operation/Invocation/schema/Authority, trusted handlers | İncelenmiş PowerShell/CLI/API/MCP/GUI handlers; model shell kodu yok |

Windows VM 116'ya agent/service kurulmadı. İlk hosting implementation'ı
Linux/POSIX'tir; Windows-native olarak çalıştığı iddia edilmez. Windows hosting
ve ACL katmanı sonraki aşamada geliştirilebilir. Genel yan etkili yönetim için
somut postcondition/rollback/reconciliation gerekir. Faz 3B snapshot/NIC/karantina
kapılarıyla ayrı kalır; bu değişiklik onları gevşetmez.
