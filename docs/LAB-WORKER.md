# Kalıcı Lab Worker ve native receipt recovery

**Güncel Windows dilimi:** [W2b-B](WINDOWS-LAB-W2BB.md) aynı çekirdek üzerine
ayrı SCM servisleri, virtual-account SID/ACL ve Session 0 lifecycle ekler.
Windows tool adapter'ları W3; reboot/logoff/güç kesintisi test edilmedi.
[W2b-A](WINDOWS-LAB-W2BA.md) aynı Worker/journal
çekirdeğini gerçek Windows foreground backend'e bağlar. Ürün registry'si yalnız
approved-input SHA256 işlemidir; kalıcı SCM ve Windows analiz motoru portları
ayrıdır. Aşağıdaki ilk Linux teslimatının sınırları tarihsel kapsamını korur.

2026-11-02. Başlangıç dalı `feat/local-orchestration-core`, HEAD `13ae4ea`.
Önceki [gerçek A/B/C testinde](DURABLE-ENGINES-LIVE.md) B yalnız güvenli duruş
sağlıyordu. Bu katman araç sahipliğini test supervisor'ından bağımsız bir **ürün
Worker sürecine** taşır; native sonuçları kendi deposunda kalıcılaştırır.
Kurulu 0.4.0 masaüstüne yüklenmez; explicit CLI / geliştirme ortamında opt-in'dir.
[Gerçek doğrulama sonuçları](LAB-WORKER-LIVE.md) ve
[makine tarafından okunabilir kanıt özeti](LAB-WORKER-LIVE.json).

Sonraki dilim (`b58b489` sonrası): [Worker crash recovery ve execution ownership](WORKER-CRASH-RECOVERY.md).
`serve` artık kontrol gateway'idir; native oturum ve journal bağımsız executor'a
aittir. Aşağıdaki Worker-owned kayıt ifadesi bu mantıksal execution servisini belirtir.

## Sorumluluk ve sözleşme

- [rea_lab_store.py](../app/rea_lab_store.py): private Worker SQLite, kalıcı
  worker/machine UUID, operation ledger, kaynak rezervasyonları, control lease,
  execution session, nonce/audit ve SHA256 artefaktları.
- [rea_lab_worker.py](../app/rea_lab_worker.py): bağımsız daemon, güvenilir
  OperationRegistry, allowlist/Authority, bounded scheduler ve API sunucusu.
  Bundled backend mevcut AgentTools/IDA/Ghidra/radare2/RetDec adapterlerini kullanır.
- [rea_lab_execution.py](../app/rea_lab_execution.py): ayrı control gateway,
  authenticated IPC ile yeniden keşfedilen executor ve platform lifecycle arayüzü.
- [rea_lab_protocol.py](../app/rea_lab_protocol.py): bounded authenticated RPC;
  private Unix socket veya hostname/CA doğrulamalı HTTPS. Plain remote HTTP yok.
- [rea_lab_client.py](../app/rea_lab_client.py): pinned Worker identity, lease
  yenileme, status/fetch, sonuç doğrulama ve atomik/idempotent evidence aktarımı.
- TaskStore/RunCoordinator yalnız ince importer hook'u ve `durable_imports`
  eşlemesiyle genişler; eski scheduler, provider kilitleri ve varsayılan yollar korunur.
- LlmAnalysis yeni `--lab-config` ile aynı Planning/Analysis/Critic döngüsünü
  kullanır. Model keyfî Worker metodu, host komutu veya Python kodu gönderemez.

Operation sözleşmesi önceki `Operation`/`Invocation`/`Authority` üzerine kuruludur:
operation/version, machine, parametre şeması, privilege/effect, verification,
rollback, kaynak ve implementation fingerprint. İleride Windows/Linux CLI,
SDK/MCP veya gerektiğinde GUI handler'ları trusted registry'ye eklenebilir.
**Bu sürüm x64dbg, Procmon, Wireshark, Frida, VirtualBox veya genel sistem
kurulum/yönetim adapterleri varmış gibi davranmaz.** Sandbox/destructive işlem
bu Worker profilinde reddedilir; gelecekte ayrı somut server approval/adapter gerekir.

İlk somut daemon Linux/POSIX üzerinde çalışır. Windows IDA'ya mevcut resmî MCP /
SSH tünelinden ulaşır; Windows'a yeni servis/agent kurulmadı. Aynı sözleşmenin
Windows-native sürümü için dosya ACL, lock ve process identity katmanı uyarlanmalı.
`machine_id` bir Worker lab profilinin kalıcı kimliğidir, fiziksel host attestation'ı değildir.

## Kimlik, durum ve yetki

Native dokümanı run/task/operation ID, approved input SHA256, machine ID,
operation/parametreler ve Worker manifest SHA256'sını bağlar. Deterministik
OPERATION_ID, Worker UUID + RUN_ID + TASK_ID + operation + input/parametrelerden
üretilir. Aynı run/task farklı input ile kabul edilmez. Sonuç receipt'i ayrıca
worker session, başlangıç/bitiş zamanları, input/result SHA256 ve scope metadata'sını
saklar. Model/karar ve evidence atıfları REA tarafında korunur.

Durumlar: `accepted`, `running`, `completed`, `failed`, `cancelled`, `unknown`,
`reconciliation_required`. Executor ölümü receipt'siz `running` işi `unknown` yapar;
resource reservation tutulur. Önceden accepted ama çalışmamış işler ancak aynı
manifest ile tekrar dispatch edilir; değişmiş sözleşme/ortam güvenli inceleme bekler.

İki farklı fence karıştırılmaz:

1. **Run control lease/fence:** authenticated istemci/realm + holder + artan fence.
   Başka holder aktif lease'i alamaz; expired lease devralındığında stale komutlar
   reddedilir. REA kesilse de önceden kabul edilmiş native iş devam edebilir.
2. **Worker execution session + operation ID:** sonucu yalnız işlemi çalıştıran
   Worker generation'ı tamamlayabilir. Worker restartında eski native sonuç
   kendiliğinden yeni duruma eklenmez; güvenilir receipt yoksa completion yoktur.

Auth: operator tanımlı client/grant, realm, input hash, exact operation/privilege
ve isteğe bağlı parametre scope şeması. Rutin izinli işlemler tekrar onay istemez.
Bir realm içindeki yetkili alternatif istemci aynı run'ı devralıp receipt'leri
okuyabilir; farklı realm yanlış run/operation ile verilere erişemez. Aynı native
resource Worker içinde sıraya alınır; farklı kaynaklar paralel çalışır. Mevcut
Ghidra exclusive lease ve IDA endpoint/database kilidi hâlâ son provider kapısıdır.

`init` yalnız yeni profile 0600 secret üretir. Sohbete token yazılmaz; OAuth/SSH
kimlik bilgileri API anahtarı olarak kullanılmaz veya değiştirilmez. İstek/cevap
HMAC'i nonce ve pinned Worker kimliğine bağlıdır; nonce journal restartta da
replay'i reddeder. TLS doğrulaması kapatılamaz. HMAC ortak-secret trust sınırıdır;
üçüncü tarafça doğrulanabilen imzalı attestation veya kötü niyetli host root'una
karşı güvence değildir. Worker süreç yetkisi ile handler'ın OS privilege ayrımı
future admin executor'ının sorumluluğudur; bu sürüm privilege yükseltmez.

## Kalıcılık ve aktarım

Worker sonuçlarını önce SHA256 store'a yazar, file+directory fsync yapar, sonra
receipt/state güncellemesini SQLite FULL transaction ile commit eder. Bağlantı
kopsa veya REA istemcisi SIGKILL olsa sonuç kalır. Sonuç hash'i veya receipt
bozuksa tekrar native çalıştırarak boşluk kapatılmaz.

REA normal akışta veya resume sırasında aynı operation ID'nin durumunu sorgular:

- `running/accepted`: status izlenir, yeniden submit/dispatch edilmez.
- `completed`: Worker/machine/run/task/input/manifest/result kimlikleri doğrulanır.
- Kesin final native hata: `failed` receipt ve `tool_failure` evidence'ı taşınır;
  bu, başarılı bulgu sayılmaz. Timeout/disconnect/uncertain cleanup sıradan hata
  gibi işaretlenmez.
- `unknown/reconciliation_required/cancelled` veya bulunamayan receipt: kör
  tekrar yok; güvenli inceleme bekleyişi korunur.

`lab_completion_receipt → static_provider_observation → tool_result/tool_failure`
zinciri aynı local transaction'da, `(run,task,worker/operation,receipt_sha)` import
kimliğiyle yazılır. Import map ayrıca checksum taşır. Aynı receipt tekrar gelirse
mevcut evidence ID'leri döner. Import sonrası TaskStore receipt'i öncesi kesinti
olursa resume bu kayıtları kullanır. Recovery'de evidence import'u ve TaskStore
`completed` receipt'i tek transaction'da tamamlanır. Network I/O local DB
transaction'ı içinde tutulmaz. Eski evidence ve attempt geçmişi silinmez.

## Kullanım

Proje ortamının Python'u ile; engine/runtime ve hedef operator'ın bilinen,
onaylı girdileridir:

```bash
python3 app/rea_lab_worker.py init --root /tam/yol/gelistirme-lab \
  --engine /tam/yol/rehkc-runtime/app/rea-engine --target /tam/yol/bilinen.elf
python3 app/rea_lab_worker.py serve --config /tam/yol/gelistirme-lab/server.json
```

IDA kullanımı için init'e mevcut operator `--ida-config /tam/yol/ida.json` eklenir.
Bu dosya endpoint, approved SHA256→DB mapping ve private native lease state dizinini
belirler. `allow_open=false` ile mevcut database ödünç alınabilir; GUI kaydetme,
patch veya rename yapılmaz. Hiçbir VM disposable sandbox olarak kaydedilmez.

Başka terminalden:

```bash
python3 app/rea_llm_orchestration.py /tam/yol/bilinen.elf \
  --state /tam/yol/rea-tasks.sqlite --lab-config /tam/yol/gelistirme-lab/client.json \
  --provider lmstudio --base http://127.0.0.1:1234 --model OPERATOR_MODEL_ID \
  --context 16384 --output-tokens 1024 --goal 'Kanıta dayalı statik analiz yap' --durable
```

Kesinti sonrası aynı target/model/config/goal ile `--durable` yerine
`--resume RUN_ID`. Lab profilinde `--engine`/`--ida-config` istemcide verilmez;
provider yapılandırmasının sahibi Worker'dır. CLI `lab_client_closed` bilgisini
raporlar; bağlantıyı kapatmak native servislerin temizlenmiş olduğu iddiası değildir.

Worker kontrolü bağımsız foreground process'tir; OS service/autostart kurulmaz.
İlk `serve` private executor'ı ayrı session/stdio ile başlatır. İstemci veya control
çıkışı executor'ı durdurmaz. Control SIGTERM/SIGKILL sonrası tekrar `serve` aynı
executor'ı authenticated identity/config/code/OS-birth bilgileriyle keşfeder.
Graceful native drain yalnız açık yerel operator komutuyla yapılır:

```bash
python3 app/rea_lab_worker.py stop-executor --config /tam/yol/gelistirme-lab/server.json
```

Bu komut yalnız private endpoint'te doğrulanan kendi executor'ına SIGTERM verir;
running işler deadline içinde tamamlanır, yalnız kendi native çocukları temizlenir.
Control açık kaldıysa o da ayrı kapatılır; control request'i executor'ı otomatik
yeniden başlatmaz. Sonraki `serve` executor yoksa yeni generation açabilir.
Mevcut IDA MCP/SSH/LM Studio sunucuları kapatılmaz. Executor kendisi SIGKILL
olursa receipt'siz iş otomatik adopt/re-execute edilmez.

Yeni profile remote TLS endpoint/cert/key ve client'ta CA açıkça operator tarafından
verilebilir. Bu tur gerçek dağıtım private Unix socket kullandı; HTTPS loopback
sertifika testi ayrı fixture'dır. VM'lere HTTPS agent dağıtılmadı veya yeni ağ/
firewall ayarı eklenmedi. Uzun Unix socket yollarında init private kısa `/tmp`
dizini seçer; kalıcı config/DB/secret yine verilen profile root'undadır.

## Sınırlar

- Native execution timeout 1800 saniye; Worker 1–4 concurrency (CLI varsayılan 2),
  4096 operation ve 100000 RPC nonce journal kotası. 32 eşzamanlı RPC bağlantısı,
  5 saniye read timeout, 12 MiB wire, 8 MiB result / 256 MiB artifact sınırı.
- Otomatik history silme/archiving yok. Worker kendi state root'unu ve native
  oturumlarını tek process ile sahiplenir; cluster/consensus/multi-worker global
  RAM/GPU resource broker yoktur.
- Auth/grant/config/schema upgrade'leri açık operator işlemidir; mevcut run'ı
  sessizce yeni yetki/koda taşımak için migration yapılmaz.
- Running native cancel/OS reboot/orphan session adoption, disk kaybı, kernel OOM
  ve native process kill sonrası otomatik recovery tamamlanmadı. Güvenilir
  receipt olmayan durumda `unknown`/inceleme beklenir.
- Genel dosya aktarımı/araç kurulumu, Windows service, GUI otomasyonu ve Faz 3B
  guest collector bu teslimatta uygulanmaz. Faz 3A NIC/snapshot/quarantine
  güvenlik kontrolleri değişmez.
