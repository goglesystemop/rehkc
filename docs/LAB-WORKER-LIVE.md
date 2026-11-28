# Kalıcı Worker — gerçek native recovery doğrulaması

Bu belge `b58b489` tek-process Worker diliminin tarihsel testidir. Sonraki
control/executor ayrımı ve gerçek Worker crash testleri:
[WORKER-CRASH-RECOVERY.md](WORKER-CRASH-RECOVERY.md).

2026-11-02; başlangıç HEAD `13ae4ea`, dal `feat/local-orchestration-core`.
Önceki 334 test korundu. Yeni Worker/recovery/proof kontrolleriyle **381 test**
geçti (25 suite). Unit testlerdeki sahte native/model yanıtları canlı kanıt
sayılmadı. Gerçek koşum aşağıdadır; kaynak ve artefakt SHA256 değerleri
[JSON özetinde](LAB-WORKER-LIVE.json), kullanım [Worker belgesindedir](LAB-WORKER.md).

## Ortam ve hedef

- Gerçek LM Studio `http://127.0.0.1:1234`, `gemma4-12b` Q4_K_M;
  test alias `rea-lab-native`, context 16384, output 1024, parallel 2.
  API snapshot'ında flash attention kapalıydı. Bunun timeout nedeni olduğu
  iddia edilmez. Deney alias'ı sonradan unload edildi; model servisi kapatılmadı.
- IDA Pro 9.5: mevcut `http://127.0.0.1:18737/mcp` tüneli,
  resmî MCP `20261028.0.3`, Domain API 0.5.1. Mevcut database `d5f62e1e51f5`
  yeniden keşfedildi; database açma/kaydetme/patch/rename yapılmadı.
- Mevcut yerel Ghidra 12.1.4 / JDK 21.0.13+9. Yalnız bu Worker'ın kendi
  headless çocuk süreçleri mevcut provider'ın normal cleanup yolunu kullandı.
- Bilinen Notepad örneği: SHA256
  `baefafd4c558e8ec66a5772b8ac8dc18d51789ccaf97be5fc66cd63a71caf75c`;
  adres `0x14000ad5c`. EXE hiçbir aşamada yürütülmedi.

## Gerçek kesinti, restart ve devam

RUN_ID `ea583fa0f1c540dd8d6f588231af92b9`.
Worker `dc63f64c8e4f47c9a1fae552ee91921a`, machine
`44422c838cef4f64832388622cc5d849`.

Planning/Analysis gerçek model çağrılarıyla iki bağımsız native iş gönderdi.
Gerçek Ghidra AnalyzeHeadless JVM'i çalışırken yalnız test REA istemcisi SIGKILL
ile öldürüldü (exit -9). Test hook'u sadece gerçek submit sonrasında istemcinin
sonuç okumasını bekletti; model kararlarını/native sonuçları üretmedi.
Ürün Worker'ı çalışmaya devam ederek iki sonucu kendi SQLite/SHA256 deposuna yazdı.
İki receipt tamamlandıktan sonra yalnız bu yeni yerel Worker normal SIGTERM ile
durdurulup yeniden başlatıldı. Aynı Worker/machine/manifest, yeni process session
ile iki receipt byte-for-byte korundu. Çalışan Worker'ın native çağrı ortasında
SIGKILL edilmesi bu canlı testin iddiası değildir.

| Task ID | Native işlem | Operation ID | Yerel kanıtlar | Dispatch |
|---|---|---|---|---|
| `stage-001/analysis-tool-0` | IDA pseudocode | `bebf388c24c89387b376a87e1046b8a970dbe6efbb84aa4dd46b49f8c30793ec` | receipt 37, provider 38, result 39 | 1 |
| `stage-001/analysis-tool-1` | Ghidra decompile | `c7c032df5435ae263c71018c27160077366ec72fec7fd9f44fc23a9eb7c6d823` | receipt 41, result 42 | 1 |
| `stage-003/analysis-tool-2` | yeni IDA xrefs | `7b9d6bc81563d1c9fdf096ada9729208e7a46450d54c0e70932b7abda698b7d7` | receipt 76, provider 77, result 78 | 1 |

İlk iki iş `--resume` ile Worker'dan alınıp atomik/idempotent olarak içe aktarıldı;
native işler tekrar dispatch edilmedi, attempt sayıları 1 kaldı. Üçüncü iş yeni
model kararıydı. Sayılar native analiz invocation/dispatch sayılarıdır; initialize,
database inventory ve diğer MCP protokol isteklerinin toplamı olarak sunulmaz.
IDA mevcut database'i yeniden keşfetti; Ghidra tamamlanmış sonucu doğrulanmış
receipt'ten kullandı, eski Java process'ine yeniden bağlandığı iddia edilmez.

Önceki Planner 24/Analyst 27 kararları cache'den korundu. Critic 55 ve Analyst-review
60 kurtarılmış sonuç 39/42'ye atıf yaptı. Replanner 67 aynı kanıtları kullandı.
Gerçek xref zinciri **55 → 67 → 70 → 77/78 → 108**:

- Critic ve Planner adresle xref istedi, Analyst daha önce provider 38'de
  gözlenmiş aynı database/target'a ait `WinMain` adıyla istedi.
- IDA gerçek entry xrefs sonucunda 2 incoming, 1 outgoing reference döndürdü;
  scope yalnız function entry, truncated=false. Tüm fonksiyon gövdesinin call
  graph'ı veya davranış eşdeğerliği değildir.
- Alias kanıt denetleyicisi yalnız karardan **önce** gözlenen, aynı target ve
  database'e ait tekil name→address eşlemesini kabul eder. Hayalî, gelecekte
  gözlenen, başka hedef/DB'ye ait veya belirsiz alias'lar regresyonda reddedilir.
- IDA/Ghidra aynı adres karşılaştırmaları 47 ve 83 korundu. Son Critic 108 yeni
  provider/xref 77/78'e atıf yaptı; nihai **`insufficient`**, goal_verified=false.
  Entry xrefs önceki pseudocode excerpt/naming farklarını tamamen çözmedi.

İki gerçek model isteği 120 saniye timeout verdi (evidence 91/92). İlk resume
`approval_required` durumunda durdu; sınırlı, açık ek continuation yalnız yarım
model kararlarını tamamladı. 10 gerçek model isteği / 8 kabul edilmiş karar / 2
timeout kalıcı bütçede kaldı. Tamamlanan workflow'a yapılan **ayrı tekrar-resume**
123 kanıtı, görevleri ve native operasyonları değiştirmedi. Son coordinator fence
4; control lease devralınması native execution session ile karıştırılmadı.

## Önceki başarısız koşumlar ve düzeltmeler

- `0f333370c96b48fb83ad47b162cb535e`: model uydurma sembol verdi; IDA final hata,
  Ghidra o aşamada ihtiyatlı `unknown`. Kayıtlar/guard'lar korundu. Kesin Ghidra
  engine hatası yalnız pool inactive ve bütün kendi çocukları çıkmışsa final
  failed receipt sayılacak şekilde düzeltildi; uncertain hata hâlâ unknown.
- `8f5736c7ebed4ad9837c29e85d7eece8`: native receipt recovery çalıştı, model
  timeout'ları ek devam gerektirdi. İlk harness bunu yanlışlıkla completed-run
  tekrarıyla karıştırdığı için genel rapor false kaldı. Bounded model continuation
  ve tamamlanmış-run tekrar denetimi ayrıldı. Eski false rapor değiştirilmedi.
- Paralel ArtifactStore erişimi unit testinde lock çakışması verdi; Worker
  kapsamındaki mutex eklendi, Sandbox store/korumaları değiştirilmedi.

Ham raporlar, Worker/client SQLite ve sonuç artefaktları repo dışındaki
`../orchestration-lab-worker/` altındadır; private profiller/secrets commit edilmez.
JSON özetinde içerik hash'leri ve bütün evidence ID'leri vardır. Bu yerel
dosyalar GitHub'da bulunuyormuş gibi sunulmaz.

## Sınırlar ve sonraki adım

Tamamlanmış native sonucu istemci ölümü ve Worker restartından sonra kurtarmak
kanıtlandı. Worker kendisi iş ortasında ölürse güvenilir tamamlanma receipt'i
olmayan iş **unknown** olur; otomatik native replay/adoption yoktur. Bu davranış
ayrı gerçek child-process testi + fixture native handler ile doğrulandı;
IDA/Ghidra process'i öldürülmedi. Bağlantı kaybı, bozuk receipt/result, stale
fence/session, eşzamanlı yazma, atomik import rollback ve yanlış kimlik testleri
unit/fixture entegrasyonlarıdır. Gerçek OS reboot/OOM/disk kaybı testi yapılmadı.

İlk Worker POSIX'tir; Windows-native servis/ACL/process katmanı, genel admin/GUI
handler'ları ve kaynak broker'ı sonraki iştir. HTTPS doğrulaması loopback TLS
fixture'da test edildi; gerçek LAN deployment yapılmadı. Ortak-secret HMAC ve
hash'ler üçüncü taraf imzalı attestation değildir. Aynı Gemma'nın farklı rolleri
bağımsız model doğrulaması sayılmaz.

Kurtarma diliminde ilerlemeyi engelleyen kritik kayıp/çift yürütme görülmedi.
Genel yan etkili Windows yönetimine geçmeden önce native orphan reconciliation
ve platforma uygun Worker ownership tasarlanmalı. Faz 3B guest collector ayrı
izolasyon/snapshot kapılarıyla geliştirilmeli. Bu tur kurulu REHKC 0.4.0,
VM'ler/ağlar/snapshot'lar değiştirilmedi; mevcut IDA MCP/SSH ve LM Studio
servisleri kapatılmadı. GitHub push/release yapılmadı.
