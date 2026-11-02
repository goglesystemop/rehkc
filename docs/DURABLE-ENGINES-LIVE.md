# Gerçek çok motorlu checkpoint/resume doğrulaması

2026-11-02. Dal `feat/local-orchestration-core`, başlangıç HEAD `85e18cb`,
başlangıç çalışma ağacı temiz. [Kalıcı görev altyapısı](DURABLE-TASKS.md)
üzerinde gerçek LM Studio + resmî IDA MCP + Ghidra kullanıldı.

**Sonuç:** A tamamlanan adımları tekrarlamadan devam etti; C tamamlanmış run'ı
analiz/model çağrısı yapmadan açtı. B belirsiz native işlemleri tekrarlamayı
reddedip inceleme bekledi. Nihai Critic değerlendirmeleri `insufficient` kaldı.
Ürün `app/` kaynakları değiştirilmedi; sorun görülmediği için scheduler veya
adapter yeniden yazılmadı. Bu teslimat test harness'i, kanıt doğrulayıcı,
regresyon testleri ve rapor ekler.

## Gerçek kapsam ve native sahiplik

`LocalModelAdapter`, `LlmAnalysis`, `RunCoordinator`, registry, TaskStore,
EvidenceStore ve **gerçek AgentTools/IdaProvider/Ghidra MCP adapterleri** kullanıldı.
Model kararları veya araç çıktıları kayıttan oynatılmadı/simüle edilmedi.

[Test supervisor'ı](../tests/durable_engines_live_probe.py) native adapterleri
sahiplenir; [REA test worker'ı](../tests/durable_engines_worker.py) bunlara private
Unix socket üzerinden yalnız mevcut allowlist'teki analiz taleplerini iletir.
Gerçek provider gözlemleri geri geldiğinde worker'ın Context/fencing kontrolleriyle
SQLite'a yazılır. Worker ölürse supervisor native işlemi doğal biçimde tamamlar;
geç sonucu SQLite'a kendisi yazamaz. Bu ayrım SIGKILL'in stdio native oturumunu
istemeden kapatmasını önlemek içindir.

**Bu test supervisor'ı üretim Lab Manager/distributed broker değildir.** Uzak
kimlik doğrulaması veya server-side fencing sağlamaz. Gerçek doğrulama, native
sahipliği worker dışında tutulan bu düzenek için geçerlidir. Native süreçleri
bizzat sahiplenen normal CLI'nin aynı PID'leri SIGKILL sonrasında yeniden
sahiplenmesi/otomatik native recovery'si bu testle kanıtlanmış sayılmaz.

Yalnız iki yeni REA test worker PID'sine SIGKILL gönderildi. Mevcut LM Studio,
IDA MCP, SSH tüneli veya kullanıcı Ghidra servisi kapatılmadı. Her koşum sonunda
yalnız test supervisor'ının oluşturduğu geçici Ghidra stdio/headless oturumu
normal cleanup ile kapatıldı. IDA sunucusu ve ödünç alınan DB worker'ı açık kaldı.

## Sabit hedef ve araç kimliği

- Notepad PE: `../orchestration-ida/notepad.exe`; SHA256
  `baefafd4c558e8ec66a5772b8ac8dc18d51789ccaf97be5fc66cd63a71caf75c`.
  Adres `0x14000ad5c`; hedef hiçbir koşumda çalıştırılmadı ve hash değişmedi.
- Windows girdisi: `C:\Windows\System32\notepad.exe`. İlk MCP envanteri boştu;
  bilinen dosya bir defa headless analiz için açıldı, başlangıç pseudocode sorgusu
  başarılı oldu. Sonraki bütün ajan sorguları mevcut instance'ı ödünç aldı:
  **`d5f62e1e51f5`** (`opened_by_rea=false`). Explicit save/patch/rename yapılmadı.
  IDB input hash doğrulaması güncel uzak disk dosyasının ayrı attestation'ı değildir.
- IDA Professional 9.5 laboratuvarı kullanıcı tarafından doğrulanmış sürümdür.
  Bu koşumda resmî MCP **`20261028.0.3`**, Domain reference **`0.5.1`** gerçek
  cevaptan kaydedildi. Endpoint `http://127.0.0.1:18737/mcp`, Streamable HTTP.
- Ghidra **12.1.4**, paketlenmiş JDK/REA motor ortamı; kurulu 0.4.0 yalnız
  read-only runtime/tool girdisi olarak kullanıldı. Ghidra hedefi kopyalayıp
  geçici read-only projede analiz etti.
- Gerçek model: **Gemma4 12B Q4_K_M**, mevcut `gemma4-12b` kaynağı;
  geçici instance `rea-durable-live`, context **16384**, output **1024**,
  parallel **2**. Transport `http://127.0.0.1:1234/v1/chat/completions`.
  Başta model yüklü değildi; mevcut dosya yüklendi, model indirilmedi.
  Cloud/OAuth transportu kullanılmadı veya değiştirilmedi.
- Her run kendi target/config/code/authority parmak izini sakladı. A ve onun
  resume/C denemeleri aynı config ile yürüdü; task kimlikleri ve receipt'ler korundu.

## Gerçek koşumlar

| Koşum | RUN_ID | Model istekleri | Gerçek analiz çağrıları | Son durum |
|---|---|---:|---|---|
| Kesintisiz referans | `1372827c2ab048c68285e75a7e6f5118` | 8 | IDA pseudocode 1, Ghidra pseudocode 1, IDA xref 1 | run completed; analiz partial; Critic insufficient |
| A + resume | `ca6f7ddde50846aea1f18d382f99a12d` | 2 önce + 6 sonra | Aynı dağılım: toplam 3, tekrar 0 | run completed; analiz partial; Critic insufficient |
| C, A'nın tekrar resume'ı | Aynı A RUN_ID | **0 yeni** | **0 yeni** | 107 evidence kaydı ve task kayıtları aynı |
| B + resume | `613fdd2946b446eea95c83397ff81f54` | 2 önce, 0 sonra | IDA pseudocode 1, Ghidra pseudocode 1; tekrar 0 | approval_required; analiz paused; nihai Critic yok |

Bütün sayılar gerçek supervisor çağrı logları ve model request evidence'ından
çıkarıldı. IDA için referans/A'da **2**, B'de **1** gerçek `execute_python` çağrısı
vardır. Başlangıçtaki doğrudan IDA pseudocode kontrolü bunlardan **ayrı 1** çağrıdır.
Ghidra için A/B'de `procedure_pseudo_code` wire çağrısı **birer kez** kaydedildi;
referansta mantıksal adapter çağrısı 1 kayıtlıdır, düşük seviye Ghidra wire
instrumentation A/B öncesinde eklendi. Initialize, inventory ve open_binary gibi
hazırlık çağrıları ayrı loglandı; decompilation tekrarları gibi sayılmadı.

### A — tamamlanan analiz sonrası kesinti

Kesme noktası: her iki motorun sonuçları ve atomik receipt'leri yazıldıktan sonra,
ilk Analyst Review/Critic başlamadan önce. Worker exit `-9`.

| TASK_ID | Korunan receipt | Attempt önce/sonra |
|---|---:|---|
| `stage-000/headers` | 13 | 1 / 1 |
| `stage-000/strings` | 12 | 1 / 1 |
| `stage-000/validator` | 20 | 1 / 1 |
| `decision/planner/0` | 25 | 1 / 1 |
| `decision/analyst/0` | 28 | 1 / 1 |
| `stage-001/analysis-tool-0` — IDA pseudocode | 37 | 1 / 1 |
| `stage-001/analysis-tool-1` — Ghidra pseudocode | 41 | 1 / 1 |

**7/7 tamamlanmış görev** aynı receipt ile korundu; eski evidence satırlarının
tamamı birebir aynı kaldı. Hedef hash/config aynı, fence `1 → 2`; C'de `→ 3`.

Gerçek kanıt zinciri:

1. IDA tool result **35**, Ghidra tool result **39**; karşılaştırma **44**.
2. Resume'da Analyst Review **52**, Critic **57** doğrudan **35/39**'a atıf yaptı.
3. Critic **57**, `ida_xrefs` önerdi; gerçek Planner **64** ve Analyst **67**
   hem eski motor kanıtlarını hem Critic kararını kullanarak yeni görevi seçti.
4. `stage-003/analysis-tool-2`: IDA provider observation **73**, xref result **74**;
   kaynak hedef hash'i, aynı DB instance, VA, template/reference/provenance kaydedildi.
5. Yeni karşılaştırma **79**, nihai Critic **87** yeni xref **74**'ü değerlendirdi;
   karar **insufficient**. Xref 2 incoming / 1 outgoing, truncation=false;
   yalnız function-entry kapsamıdır, tam call graph değildir.

Ghidra MCP oturum havuzu resume sonrasında aynı **PID 36389** ile tekrar alındı;
`reused=true` ve yalnız health amaçlı `tools/list` ile **207 araç** görüldü.
Tamamlanmış pseudocode sorgusu tekrar edilmedi. Bu health kontrolü MCP istemcisi /
oturum havuzunu doğrular; ikinci bir Ghidra decompilation başarı testi değildir.
IDA'nın yeni xref sorgusu aynı DB instance'ını yeniden seçip input hash'ini doğruladı.

### B — gerçek istek gönderilmişken kesinti

Kesme noktası: IDA için gerçek `execute_python` HTTP isteğinin byte'ları gönderildi,
cevap supervisor tarafından okunmadan önce worker SIGKILL ile kesildi. Remote
IDA CPU'sunun tam o anda hâlâ çalıştığı iddia edilmez; cevabı alınmamış gerçek
istek ve worker'ın tamamlanmayı bilememesi sınanır. Aynı anda Ghidra isteği de
kabul edilmişti ve worker öldükten sonra doğal biçimde tamamlandı.

Resume'da:

- Başlık/string/validator ve iki ilk model kararı: **5 görev**, receipt ve attempt'ler
  değişmeden korundu.
- `stage-001/analysis-tool-0` / `analysis.ida_pseudocode` ve
  `stage-001/analysis-tool-1` / `analysis.ghidra_decompile`:
  `running → unknown → approval_required`, attempt **1** kaldı, receipt **NULL**.
- Yeni native çağrı **0**, yeni model çağrısı **0**. Her iki geç gerçek sonuç için
  `worker_response_discarded` loglandı. Evidence'a provider/tool-result eklenmedi.
- Eski evidence satırları birebir korundu; eklenen kayıtlar resume planı, task
  refusal/failure ve run sonucu. Son toplam **39 kayıt**.
- Reconciliation gerekçesi `No trusted external reconciliation adapter`.
  Native provider işlemi doğal biçimde tamamladığı için IDA dirty marker'ı
  temiz olabilir; bu durum tek başına journal'daki missing receipt'i tamamlamaz.
  Kaynak rezervasyonları ve insan incelemesi gereksinimi korunur.

Bu senaryo **otomatik native recovery başarısı değildir**. Gerçek belirsiz
sonucun güvenle durdurulması ve kör tekrarın önlenmesi başarıyla doğrulandı.

## Testler, dosyalar ve yeniden üretme

- Mevcut **326 test** başlangıçta ve son regresyonda yeniden geçti.
- [Kanıt doğrulayıcı](../tests/durable_engine_proof.py) için
  [8 yeni test](../tests/test_durable_engine_proof.py): yinelenen native çağrı,
  değiştirilmiş attempt/receipt, yanlış run/task, bağlantısız atıf, eksik Ghidra,
  tekrar resume ve unknown side effect. Bunlar sentetik verifier testleridir;
  canlı model/araç testleriyle karıştırılmaz. Sonuç **23 paket, 334 test geçti**.
- `packaging/ci_release.py` yeni unit testini gelecekteki CI listesine ekler;
  release/push veya paket sürüm değişikliği yapılmadı.
- Yerel tam raporlar: `../orchestration-durable-engines/{reference,scenario-A,scenario-B}/`:
  `delivery.json`, `evidence.sqlite`, `before-cut.json`, `proof.json`, `native-calls.jsonl`
  ve worker stdout/stderr. `before-cut.json` yalnız kesintili koşumlarda bulunur.
- [Repo içi sonuç özeti](DURABLE-ENGINES-LIVE.json) kanıt kimliklerini, sayaçları,
  artifact hash'lerini ve sınırları taşır. Büyük/raw kanıtlar Git'e eklenmedi.

Yeni/boş work dizinleriyle, proje Python'u ve erişilebilir mevcut servislerle:

```bash
python3 tests/durable_engines_live_probe.py --scenario reference \
  --work /tam/yol/yeni-referans --target /tam/yol/dogrulanmis-notepad.exe \
  --package /tam/yol/rehkc-runtime --model TEST_MODEL_ID
python3 tests/durable_engines_live_probe.py --scenario A \
  --work /tam/yol/yeni-senaryo-a --target /tam/yol/dogrulanmis-notepad.exe \
  --package /tam/yol/rehkc-runtime --model TEST_MODEL_ID
python3 tests/durable_engines_live_probe.py --scenario B \
  --work /tam/yol/yeni-senaryo-b --target /tam/yol/dogrulanmis-notepad.exe \
  --package /tam/yol/rehkc-runtime --model TEST_MODEL_ID
```

A, tamamlanan aynı RUN_ID için C'yi de çalıştırır. Worker gerçek resume'ı
`--resume RUN_ID` ile açar; target/goal/model/config değişimi yapılmaz. Harness bu
lab'ın Notepad adres/DB senaryosuna özeldir; **genel RunCoordinator ve operation
sözleşmesi bu örneğe göre değiştirilmedi.**

## Kalan eksikler ve sonraki aşama kararı

A/C'de devam etmeyi engelleyen veri kaybı/duplicate execution hatası bulunmadı.
B'de güvenli duruş çalışıyor; kesintisiz tam native otonom kurtarma henüz yok.
Sonraki Lab Manager diliminde kalıcı tool worker sahipliği, authenticated
server-side fencing ve bağımsız/native completion receipt uzlaştırması gerekir.
Bunlar geniş otonom native resume iddiası için ön koşuldur; mevcut güvenli
Phase 3B geliştirmesini durduran bir regresyon değildir.

Diğer sınırlar:

- Host/VM reboot, MCP/SSH servis restart veya koparma, OOM/disk kaybı ve saatler
  süren soak bu turda canlı test edilmedi. Servisler özellikle kapatılmadı.
- Gemma'nın bounded context'i eski sonuçları son turlarda çıkarabilir. Referansın
  son Critic'i Ghidra kaydını güncel excerpt listesinde göremediğini söyledi;
  kaynak evidence DB'de mevcuttu ve ilk Critic iki motoru da kullandı. A'nın
  son gerekçesinde de structured citation listesi dışındaki metinsel `[39]`
  görüldü. Güvenilir nedensel proof yalnız structured refs + parent bağlarına
  dayanır. Context/evidence seçimi P3'te geliştirilmeli; sufficient zorlanmadı.
- Aynı modelin farklı rolleri bağımsız model doğrulaması değildir. Byte validator
  ve iki motor karşılaştırması kapsamlı davranış eşdeğerliği ispatı sağlamaz.
- Başta boş IDA envanteri için açılan test Notepad DB worker'ı kullanılabilir
  bırakıldı; VM/ağ/snapshot yapılandırması ve çalışan 0.4.0 değişmedi.
