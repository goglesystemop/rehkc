# Kalıcı görevler, operasyon sözleşmesi ve güvenli resume

2026-11-02 — `feat/local-orchestration-core`, başlangıç `c19792e`.
[Denetim](ARCHITECTURE-CURRENT.md) ve [P1 yol haritası](ROADMAP.md) üzerine eklenen
opt-in altyapıdır. Kurulu REHKC 0.4.0 ve normal GUI yolu güncellenmedi.

**Sonraki gerçek doğrulama:** [LM Studio + IDA + Ghidra kesinti/resume raporu](DURABLE-ENGINES-LIVE.md).
Aşağıdaki ilk uygulama/test sınırları `85e18cb` teslimatının tarihsel kaydıdır;
takip raporu A/C'nin gerçek devamını ve B'nin güvenli inceleme bekleyişini açıklar.

## Gerçekleştirilen değişiklik

Mevcut `MasterOrchestrator`, thread scheduler, `Context`, `EvidenceStore`,
Planning/Analysis/Critic kararları ve araç adapterleri kullanılır. Yeni scheduler,
model protokolü veya hypervisor adapteri yazılmadı.

| Modül | Sorumluluk |
|---|---|
| [rea_operations.py](../app/rea_operations.py) | Sürümlü Operation/Invocation/Registry; parametre şeması, machine, privilege, effect, verification, rollback, resource, implementation parmak izi ve tekrar sınırı; operator Authority |
| [rea_task_store.py](../app/rea_task_store.py) | Aynı private SQLite içinde runs/tasks/attempts/events/checkpoints/resources/approvals; atomik claim/receipt, sahiplik ve bütçe |
| [rea_run_coordinator.py](../app/rea_run_coordinator.py) | Mevcut Master çevresinde bounded pencere, keşif, replay, reconciliation ve fencing |
| [rea_durable_analysis.py](../app/rea_durable_analysis.py) | Mevcut statik uzman/araçların güvenilir kaydı ve statik CLI girişinin bağlantısı |
| [rea_llm_orchestration.py](../app/rea_llm_orchestration.py) | Opt-in kalıcı Planning/Analysis/Critic kararları, araç görevleri, alias/critic takip akışının yeniden kurulması |
| [rea_orchestrator.py](../app/rea_orchestrator.py) | Dış journal transaction'ına katılabilen append; Task invocation/replay ve Context operasyon kimliği; eski scheduler varsayılanları korunur |
| [rea_orchestration.py](../app/rea_orchestration.py), [rea_tasks.py](../app/rea_tasks.py) | `--durable` / `--resume`; durum, pause, somut onay ve gerekçeli bütçe artırımı |

Python callback/pickle, modelden gelen shell/Python veya uzaktaki yönetici tokenı
checkpoint'e yazılmaz. Handler/discovery/recovery kaynakları ve uygulama kodunun
SHA256'sı kimliğe katılır. Dinamik/inspect edilemeyen plugin açık implementation
parmak izi vermeli; closure/config değerleri de operator configuration'da yer almalı.

## Yaşam döngüsü ve veri tutarlılığı

Run: `waiting → running → paused/resuming → completed/failed/approval_required`;
`unknown` sözleşmede ayrıca tanımlıdır. Alt görevler `waiting`, `running`,
`completed`, `failed`, `unknown`, `approval_required` durumlarını taşır; run pause
alt görevleri silmez. Her geçiş/deneme ayrı geçmiş kaydıdır.

- Kimlik: run UUID, hedef SHA256 + yol, configuration/authority/code parmak izi;
  aşama/görev kimliği, bağımlılıklar, operation/version/machine/idempotency key.
- Model seçimi/bütçesi run config'de; gerçek model/transport, prompt/karar, kullanım
  ve atıflar mevcut evidence kayıtlarında. Araç/provenance/VA/DB kayıtları korunur.
- `BEGIN IMMEDIATE`, SQLite `synchronous=FULL`, connection lock ve UNIQUE kayıtlar
  tek DB'yi kullanan eşzamanlı koordinatörlerin tutarlılığını sağlar.
- İşlem receipt'i ile task `completed` güncellemesi **aynı transaction** içindedir.
  Evidence parent/run/target ve payload hash doğrulaması transaction'a katılır.
  Receipt öncesindeki gözlemler de silinmez; yarım sonuç tamamlanma sayılmaz.
- Checkpoint, run/target/config/key/revision ve digest içerir. Resume önce eski
  kanıtları, tamamlanma receipt'lerini ve checkpoint'leri doğrular. Hedef, araç
  kimliği, model konfigürasyonu, authority veya kod değişmişse otomatik resume reddedilir.
- Bir run/operation idempotency key tek görev içindir; ayrı run'lar otomatik olarak
  aynı işe dönüştürülmez. Tamamlanan run mühürlenir; yeni görev için yeni run gerekir.
- `completed` işlemin kayıtlı akışının tamamlandığını belirtir. Tool failure kanıtının
  kaydedilmesi veya Critic'in `insufficient` demesi doğrulanmış analiz başarısı değildir.

## Kesinti ve kurtarma

| Durum | Davranış |
|---|---|
| Claim öncesi çökme | Çalışmamış görev ilk attempt ile başlar |
| Receipt tamam, sonraki checkpoint yok | Receipt doğrulanır; tamamlanan analiz çağrılmaz |
| Yerel salt okuma/hesaplama yarım | Hedef yeniden hash/signature kontrolünden geçer; yalnız kayıtlı recovery kuralı ve kalan bütçeyle yeniden denenebilir |
| Model servisi kopması / timeout / bellek hatası | Deterministik kanıt korunur; geçici transport hatası durable modda pause üretir. Açık resume aynı karar adımını en fazla iki attempt içinde yeniden deneyebilir; harcanmış rezervasyon silinmez |
| Geçersiz JSON / uydurulmuş atıf / deterministik hata | Hata kanıtı saklanır; aynı koşulda sınırsız tekrar yok |
| MCP/SSH cevabı kayıp, kurulum/VM/session yan etkisi belirsiz | `unknown`, ardından `approval_required`; native kaynak rezervasyonu tutulur, otomatik tekrar yapılmaz |
| Bağımsız kontrol işlemin gerçekten tamamlandığını gösterirse | Güvenilir recovery adapteri yeni kanıt referanslarıyla `complete` receipt'i oluşturabilir; eski unknown attempt geçmişi korunur |
| Dış durum hâlâ bilinmiyorsa | Onay kutusu belirsizliği başarıya çevirmez. `approve` quarantine temizlemez veya authority genişletmez |
| Süreç sahibi hâlâ canlı veya başka host üzerindeyse | Heartbeat eski olsa bile zorla devralınmaz; lease süresi geçmesi ölüm kanıtı değildir |

Linux host/boot ID, PID ve process start ticks yeniden keşfedilir; PID reuse ve
reboot sonrası eski sahip ayrılır. Yeni fence eski koordinatörün geç sonuç veya
kanıt yazmasını reddeder. Normal kapatma da receipt'siz attempt'i `unknown` bırakır.

**Önemli sınır:** İlk sürüm aynı yerel SQLite'ı paylaşan koordinatörler içindir.
Ağ dosya sisteminde SQLite ile dağıtık kilit garantisi verilmez. Uzak makine
sahipliği/kimliği ve server-side fencing bir sonraki Lab Manager/broker dilimidir.

## İzin ve kaynak sınırları

Authority operator tarafından oluşturulur: principal → machine → exact operation /
privilege ve isteğe bağlı parametre şeması. Örneğin dosya/servis kapsamı bu şemada
sınırlandırılabilir. Rutin yetkili işlemler tekrar onay sormaz. Destructive işlem
somut task digest'i ve gerekçeli operator onayı ister. Kapsam dışı makine/işlem
onayla yetki kazanamaz; yeni yetkili görev/explicit migration gerektirir.

Bu sözleşme install/config/file/service/process/VM işlemlerini temsil edebilir;
**bu turda genel Windows/Linux yönetim handler'ları eklenmedi.** Yeni adapter'ler
kendi authentication, parametre/gerçek hedef doğrulaması, discovery ve recovery
uygulamasını sağlamalıdır. Yerel Authority uzak kimlik doğrulaması değildir.

Varsayılan durable job: 64 attempt, 16 mantıksal model kararı, 262144 token
rezervasyonu, 1 saat pencere rezervasyonu, 24 saat wall deadline. LLM CLI mevcut
uzun çağrılara uygun olarak token kotasını 1048576, pencere rezervasyonunu 4 saat
yapar. Alt pencere mevcut 0–3600 saniye sınırını korur; bütün job süresi resetlenmez.

Token rezervasyonu context/output ve transport retry/cloud ihtimali için
korumalı üst tahmindir; ölçülen kullanım mevcut model kanıtında ayrıca bulunur.
`model_calls` mantıksal karar isteği sayar; adapter içindeki sınırlı transport
retry'si ayrıca evidence'da raporlanır. Cost ledger altyapısı vardır; fiyat/kota
servisi ve otomatik maliyet ölçümü **henüz yoktur**. Mevcut OAuth erişimi API
anahtarına çevrilmez, veri aktarım izni genişlemez.

Pencerenin tüm süresi ve belirsiz model kullanım rezervasyonu peşinen tutulur;
crash/pause sonrası tahmini harcamaya iade yapılmaz. Böylece restart bütçeyi
sıfırlamaz; rezervasyon gerçek geçen zaman/fatura olarak sunulmaz. Gerekçeli operator
artırımı tüketimi silmeden ayrıca loglanır. Wall deadline bu komutla uzatılmaz.

Legacy evidence kotası 128 kayıt/16 MiB kalır. Yalnız durable run için 4096 kayıt /
64 MiB; tek item 4 MiB sınırı korunur. Bütün geçmiş DB'yi büyütebilir; otomatik
arşivleme/retention henüz yoktur. Aynı SQLite kapsamındaki machine/resource
rezervasyonları bağımsız işleri paralel, çakışan işleri tekil tutar. Mevcut 2–4
thread ve 16 görev/plan sınırı korunur. Global RAM/GPU/VRAM broker'ı eklenmedi;
mevcut native memory/timeout/cleanup guard'ları kullanılır.

IDA/Ghidra yarım işlemlerini otomatik replay edecek yeni recovery attestation'ı
yoktur: güvenli duruş tercih edilir. Yeni IDA işi mevcut dirty marker/target mapping
ve native lease kontrollerinden geçer. `local` mevcut yerel dispatcher kimliğidir;
uzak Windows laboratuvarının kalıcı fiziksel machine UUID'si olduğu iddia edilmez.
Yeni Lab Manager gerçek machine registry/auth/discovery katmanını tamamlayacaktır.

Sandbox capture kayıtlı operation olsa da profile/known-source/snapshot/NIC'siz
izolasyon/cleanup/quarantine kontrolleri aynen geçerlidir. VM 116 disposable
olarak eklenmedi. Recovery VM başlatmaz, snapshot restore etmez veya ağ değiştirmez.

## Kullanım

Depo kökünden, proje ortamının Python'u ile (`python3` burada o interpreter):

```bash
python3 app/rea_orchestration.py /tam/yol/bilinen.elf \
  --state /tam/yol/gelistirme-gorevleri.sqlite --durable --timeout 120
```

JSON içindeki `run_id` saklanır. Kesinti sonrası **aynı hedef, kod ve config** ile:

```bash
python3 app/rea_orchestration.py /tam/yol/bilinen.elf \
  --state /tam/yol/gelistirme-gorevleri.sqlite --resume RUN_ID --timeout 120
python3 app/rea_tasks.py --state /tam/yol/gelistirme-gorevleri.sqlite --run RUN_ID status
python3 app/rea_tasks.py --state /tam/yol/gelistirme-gorevleri.sqlite --run RUN_ID pause
```

Run kimliği alınamadan süreç kapanmışsa `python3 app/rea_tasks.py --state
/tam/yol/gelistirme-gorevleri.sqlite status` son 20 görevi listeler.

Planning/Analysis/Critic mevcut CLI'sine `--durable` veya `--resume RUN_ID` eklenir:

```bash
python3 app/rea_llm_orchestration.py /tam/yol/bilinen.elf \
  --state /tam/yol/gelistirme-ajanlari.sqlite --engine /tam/yol/rea-engine \
  --goal 'Fonksiyonu statik kanıtlarla incele' \
  --provider lmstudio --base http://127.0.0.1:1234 --model OPERATOR_MODEL_ID \
  --durable --timeout 1800
```

Resume'da aynı goal/model/provider/engine/IDA config/cloud izinleri verilir;
`--durable` yerine `--resume RUN_ID` kullanılabilir. Tamamlanmış model kararları
ve tool receipt'leri yeniden transport çağrısı yapılmadan okunur. Yarım yürütmede
trusted workflow yeniden kurulur; rol sıra kimlikleri, causal refs, alias'lar,
critic karşılaştırma/followup kayıtları aynı kalır. Nihai rapor checkpoint'i
bitmiş işi tekrar planlamaz. OAuth izinleri yine açık CLI seçenekleriyle verilir;
kimlik bilgileri journal'a kopyalanmaz.

Bütçe örneği; yeni authority veya karantina temizliği sağlamaz:

```bash
python3 app/rea_tasks.py --state /tam/yol/gelistirme-ajanlari.sqlite --run RUN_ID \
  extend-budget --add '{"tokens":65536,"active_ms":120000}' \
  --reason 'Eksik bağımsız doğrulama için ek bounded pencere'
```

Destructive test/gelecekteki handler için `status` ile somut task/spec digest'i
incelenir; `approve --task TASK_ID --digest SPEC_SHA256 --reason '...'` yalnız
henüz başlamamış policy bekleyen adıma uygulanabilir. Belirsiz dış işlem için
bu komut yerine adapter reconciliation/operator incelemesi gerekir.

## Doğrulama ve dürüst sınırlar

- Başlangıç: **283 mevcut test geçti**. Localhost test fixture'ları ilk sandbox
  socket kısıtına takıldı; aynı fixture'lar gerekli yerel erişimle tekrar geçti.
- Son regresyon: **22 paket, 326 test geçti** (283 eski + 43 yeni).
- Yeni [task testleri](../tests/test_durable_tasks.py): transaction rollback,
  bozuk checkpoint/receipt/evidence, target/tool kimliği, eşzamanlı iki connection,
  stale fence/owner, idempotency, dependencies, authority/parametre/privilege,
  belirsiz side effect, bağımsız reconciliation, bütçe, gerçek yerel timeout.
- [Workflow testleri](../tests/test_durable_workflows.py): gerçek child process
  SIGKILL + known C→ELF statik uzmanlar; ayrıca **simüle** model/IDA/Ghidra ile
  karar replay, yarım review, model outage/recovery ve iki tur/tek xref followup.
  Model/uzak araç testleri canlı LLM/Windows testi değildir.
- [Kalıcı canlı süreç probu](../tests/durable_live_probe.py) dört gerçek kesinti
  noktasının SQLite ve ELF/source kanıtlarını repo dışındaki geliştirme work
  dizininde saklar. ELF hiçbir testte çalıştırılmaz.

Yerel canlı süreç raporu: `../orchestration-durable/live-final/report.json`.
Aşağıdaki her satırda gerçekten `SIGKILL` uygulandı, yeni Python process ile
aynı private SQLite açıldı. Eski kanıtların tamamı birebir korundu ve hedef
ELF SHA256 değişmedi.

| Kesinti | Run ID | Son durum / receipt kanıtı |
|---|---|---|
| Claim öncesi | `335d1ae6b6474f4f8ba28a72919fb11f` | completed; header/string/validator receipt 16/15/23; hepsi tek attempt |
| Yerel okuma receipt'i öncesi | `4e2abf02b1d141168eebc6114675e86d` | completed; statik receipt 12/13/20 aynen kullanıldı; yalnız yarım okuma ikinci attempt, yeni receipt 32 |
| Statik receipt'ler sonrası, scheduler checkpoint'i öncesi | `1b6bdc475cf34ce69be6dbd4d2f738c9` | completed; receipt 13/12/20; bitmiş uzmanlar ikinci defa çağrılmadı |
| Test fixture dosya yan etkisi sonrası | `d97ca9eb3457405cb9fc4859aa3260c3` | approval_required; kontrollü adım tek attempt, tamamlanma receipt'i yok; dosyaya ikinci kez yazılmadı |

İlk üçü gerçek yerel analiz/koordinatör kurtarmasıdır. Son satırdaki dosya
etkisi gerçek olsa da uzak kurulum/VM davranışının **fixture simülasyonudur**.
Regresyon özetleri/logları `../orchestration-durable/regression.json` ve
`final-*.log`; bunlar repo dışı yerel kanıtlardır, GitHub'da varmış gibi gösterilmez.
Probu yeniden üretmek için boş/yeni bir output dizini seçilir:

```bash
python3 tests/durable_live_probe.py --work /tam/yol/yeni-kurtarma-probu
python3 tests/test_durable_tasks.py
python3 tests/test_durable_workflows.py
```

Bu tur gerçek OS reboot, kernel OOM, SSH kesme, canlı LM Studio/Ollama/OAuth
restart, IDA/Ghidra prosesini öldürme veya VM/sandbox recovery yapılmadı. Bunlar
kanıtlanmış canlı kurtarma gibi sunulmaz. Bozuk veri kontrolleri accidental
corruption içindir; DB sahibi saldırganın yapabileceği yeniden hash yazımına karşı
imzalı attestation değildir. Disk kaybı/yetersizliği, backup/restore, saatler süren
soak, schema/config upgrade migration ve farklı host'tan server-side lease
sonraki dilimlerdir. Genel exactly-once garantisi verilmez.

2026-11-02 sonraki dilim: [kalıcı Lab Worker](LAB-WORKER.md) native araç
sahipliğini REA istemcisinden ayırır. Tamamlanmış Worker receipt'leri gerçek
istemci SIGKILL ve orderly Worker restart sonrasında kurtarıldı;
[canlı rapor ve devam eden sınırlar](LAB-WORKER-LIVE.md). Bu ek, yukarıdaki
ilk aşama testlerini geçmişe dönük olarak genişletilmiş kanıt saymaz.
