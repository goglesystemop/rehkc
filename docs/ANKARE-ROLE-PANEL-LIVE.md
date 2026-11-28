# AnkaRe — panelden ilk gerçek karma analiz kabulü

2026-11-19; dal `feat/local-orchestration-core`, HEAD `4a328ed`.
Commit/push yok. Önceki rapor: `ANKARE-ROLE-PANEL.md`.
Kanıt kökü: `work/ankare-role-panel-live-20261119/`.
Manifest: `ANKARE-ROLE-PANEL-LIVE-EVIDENCE.json`.

## Sonuç ve gerçek GUI sınırı

Yeni ve tek gerçek analiz RUN_ID **`b5ff2e70363141f1bcb3e506be3a2c15`**.
KDE/Wayland ana penceresinden **Otonom analiz → Amaç odaklı statik analiz**
açıldı. Gerçek Qt seçiciler ve QTest fare/klavye olaylarıyla hedef, fonksiyon,
girdi, motor, sağlayıcı/model, bütçeler, manuel pin'ler ve aktarım izinleri
girildi. Kullanıcının insan tıklaması varmış gibi sunulmaz.

**Başlat**, gerçek `GoalDialog.start → _launch → QProcess → rea_goal_analysis.py`
yolunu kullandı. `_launch`, `_command`, QProcess veya adapter'lar intercept
edilmedi. GUI model ataması yerine başka CLI konfigürasyonu çalıştırılmadı.
Yalnız ana pencerenin alakasız model/katalog/bellek polling timer'ları testte
kapatıldı; görev penceresinin worker ve inference yolları değiştirilmedi.
`live-2/proof.json` gerçek program/argv/PID'leri, GUI belgesini ve aşamaları
kaydeder; `worker_launch_intercepted=false`, `adapter_intercepted=false`.

Geliştirme config/data/cache/tools dizinleri izoledir. Mevcut managed tool
receipt'i yalnız okunarak Ghidra/JDK ortamı alt sürece aktarıldı; keşif,
kurulum, güncelleme veya kurulu 0.4.0 değişikliği yapılmadı. Hedef ELF
çalıştırılmadı. `selected-roles.png`, `before-start.png`, `completed.png`,
`evidence-resumed.png`, `reopened.png` gerçek exposed Wayland widget'larıdır.

| Durum | Gerçek sonuç |
|---|---|
| Kalıcı workflow | **completed**, 19/19 task completed |
| Critic | **sufficient** (#76) |
| Sonlu TaskContract | **satisfied=true**, transform + [4], yalnız Ghidra |
| Rapor | **partial**, scoped_claims_verified |
| Genel program ispatı | **goal_verified=false** |
| Aynı RUN_ID completed resume | **2/2**, yeni inference/native/evidence yok |
| Native cleanup | **native_cleanup_confirmed=true** |
| SQLite | **integrity_check=ok** |

## GUI atamaları, pin ve gerçek karar zinciri

| Rol | GUI'deki sabit model | Gerçek inference |
|---|---|---:|
| Planner | LM Studio `gemma4-12b`, manuel/pin | 2: ilk ret + tek kontrollü repair |
| Analysis (`analyst`) | AnkaRe OAuth `gpt-6.1-sol`, manuel/pin | 1 |
| Analyst Review | Aynı OAuth `gpt-6.1-sol`, manuel/pin | 1 |
| Critic | LM Studio `gemma4-12b`, manuel/pin | 1 |

Run kaydı:
`live-2/data/goal-runs/8a744ea3dd9448d29a67700258a1f06e/run.json`.
Yanındaki `role-policy.json` ve `task-contract.json`, SQLite immutable
configuration içeriğiyle eşleşir. Account/client/resource/model binding'leri
seçilen eski başarılı OAuth receipt'i ve gerçek yeni response provenance'ıyla
aynıdır. Üç worker sürecinde configuration hash değişmedi.

Hedef SHA256:
`681540b144ed58855313cc40a328fd96e7611861f1f7abb53ef09f905bc4f76a`.
Fonksiyon `transform`, argüman `[4]`, motor **Ghidra**, alternatif **[]**.
Beklenen 19 değeri model goal'ına cevap olarak eklenmedi.

| Kanıt | Karar / gözlem |
|---|---|
| #25, #27 | İlk Gemma Planner `radare_disassemble` + Ghidra önerdi. Tam yanıt yerel TaskContract motor kuralıyla **reddedildi**; radare2 çalışmadı. #25 provider yanıt receipt'idir, kabul edilmiş agent kararı değildir. |
| #29, #30, #32, #33 | Aynı Planner'a tek kanıta bağlı repair; yalnız `ghidra_decompile/transform` kabul edildi. İlk ret ve repair geçmişi korundu. Planner'ın typed return=0 iddiası başarı sayılmadı. |
| #40, #42 | Gerçek cloud Analysis, 0 iddiasının desteklenmediğini söyledi; zorunlu Ghidra eylemini seçti. |
| #47 | Gerçek Ghidra **12.1.4** decompilation: `param_1 * 3 + 7`. Task binding hedef/contract/engine/operation identity içerir. |
| #52 | Bağımsız ELF/objdump byte validator: Planner #32'nin 0 iddiası **refuted**, gözlenen sonuç **19**. |
| #62, #64 | Gerçek cloud analyst-review, #47 ve #52 ile transform(4)=19 dedi; genel eşdeğerlik iddia etmedi. |
| #71 | Cloud review #64 bağımsız bounded decoder ile **verified**, 19. |
| #74, #76 | Gerçek Gemma Critic, [1,47,52,64,71] referanslarıyla sonlu kapsamı **sufficient** değerlendirdi. |
| #82, #87 | Critic'in typed 19 iddiası **verified**; güncel narrative audit findings **[]**. |

Yanlış motor önerisi gerçek araçtan önce engellendi. Retten sonraki repair
aynı role/modeldedir; başka modele geçiş veya scope'u sessiz değiştirme yoktur.
İlk yanıt şema bakımından parse edilebilir olmasına rağmen yetkili TaskContract
motor şartını karşılamıyordu. İlk ilerleme yorumunda üç rezervasyonun ayrı
rollere ait olduğu sanıldı; ham ledger incelemesiyle bunun Planner 2 +
Analysis 1 olduğu düzeltildi. Ham kanıtlar yeniden etiketlenmedi.

Bağımsız validator sınırlı x86_64/sysv/int32 instruction yorumlayıcısıdır;
üç claim için üç objdump doğrulaması aynı yöntemi kullanır. Bunlar üç farklı
bağımsız motor veya genel program ispatı değildir. Native kota, ajanların
analiz motoru dispatch'lerini kapsar; bootstrap yerel byte okumaları ve
bağımsız verifier alt süreçleri bu sayaçla karıştırılmaz.

## Critic düzeltmesinin gerçek etkisi

Yeni koşu da önceki hatayı tetikleyebilen gerçek örüntüyü üretti: tarihsel
Planner iddiası #52 ile refuted, güncel Critic #76 doğru, audit #87 temiz.
Kalıcı `claim-review-admission/76` checkpoint'i:
`issues=[]`, `eligible=false`, `required_refs=[76]`.
**text_claim_correction inference sayısı 0**. Güncel Critic yanlış sayı söyleseydi
kendi verdict/audit kaydıyla düzeltileceği negatif regresyonlarla korunur.
Planner'ın gerçek repair çağrısı bu Critic düzeltmesiyle karıştırılmaz.

## Backend bütçeleri ve kullanım

Panel yolu için eksik native kota giderildi: run konfigürasyonuna
`native_dispatch_limit=2` pin'lenir. Araç I/O'sundan önce mevcut
`RunCoordinator.once` ve atomik SQLite checkpoint ile dispatch rezervasyonu
yapılır. Unknown işlemin rezervasyonu korunur; resume sayacı sıfırlamaz.
Eski rol-atamasız yollar yeni kotaya geçirilmedi; ikinci scheduler/store yoktur.

Rol çağrı bütçeleri: Planner 2, analyst 1, analyst-review 1, Critic 2,
semantic 1, critic-final 1. Son iki rol bu statik akışta çağrılmaz; onların
ayrılmış bütçesi dâhil toplam 8 / yerel 6 üst sınırı konservatiftir.
Gerçek aktif rollerin kullanılabilir sınırlarını olduğundan geniş göstermeyiz.

| Kaynak | Gerçek | Kesin üst sınır |
|---|---:|---:|
| Yerel inference | **3** | 6 |
| Cloud inference | **2** | 2 |
| Toplam inference | **5** | 8 |
| Ajan native analiz dispatch | **1 Ghidra** | 2 |
| Gereksiz Critic düzeltmesi | **0** | mevcut Critic bütçesinden |

Mevcut RoleModels/MeteredAdapter çağrı rezervasyonları ve TaskStore'un
`model_calls=8` bütçesi kullanılır. Native kota regresyonu üçüncü dispatch'in
gerçek fixture tool fonksiyonuna ulaşmadığını, ilk iki rezervasyonun kalıcı
olduğunu ve aynı kabulü tekrar okumanın sayacı artırmadığını kanıtlar.

| Inference receipt | Input token | Output token | Toplam |
|---|---:|---:|---:|
| Gemma Planner ilk #25 | 1727 | 273 | 2000 |
| Gemma Planner repair #30 | 1838 | 248 | 2086 |
| Cloud Analysis #40 | 2536 | 163 | 2699 |
| Cloud Review #62 | 3040 | 161 | 3201 |
| Gemma Critic #74 | 3377 | 251 | 3628 |
| **Toplam** | **12518** | **1096** | **13614** |

Cloud toplamı **5900 token**; ikisi de `response.completed`:

- #40: `resp_060e30cff20ea5aa016afeab73ccb887d286fc121b9662964f`
- #62: `resp_0cb48b43b90a1d12016afeab9e179c87d2a60cfef36c142765`

Ledger'ın 174080 token rezervasyonu gerçek usage değildir; üst sınır için
konservatif rezervasyondur. `cost_micros=0` abonelik işleminin parasal maliyeti
ölçülmüş demek değildir. Yerel mevcut reasoning=off ve OAuth'un reasoning
parametresi göndermeyen davranışı korundu. Seçilebilir Thinking doğrulanmadı.
Tam müdahale kapalıdır; yalnız mevcut statik Operation/Authority geçerlidir.

## İki completed resume ve HTTP/native tekrarsızlığı

Gerçek GUI **Aynı görevden devam** düğmesiyle iki kez yeni worker açtı:
ilk PID 767525, resume PID'leri 768760 ve 768852. Aynı RUN_ID/config/target
ve immutable belgeler kullanıldı. Son kayıt yeniden açılınca aynı görev,
kanıt ve kilitli atamalar görüldü.

Üç snapshot'ta da:

- evidence **103**, hash `9e7e4c4f6dc91bfc4d7c615f6f943c6328d1c80d2ed6c4c901cca845ee27670b`;
- durable_tasks **19**, durable_attempts **19**, checkpoints **41**, imports **0**;
- bu tabloların bütün satır hash'leri ve consumed bütçeleri **aynı**;
- yalnız normal coordinator acquire/fencing audit geçmişi değişebilir;
- model/native admission ve inference receipt sayıları artmadı.

`strace -f -ttt -e trace=connect` yalnız kendi GUI/worker alt süreçlerini
gözledi. HTTP gövdeleri, TLS içeriği veya tokenlar izlenmedi. İlk completion'dan
son kapanışa kadar, aradaki boşluklar dâhil **0 AF_INET/AF_INET6 connect**.
Yeni worker süreçlerinde yeni HTTP/cloud POST/LM Studio inference bağlantısı
yoktur. GUI proof ve SQLite değişmezliği ile birlikte raporlanır;
ilk koşudaki socket/DNS/bridge bağlantı sayısı inference sayısı sayılmaz.

## Testler, ilk hata ve sınırlar

Canlı inference öncesinde son uygulama kaynaklarıyla **76 suite, 1169 test;
1167 passed, 0 failed, 2 skipped**. İki skip önceki Codex native-probe opt-in
testleridir. Yeni rol/native suite'i **15/15**. Bunlar modelsiz testlerdir;
Ghidra ve gerçek LLM kabulü yukarıdaki ayrı koşudur. Kaynak app hash'leri
regresyon, canlı koşu ve iki resume boyunca aynı kaldı.

İlk GUI sürücüsü, QTimer'ın QFileDialog'ı compositor expose etmeden kontrol
etmesi nedeniyle SIGABRT ile kapandı. Worker, RUN_ID, goal-runs dizini ve
AF_INET bağlantısı oluşmamıştı; **inference 0**. `prelaunch-abort.json`, ilk
console/trace korunur. Sadece test sürücüsünde exposure beklemesi düzeltildi.
İkinci GUI girişimi yukarıdaki tek gerçek analizi başlattı; ikinci analiz
veya başarısız inference'ı yeniden üretme yoktur.

Küçük açık UI kusuru: tablodaki manuel atamalar, kayıt ve backend doğrudur;
üst bilgi notu manuel combo değişikliklerinde önceki varsayılan açıklamayı
gösterebilir. `selected-roles.png` bunu görünür kılar. Çalıştırılan modeli
etkilemez. Kabul sırasında kod kimliğini değiştirmemek ve yeni inference
üretmemek için bu metin yenileme kusuru bu tur değiştirilmedi.

Bu kabul kota/timeout/in-flight kesintisi veya daha büyük/korumalı binary
analizi için yeni bir başarı iddiası değildir. Bu koşuda bilinmeyen inference
oluşmadı; mevcut fail-closed/resume negatif testleri modelsiz regresyondadır.
Farklı model, Thinking seviyesi, model turnuvası veya performans karşılaştırması
yapılmadı. Otomatik model seçimi ve tam müdahale altyapısı eklenmedi.

## Kaynak ve koruma

- `app/rea_role_policy.py`: mevcut journal üzerinde native dispatch kabulü.
- `app/rea_llm_orchestration.py`: kota pin'i ve araç I/O'su öncesi kabul bağlantısı.
- `app/rehkc_role_panel.py`: sabit native kota bilgisinin gösterimi.
- `tests/test_role_panel.py`: kota ve kalıcı rezervasyon regresyonu.
- `tests/role_panel_live_kde.py`: opt-in gerçek GUI kabul sürücüsü.

Önceki karma kabulün **153** dosyası, korunmuş **2310** eski kanıt ve önceki
panel manifestindeki **10** artefakt değişmedi. LM Studio yükleme/boşaltma ve
ayar değişikliği yok. Yeni hesap/model veya sağlayıcı kurulmadı; mevcut OAuth
binding'i kullanıldı. 0.4.0, VM'ler, snapshot/ağlar, Procmon ve turnuva korunur.
Yalnız testin kendi GUI pencereleri/worker'ları ve Ghidra oturumu kapatıldı.
Başarısız ilk yanıtlar ve bütün yeni kanıtlar tutulur. Commit/push yok.
