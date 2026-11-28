# AnkaRe — Critic kapsam düzeltmesi ve rol/model dağıtım paneli

2026-11-19; `feat/local-orchestration-core`, başlangıç/son HEAD `4a328ed`.
Bu çalışma önceki dirty tree üzerinde yapıldı. Commit/push yok.
Kanıt kökü: `work/ankare-role-panel-20261119/`.
Makinece okunabilir indeks: `ANKARE-ROLE-PANEL-EVIDENCE.json`.

## Dar Critic düzeltmesi

Önceki karma kabulde Critic #70 doğru 19 sonucunu savunurken Planner #27'nin
0 iddiasını çürüten #46, bütün run'ın `claim_review` sorun listesine tekrar
giriyordu. Aynı yöntem geçmiş narrative audit bulgularını da yeni Critic'e
atfedebiliyordu. Bu, yeni bir Critic hatası olmadan `text_claim_correction`
isteği açıyordu. Önceki #85 incelemesi ve bütün eski sonuçlar korundu.

Artık düzeltme kabulü yalnız incelenen Critic kararının kendi
`claim_verdict.source_decision` ve `narrative_audit.target_source` kayıtlarını
kullanır. Geçmiş başka rollerin yanlış iddiaları evidence store'da kalır,
Critic'in değerlendirmesine sunulabilir; tek başına güncel metni düzeltme
gerekçesi olmaz. Critic bu yanlış sayıyı gerçekten yeniden savunursa kendi
verdict/audit kaydı üzerinden düzeltme hâlâ tetiklenir. Validator, TaskContract,
yetki, tek deneme, bütçe, checkpoint ve kapanış değerlendirmesi gevşetilmedi.

Üç yeni regresyon: tarihsel başka rol hatası + temiz Critic; eski Critic hatası
+ yeni temiz Critic; tarihsel yanlışlığı yeniden savunan güncel Critic.
Mevcut typed-claim negatif kontrolleri de korunur. Eski kapanış testindeki
fixture, geçmiş Planner hatasının temiz Critic'i düzeltmesini bekliyordu;
bu test artık gerçekten yanlış güncel Critic iddiasıyla metin düzeltmesi ve
nihai yeterlilik değerlendirmesinin ayrı kaldığını sınar.

## Çalışan panel ve kullanım

Geliştirme ana penceresinde **Otonom analiz → Amaç odaklı statik analiz**
formunun altındaki **Ajan rol ve model dağıtımı** bölümünü kullanın.
Panel isteğe bağlıdır; kapalıyken mevcut tek-model ve kontrollü model geçişi
yolları korunur. Rol ataması ile eski fallback/geçiş politikası aynı koşuda
birleştirilmez; çakışma sessizce çözülmek yerine reddedilir.

1. Mevcut yerel sunucu/model alanını doldurun. **LM Studio modellerini listele**
   yalnız `GET /api/v1/models` yapar. Yüklü sohbet instance'ları ve gerçek
   context metadata'sı okunur. Model yükleme/boşaltma, ayar değiştirme,
   capability probe, turnuva veya inference başlatılmaz.
2. Gerekirse **OAuth profil dizini…** ile mevcut AnkaRe hesabının korumalı
   kayıt dizinini seçin. **Doğrulanmış OAuth kaydı ekle…** ile daha önce başarılı
   inference içeren SQLite kaydını seçin. CLI credential'ları kullanılmaz.
   Bu tur gerçek kabul kaydı salt okunur doğrulandı; yeni cloud isteği yoktur.
3. Planner, analyst (Analysis seçimi), analyst-review (araç sonrası yorum),
   Critic, semantic ve critic-final için sağlayıcı/model ve çağrı bütçesini
   seçin. Son iki rol mevcut rollerdir ancak bu statik akışta çağrılmaz;
   tabloda yıldız ve açıklamayla belirtilir. Metin düzeltmesi ve kapanış
   incelemesi Critic'in aynı rol bütçesini paylaşır.
4. **Manuel** atama ve **Sabitle** kullanıldığında varsayılan kural bu seçimi
   değiştirmez. Katalog yenilenmesi hiçbir manuel seçimi sessizce değiştirmez.
   Seçilmiş model kaybolursa placeholder ve başlatma hatası oluşur.
5. Bulut seçildiğinde amaç/ref, TaskContract/critic_scope/şema ve bounded
   excerpt aktarım izinlerini ayrı seçin. Gerekli görev bilgileri için izin
   yoksa çağrı kabul edilmez. Mevcut CloudConsent projeksiyonu kullanılır.
6. **Rol bazlı sabit atamaları kullan** kutusunu işaretleyip Başlat'ı kullanın.
   Başlangıçta rol belgesi, hedef SHA256 ve yetki politikası dondurulur.
   Koşu/kayıt açıkken alanlar kilitlidir; yeni atama için yeni görev gerekir.

Birden fazla yüklü yerel model için iki-model sınırı yoktur. Fixture testleri
5, 6 ve 7 model kataloglarıyla bunu doğrular. Gerçek masaüstü kontrolünde
yalnız `gemma4-12b` yüklüydü; yeni model yüklenmedi. Yüklü olmayan GGUF'ler
kullanılabilir inference instance'ı gibi gösterilmez. Mevcut Ollama tek-model
yolu korunur; yeni panelin katalog kaynağı bu aşamada LM Studio'dur.

OAuth seçeneği yalnız aynı mevcut hesap binding'ine ait `response.completed`,
gerçek model kimliği, response ID, integrity-checked inference evidence ve
tamamlanmış operation receipt ile görünür. Kayıt/task/config digest'leri ve
parent bağları kontrol edilir. Bu, önceki gerçek kabulün kanıtıdır; yeni bir
kota/servis erişilebilirliği testi değildir. Gelecekteki istek öncesinde mevcut
adapter hesap/model pin'ini ve güvenilir prepare yolunu yeniden uygular.
Eski kayıt veya hesap değişmişse çağrı engellenir. Codex CLI listelenmez.

## Otomatik atama, Thinking ve yetki sınırları

**Varsayılan kural**, formdaki mevcut yerel sağlayıcı/sunucu/modeli kullanır.
Her rol için bu kural veya manuel seçim ve model adı açıklamada gösterilir.
Başarı puanı, zorluk veya maliyet optimizasyonu yapan yeni bir otomatik seçici
eklenmedi. Kullanıcı arayüzde görülen kurala güvenebilir; olmayan bir akıllı
router varmış gibi etiketleme yapılmadı.

Seçilebilir Thinking seviyeleri bu modeller için doğrulanmış değildir.
Kontrol bu nedenle **Varsayılan** olarak devre dışıdır. Mevcut yerel adaptörün
reasoning=off davranışı ve OAuth'un reasoning alanını göndermeyen davranışı
korunur; `high` vb. uydurma seçenekler kabul edilmez. İleride capability
metadata'sı doğrulanıp provider wire desteği uygulanınca ayrı genişletilmelidir.

Her rolde **Tam müdahale yetkisi** ayrı ve devre dışı bir kutucuktur:
**Kullanılamıyor**. Rol/model/Thinking/bütçe bunun yerine geçmez. Yetki belgesi
`existing-static-authority`, `full_intervention=false` olarak dondurulur;
true veya bilinmeyen yetki değişikliği backend tarafından reddedilir.
Gerçek tam müdahale için rol bazlı Operation/Authority kapsamı, hedef makine,
yan etki, admission, rollback ve native ownership sözleşmeleri ayrıca
uygulanmalıdır. Bu panel bunları eklemez. Shell/MCP/alt ajan veya kontrolsüz
Codex araç yetkisi açılmaz. Sandbox korumaları değiştirilmedi.

## Mevcut orkestrasyona bağlantı ve kalıcılık

- `app/rea_role_policy.py`: sürümlü operatör belgesi, local metadata kataloğu,
  salt okunur cloud kanıt kabulü, politika doğrulaması ve mevcut adapter factory.
- `app/rehkc_role_panel.py`: Qt tablosu, katalog yenileme, pin, aktarım izinleri
  ve açıkça kullanılamayan Thinking/yetki kontrolleri.
- `app/rehkc_goal_ui.py`: private `role-policy.json`, `run.json` içindeki belge
  ve SHA256, kayıt açma/başlatma kilitleri ve `--role-policy` bağlantısı.
- `app/rea_llm_orchestration.py`: dar claim-review filtresi ve opt-in statik rol
  belgesinin mevcut RunCoordinator/RoleModels/MeteredAdapter'a bağlanması.
- `tests/test_narrative.py`, `tests/test_critic_closure.py`,
  `tests/test_role_panel.py`, `tests/role_panel_kde.py`: regresyon ve kabul.

Yeni scheduler, evidence store, hesap deposu veya otomatik model geçişi yoktur.
Aynı model birden fazla rol için aynı adapter instance'ını paylaşabilir.
Her rolün kabul sayacı mevcut atomik checkpoint'lerle tutulur; toplam model
bütçesi mevcut run bütçesidir. Sınır toplam 24, aynı seçili OAuth adapteri
için toplam 12 çağrıdır. Varsayılan rol bütçeleri toplam 14'tür; kullanılmayan
statik roller için ayrılmış bütçe inference oluşturmaz. Token/süre, tek denemelik
repair ve belirsiz inference'ın yeniden gönderilmemesi mevcut mekanizmalardır.

Run konfigürasyonunda rol atamaları, adapter identity'leri, çağrı limitleri,
aktarım/yetki belgesi ve `analysis_before_critic` sırası pin'lidir. Yeni
inference öncesi yüklü LM Studio runtime/config metadata'sı eşleşmelidir;
otomatik yükleme yoktur. Tamamlanmış receipt replay'inde bu hazırlık ve yeni
HTTP/model/native dispatch yapılmaz. Dosya/policy değişimi resume'da reddedilir.

## Doğrulama ve başarısız denemeler

Başlangıçtaki ilgili yedi modelsiz suite: **114/114 passed**.
Yeni panel/factory/proof/CLI suite'i: **14/14 passed**. CLI testi gerçek
SQLite/RunCoordinator/claim decoder ile scripted model ve araç kullanır:
Planner → Analysis → analyst-review → Critic, 4 scripted karar, 1 scripted
Ghidra dispatch; aynı RUN_ID completed resume'da sıfır ek çağrı ve aynı
evidence snapshot. Bu, canlı model/Ghidra analizi olarak sunulmaz.

İlk tam regresyonda bir kapanış testi eski tarihsel tetikleme beklentisiyle
başarısız oldu; fixture yukarıda açıklanan güncel Critic hatasıyla değiştirildi.
İlk KDE denemesi checkbox'ın etkin alanı yerine geniş widget'ın ortasına
tıklayan test sürücüsü nedeniyle durdu. Uygulama/kayıt değiştirilmeden sürücü
gerçek checkbox alanı/Qt klavye olayı kullanacak şekilde düzeltildi. İlk
panel fixture geliştirme hataları ve bütün ara loglar kanıt kökünde tutulur.

Son kaynakla tam regresyon: **76 suite, 1168 test; 1166 passed, 0 failed,
2 skipped**. Sonuç manifest ve `final-regression/summary.json` içindedir.
İki skipped test önceki blocked Codex native-probe opt-in testleridir.
Her suite ayrı süreçte çalıştırılır; son app/test kaynak hash'leri koşu boyunca
değişmediği kontrol edilir. Turnuva koşuları çalıştırılmaz veya güncellenmez.

**Gerçek KDE/Wayland:** `kde-final/proof.json`, `panel.png`, `assignments.png`,
`reopened.png`. Görünür/exposed ana pencere ve gerçek menüden diyalog açıldı.
Gerçek Qt dosya/dizin seçicileri, LM Studio GET, eski cloud receipt kabulü,
yerel Planner/Critic + cloud Analysis/review manuel seçimi, pin, aktarım
kutuları, immutable kayıt ve yeniden açma sınandı. Ana uygulama kullanıcı
verisinden ayrı config/data/cache/tools kökleriyle çalıştı.

Gerçek GUI testi yeni inference yasağı nedeniyle worker launch'ını intercept
eder; native analiz, yeni LLM yanıtı veya SIGKILL analizi yapmaz. Bu sınır
proof içinde `launch_intercepted=true`, `model_inference=0`,
`native_dispatch=0` olarak açıkça kaydedilmiştir. Yeni canlı karma analiz veya
bu panel üzerinden gerçek inference/resume kabulü iddia edilmez. Modelsiz
CLI testinin completed resume garantisi bununla ayrı raporlanır.

## Koruma ve kalanlar

Önceki karma RUN_ID `f5913736e8c342d783ca7ee624008a30` ve kanıt kökünün
153 dosyası başlangıç hash'leriyle aynıdır. Önceki korunmuş 2310 kayıt da
değişmemiştir (`preservation.json`). Eski başarısız sonuçlar veya receipt'ler
yeniden yazılmadı. Eski run'ı yeni kaynak pin'iyle yeniden çalıştırma/migrate
yapılmadı. OAuth kaydı korumalı dosyadan salt okunur incelendi; refresh/login,
token kopyalama ve hesap değiştirme yapılmadı.

Yeni bulut/yerel inference **0**, model yükleme/boşaltma **0**.
LM Studio ayarları, turnuva, kurulu 0.4.0, VM'ler ve Procmon değiştirilmedi.
Geliştirme test pencereleri kapatıldı. Yeni değişiklikler çalışma ağacındadır;
commit/push oluşturulmadı.

Kalan işler: doğrulanmış capability'lerden Thinking seçenekleri; ayrı görev
kapsamında gerçek panel-atamalı inference kabulü; kanıtlı model başarı verisini
kullanan açık otomatik atama politikası; tam müdahale için bağımsız rol/işlem
Authority altyapısı. Bu turda bunların çalıştığı iddia edilmez.
