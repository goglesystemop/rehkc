# Amaç odaklı otonom statik analiz

Geliştirme arayüzünde **Otonom analiz → Amaç odaklı statik analiz…** menüsünü açın. PE/ELF hedefi, REA motoru, somut analiz amacı, LM Studio veya Ollama sunucusu ve model kimliğini seçin. Örneğin “transform fonksiyonunun aritmetiğini kanıtlarla açıkla” yazabilirsiniz. Hedef program çalıştırılmaz.

Seçili model sunucuda hazır olmalıdır; ilk model yüklemesinin istek süresini aşması görevi duraklatabilir. Ana pencerenin mevcut model yükleme kontrolleri kullanılabilir.

Ekran mevcut `LlmAnalysis`, `AgentTools`, `RunCoordinator` ve SQLite EvidenceStore akışını çağırır. Yeni scheduler oluşturulmaz. Planning, Analysis ve Critic kararları ile araç gözlemleri **Kanıtlar ve provenance** tablosunda görünür. Bir satıra tıklayınca alt metin alanında gerekçesi, kanıt referansları ve model/transport bilgileri açılır. Görev tablosu keşfedilmiş gerçek alt görevleri ve denemelerini gösterir; model çıktısı keyfî shell/Python olarak çalıştırılmaz.

**Ajan raporu:** Modelin değerlendirmesi, bütçe, sınırlamalar ve Critic sonucu yerel checkpoint'ten okunur. Mevcut çekirdek genel analiz raporunda `partial` ve `goal_verified=false` tutar; bir Critic'in `sufficient` demesi bağımsız davranış eşdeğerliği kanıtı sayılmaz.

**Devam:** Her görev özel `goal-runs/<UUID>/{run.json,state.sqlite}` dizinindedir. Kayıt açıp aynı görevden devam edin. Hedef, amaç, model ve araç kimlikleri sabit kalır; tamamlanan araçlar ve model kararları receipt/checkpoint'lerden kullanılır. Değişik model veya amaç için yeni görev açın. Yerel işlemi duraklatmak, kontrolcüye sinyal gönderir; tamamlanması belirsiz native işlemlerin uzlaştırma gereksinimini kaldırmaz. Tamamlanan rapor çevrimdışı açılabilir.

Varsayılan yerel model kullanılır. İsteğe bağlı ChatGPT modeli alanının doldurulması, yerel çağrı hatası sonrasında mevcut OAuth transportuna amaç ve sınırlı kanıt ID'lerini göndermeye izin verir; kod/araç çıktısı excerpt aktarımı bu ekrandan açılmaz. OAuth genel API anahtarı olarak kullanılmaz. Kaliteye göre otomatik bulut seçimi ve modeller arası benchmark bu dilimde eklenmedi.

Ekran `rea.goal-static/1` iş akışı ve ayrı kayıt şeması kullanır. Referans fixture ekranı aynı kalır. Rapor okuyucusu salt okunur SQLite snapshot'ında hedef/config/checkpoint ve evidence hash'lerini denetler; yanlış iş akışı veya bozuk kanıt reddedilir.

## Tekrarlanabilir kabul

`tests/test_goal_ui.py` Qt widget'ları, özel kayıtlar, sabit kimlikle devam, yanlış iş akışı, checkpoint/evidence bütünlüğü ve yerel endpoint sınırını sınar. Gerçek model kabulü için `tests/goal_ui_live.py` kullanılır; bu sürücü üç farklı C kaynağını derler, çalıştırmadan gerçek Qt/QProcess üzerinden yerel LLM ve Ghidra ile inceler. İlk örnekte plan receipt'i kaydedildikten sonra analist inference'ı öncesindeki test kapısında yalnız yerel istemci SIGKILL ile kesilir; devam üretim girişinden yapılır. Diğer örnekler kesintisizdir. Her tamamlanan göreve bir kez daha resume uygulanır ve analiz tablolarının hash'leri karşılaştırılır. Bu gate yalnız test sürücüsündedir, model yanıtları taklit edilmez.

## 11 Kasım 2026 sonuçları

Son kaynakla 50 Linux test paketinde **708/708 test** geçti (702 baseline + 6 yeni sözleşme testi). Gerçek model kabulünde LM Studio `/v1/chat/completions`, `gemma4-12b`, 16.384 bağlam ve 1.024 çıktı token sınırı kullanıldı. Hedefler çalıştırılmadı. [Hash'li kanıt manifesti](GOAL-STATIC-UI-EVIDENCE.json)

| Örnek | RUN_ID | Modelin Ghidra kanıtıyla açıkladığı sonuç |
|---|---|---|
| Aritmetik | `7e10d0b1f77f4a039b7bc215b579fd0d` | `transform(x) = 3*x+7`, sabit sıfır iddiası reddedildi |
| Dallanma | `de58bab387bb4a5a9e766f4e2b36202e` | `x<5` için `-1`, diğer dalda `x+9`; sabit sıfır iddiası reddedildi |
| Döngü | `5ed91b90fac4449fa834c010afc91ee6` | Dört yineleme; `checksum(3)=18`; sabit sıfır iddiası reddedildi |

Her örnekte dört gerçek model kararı ve planner/analyst/critic rolleri doğrulandı. İlk koşuda plan ve ön inceleme tamamlandıktan sonra analist inference'ı öncesinde yalnız test QProcess'i SIGKILL ile kesildi. Aynı RUN_ID ile devamda tamamlanan `stage-000/headers`, `stage-000/strings`, `stage-000/validator`, `decision/planner/0` receipt'leri ve kanıtları aynı kaldı. Yalnız yarım kalan analist adımı ikinci attempt aldı. Ghidra/diğer tamamlanmış araç adımları yeniden yürütülmedi. Her üç tamamlanmış run'a ikinci resume uygulanırken evidence/tasks/attempts/checkpoints/imports tablolarının içerik hash'leri ve bütçe tüketimi değişmedi. Bu deney devam eden Ghidra native oturumunun zorla kesilmesini kapsamaz.

Ana REHKC menüsü gerçek Qt ile ayrıca açıldı; döngü koşusunun kaydı süreç veya model çağrısı başlatmadan okundu. Critic kanıt satırına tıklanınca ilgili JSON aynı kimlik ve içerikle görüntülendi. Qt testleri offscreen yapıldı; bu görevde kullanıcıyla elle KDE tıklama kabulü yapılmadı.

İlk soğuk model yüklemesi RUN_ID `c134720fa35643638de5cac898ed8d39` için istek zaman aşımı verdi. Görev `paused` kaldı ve statik kanıtları korudu. Bu başarısız kayıt silinmedi. LM Studio'nun mevcut CLI'sıyla model açıkça 16.384 bağlamda yüklendi, son üç kabul yeni kayıtlarda çalıştırıldı. Timeout sınırı testi geçirmek için artırılmadı.

Critic üç örnekte `sufficient` değerlendirdi; raporlar mevcut sözleşmeye uygun `partial` ve `goal_verified=false` kaldı. Kaynakla uyumlu bu açıklamalar genel program eşdeğerliği veya tüm girdi uzayı için bağımsız davranış ispatı değildir. Modelin aritmetik açıklamasındaki sayı alanı/overflow ayrıntıları ayrıca doğrulanmış sayılmadı. Canlı test kapsamı üç ELF'tir; PE, Ollama ve OAuth bulut yolu bu turda yeni canlı kabul almadı.

Yeni Windows servisi kurulmadı; Procmon, VM/snapshot/ağ veya kurulu REHKC 0.4.0 değiştirilmedi. Testlerde 0.4.0 Python ve motor dosyaları yalnız çalıştırma için okundu; ayar, veri ve Ghidra işlemleri ayrı geliştirme dizinlerinde tutuldu. Ham kanıtlar `../orchestration-goal-ui/` altında korunur.
