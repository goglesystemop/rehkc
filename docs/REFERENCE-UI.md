# REHKC geliştirme arayüzünde referans analizi

Genel PE/ELF hedefi ve analiz amacıyla LLM ajanlarını kullanmak için ayrı [amaç odaklı statik analiz ekranını](GOAL-STATIC-UI.md) açın.

Geliştirme kopyasında **Analiz → Referans analizi…** menüsünü açın. Ana pencerede seçili hedef ve tanımlı REA motoru ilk açılışta forma gelir.

1. **Hedef PE** alanında onaylı W5-A v3 dallanma veya W5-B v4 davranış örneğini seçin.
2. **Worker profili** alanında o hedefin SHA256 değerine kayıtlı özel `client.json` dosyasını seçin.
3. **REA motoru** alanında Ghidra'yı çağıran REA başlatıcısının yolunu doğrulayın ve **Başlat** düğmesini kullanın.

Akış Ghidra, Frida, x64dbg ve korelasyonu mevcut referans komutuyla yürütür. Çalıştırma iki kaynağı bilinen PE ile sınırlıdır. Araç sırası ve değerlendirme deterministiktir. Bu akış model çağrısı yapmaz ve Procmon ayrı bir çalışma olarak bekler. [Onaylı örnekler ve SHA256 değerleri](REFERENCE-ANALYSIS.md)

## İlerleme ve kanıt

İlerleme göstergesi SQLite'a yazılmış tamamlanan adımları sayar. Her adımın kalıcı durumu ve deneme sayısı tabloda görünür. **Kanıt raporu** sekmesinde kapsam, gözlenen girdiler, sonuçlar ve varsa eksikler bulunur. **Kanıtlar ve provenance** sekmesinde bir satır seçerek doğrulanmış kanıtı ve kaynak bağlantılarını inceleyebilirsiniz. Raporun `verified` sonucu gözlenen girdileri ve raporda belirtilen kapsamı doğrular. `partial` eksik gözlemi, `conflict` motor bulguları arasındaki uyuşmazlığı bildirir.

## Kaydı açma ve kesinti sonrası devam

Her başlatma, REHKC veri dizinindeki `reference-runs/<UUID>/` altında ayrı bir özel dizin kullanır. REHKC veri dizini `REHKC_DATA_DIR` ile belirlenir ve varsayılan XDG veri dizini kullanıcının `rehkc` klasörüdür. `run.json` seçili dosyaların yollarını ve RUN_ID'yi, `state.sqlite` görev durumunu ve kanıtları saklar.

**Kayıt aç…** ile ilgili `run.json` dosyasını seçin. Tamamlanmış rapor ve kanıtlar yerel SQLite'tan çevrimdışı okunabilir. **Aynı görevden devam** aynı RUN_ID ve veritabanıyla mevcut komutu çağırır. Koordinatör hedef yolu ve SHA256 değerini, kod kimliğini ve Worker/motor yapılandırmasını doğrular. Tamamlanmış adımların receipt'leri yeniden kullanılır. Devam etmek için aynı yapılandırma ve erişilebilir Worker gerekir. Başka bir hedef veya yapılandırma için **Yeni analiz** ile yeni kayıt açın.

**Yerel işlemi duraklat** REHKC'nin başlattığı yerel istemciye kapanma isteği gönderir. Windows Executor daha önce aldığı işi bitirebilir. Devam sırasında mevcut native işlem sorgulanır ve eşleşen receipt içe aktarılır. Sonucu doğrulanamayan native adım belirsiz kalır ve ayrı uzlaştırma gerektirir. [Kalıcı yürütme ve receipt kuralları](REFERENCE-ANALYSIS.md)

## Taşınabilir kontroller

- Yedi offscreen Qt testi menü ve dosya seçimini, kalıcı ilerlemeyi, kanıt görünümünü, istemci kesintisini ve aynı kayıttan devamı gerçek SQLite ve simüle motorlarla sınar.
- Sekiz durum okuyucusu testi salt okunur erişimi, aynı RUN_ID'ye ait kanıtları, eksik veya bozuk kayıtları ve geçici SQLite kilidini sınar.
- 33 kalıcı görev testi, kesilen yerel korelasyonun bütçe içinde yeniden denenmesini ve belirsiz yan etkili işlemin yeniden başlatılmamasını kapsar.

## Uygulanan sınırlar

Pencere mevcut referans CLI'sını `QProcess` ile başlatır; ikinci scheduler veya kanıt deposu oluşturmaz. İlerleme okuyucusu SQLite'ı salt okunur ve kısa kilit bekleme süresiyle açar. Rapor görüntülenmeden önce checkpoint hash'i, RUN_ID, hedef, kaynak yapılandırması ve bağlı kanıtların payload hash'leri doğrulanır. Hatalı sonuçlar işlem günlüğünden incelenir; `partial` ve `conflict` başarılı bir genel analiz gibi gösterilmez.

GUI kaydı kimlik bilgisi içermez; özel Worker profilinin yolunu saklar. Aynı görevden devamın kod ve yapılandırma sabitlemesi korunur. Tamamlanan raporu açmak Worker bağlantısı gerektirmez, **devam** düğmesi ise mevcut CLI'nin kaynak doğrulamasını uygular. Geçici SQLite kilidinde en son ilerleme korunur, bozuk kanıt saptandığında eski doğrulanmış görünüm temizlenir.

SIGTERM yerel CLI'de kontrollü kesintiye çevrilir. Yalnız açıkça kurtarılabilir yerel read/compute işlemlerinde KeyboardInterrupt yeniden denenebilir; deneme bütçesi ve native belirsiz sonuç koruması değişmez. Ghidra çalışırken yarım kalmış native oturumu kendiliğinden yeniden çalıştırma iddiası yoktur.

## Gerçek motorlarla arayüz kabulü — 10 Kasım 2026

Son kaynakla RUN_ID `74900a9929e44d0ab16a8751eb4cbb48` üzerinde gerçek Ghidra 12.1.4, Frida 17.5.1 ve x64dbg headless 2026.04.20 çalıştırıldı. Kullanılan hedef W5-A v3 dallanma PE'siydi. `(1, 4) → -1` ve `(7, 3) → 24` sonuçları üç motorun aynı SHA256/RVA'ya bağlı kanıtlarıyla karşılaştırıldı. Son rapor `verified`, çelişki listesi boş; genel executable eşdeğerliği doğrulanmış sayılmadı. [Kanıt manifesti](REFERENCE-UI-EVIDENCE.json)

Gerçek REHKC ana penceresindeki menü açıldı; hedef, Worker ve motor seçme düğmelerine tıklandı. Ghidra ve Frida tamamlandığında pencere 2/4 ilerlemeyi ve x64dbg'nin çalışan durumunu gösterdi. x64dbg gerçek breakpoint'e ulaştığında yalnız bu koşuya ait Windows Control kesildi. Executor aynı native işi bitirdi. Test sürücüsü yerel QProcess istemcisini receipt içe aktarılmadan önce SIGKILL ile sonlandırdı.

Başka bir REHKC penceresinde aynı `run.json` açıldı ve **Aynı görevden devam** tıklandı. Ghidra görev receipt'i **#3** ve Frida görev receipt'i **#7** korundu. x64dbg'nin aynı OPERATION_ID ve Executor oturumuna ait native receipt'i **#8** içe aktarıldı. Gözlem kanıtları Ghidra **#2**, Frida **#5**, x64dbg **#9**, korelasyon **#12**, negatif kontrol **#13**, rapor **#15** olarak görüntülendi. Her görevde bir deneme kaldı; Frida attach ve x64dbg native başlatma sayısı birer oldu.

Tamamlanan run üzerinde arayüzden bir kez daha devam denendi. 15 evidence, 4 task, 4 attempt, 2 checkpoint ve 2 import satırının içerik hash'leri, native dispatch sayaçları ve rapor aynı kaldı. Üçüncü bir pencere kaydı çevrimdışı açtı; yeni kontrolcü veya Worker bağlantısı oluşturmadan aynı rapor ve native receipt görüntülendi.

İlk canlı kabul de `a5f8f4b1bb164cc38efdd27b9cf125be` RUN_ID'siyle geçti. Ekran görüntüsü kontrolünde ilerleme tablosunun daraldığı görüldü; dört satıra sabit yükseklik verildi. Bu görünüm düzeltmesinden sonra yukarıdaki ayrı koşuyla kabul tekrarlandı. Her iki koşunun kaynak kimliği ve ham kanıt hash'leri manifestte tutuldu. İlk ve son koşuda başarısız native analiz gözlenmedi.

Son kaynakla **49 pakette 702/702 Linux testi** geçti. Önceki 686 teste 8 salt okunur durum, 7 Qt arayüz ve 1 kesilmiş yerel compute kurtarma regresyonu eklendi. Taşınabilir Qt testleri gerçek subprocess/sinyal/SQLite kullanır, motor çıktıları simülasyondur. Canlı kabulde motorlar gerçektir, yalnız kesinti anını belirleyen senkronizasyon test sürücüsündedir; resume değiştirilmemiş üretim CLI'sıyla yapılır. Dosya seçicinin döndürdüğü yol test sürücüsü tarafından belirlenmiştir. Qt offscreen kullanıldığı için bu kabul KDE'de fiziksel fareyle yapılan bir test değildir.

İki ayrı test servis çiftinin toplam dört SCM kaydı kaldırıldı ve yoklukları doğrulandı. Kalıcı REA/SSH servislerinin yapılandırmaları ve PID'leri değişmedi. Tamamlanan kanıtlar `../orchestration-reference-ui/` altında korundu. Başlangıçta yarım kalmış yerel referans test süreci bulunmadı. Kurulu REHKC 0.4.0'ın Python ve motor dosyaları yalnız çalıştırma için okundu; geliştirme kaynakları, ayarlar ve kanıtlar ayrı dizinlerde kullanıldı. Procmon çalıştırılmadı, GitHub'a gönderim yapılmadı.

Bu tur ikinci onaylı davranış PE'sinin GUI canlı kabulünü, Executor çökmesini veya devam eden Ghidra native işleminin uzlaştırılmasını tekrar sınamadı. İki PE'nin önceki CLI kabulü ayrı raporda korunur. Yeni, genel hedef türlerini bu referans ekranından yürütme yetkisi verilmedi.
