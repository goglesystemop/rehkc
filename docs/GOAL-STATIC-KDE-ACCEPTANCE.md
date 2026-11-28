# Amaç odaklı statik analiz — görünür KDE kabulü

Başlangıç `feat/local-orchestration-core`, `9bd0d19`, temiz çalışma ağacıydı. Bu kabulde yalnız ELF seçim filtresi ve etiketi düzeltildi. Önceki geliştirme çalıştırıcısı kaynak checkout'u ve özel config/data/tool dizinlerini kullanıyordu; Python/motor dosyalarını kurulu sürümden salt okunur çalıştırıyordu. Bu turda 0.4.0 paketinin bağımsız dosya kopyası `../orchestration-goal-kde/package/` altında hazırlandı; süreçler bu kopyanın Python ve motorunu kullandı. `REHKC_CONFIG_DIR`, `REHKC_DATA_DIR`, `REHKC_TOOLS_DIR`, `XDG_CACHE_HOME` yalnız kabul dizinlerini gösterdi. Model endpoint'i yerel LM Studio; Ghidra/JDK mevcut araç dosyalarından salt okunur kullanıldı.

## Bulgular ve sınırlar

Amaç ekranının hedef seçicisi, referans ekranının `*.exe *.dll` varsayılan filtresini devralıyordu. ELF hedefi “Tüm dosyalar” ile seçilebilse de varsayılan listede görünmüyordu. Yalnız bu ekrandaki varsayılan filtre `*.exe *.dll *.elf` ve etiket `Hedef PE/ELF` yapıldı. Yeni regresyon varsayılan filtreyi ve seçili yol aktarımını denetler.

İlk sürücü denemesinde statik Qt dosya diyaloğunun asenkron dosya modeli seçimi zamanında hazır değildi. Sonraki sürücüde C++ tarafından oluşturulmuş QFileDialog'ın korumalı `accept()` metoduna erişim reddedildi. Bu iki durum test otomasyonuna aittir; uygulamada model/native analiz henüz başlamamıştı. Son sürücü dosya adı alanını doldurup gerçek Open düğmesine Qt test olayı gönderir. Dosya seçiciden hazır yol döndüren mock kullanılmaz.

İlk gerçek analiz RUN_ID `4529454fe8b84397af383cfe793d4bf8` olarak tamamlandı fakat Ghidra'nın Java kontrolü `execution_failure`, `stage=cleanup` verdi. Ghidra kanıtı alınamadı; Critic `insufficient` değerlendirdi. Yeniden planlamada model zorunlu nedensel kanıt atfını eksik bıraktı ve karar reddedildi. Bu koşu başarılı kabul sayılmadı; SQLite ve logları `verified-live/` altında korundu. Sonraki doctor çıktısı Ghidra 12.1.4, native decompiler ve Java 21.0.13 kontrollerini sağlıklı bildirdi. Doctor'ın diğer isteğe bağlı sağlayıcı/registration eksikleri için genel exit 1 vermesi Ghidra arızası olarak yorumlanmadı. İlk cleanup hatasının kök nedeni kesinleştirilmedi; production retry/izin kontrolleri gevşetilmedi.

Readiness'in ilk 16 token isteği reasoning çıktısında kesildi. Uygulamanın mevcut `reasoning_effort=none` ayarı ve 128 token ile gerçek `READY` yanıtı doğrulandı. `lms ps` modelin 16.384 context ile IDLE olduğunu bildirdi. Her iki readiness yanıtı korunur.

## Neyin nerede sınandığı

| Kontrol | Ortam ve yöntem |
|---|---|
| Ana pencere ve amaç ekranı | Gerçek KDE Wayland oturumu, Qt `wayland`, görünür/exposed native pencereler |
| Menü, metin girişi, Start/Resume, kanıt satırı | Görünür pencerelere otomatik QTest mouse/keyboard olayları; insan tıklaması değil |
| Hedef/motor/kayıt dosyası seçimi | Görünür gerçek Qt QFileDialog, adı yazılıp Open düğmesi; KDE portal/KIO seçicisi bu kabulde sınanmadı |
| Model ve araç | Gerçek localhost LM Studio `gemma4-12b`, mevcut Ghidra, özel kopyadaki REA motoru |
| Offline kayıt | Yeniden açılan pencerede inference ve worker başlatma engellenerek yerel kanıt/checkpoint okuması |
| Regresyonlar | İzole paket Python'u, 50 Linux paketi; Qt birim testleri offscreen |

Wayland'ın `requestActivate()` desteklemediği uyarısı loglandı. Görünürlük Qt `isExposed()` ile ayrıca doğrulandı; uyarı analiz başarısı veya başarısızlığı yerine geçirilmedi. Kullanıcı müdahalesi gerekmedi. Hedef ELF hiçbir aşamada çalıştırılmadı. Procmon, VM'ler, snapshot'lar, ağ ayarları ve mevcut servisler üzerinde işlem yapılmadı.

## Son kabul

Son başarılı RUN_ID **`592d6929a8c649bb9c336041e110a9c8`**. Ana pencere ve amaç ekranı Wayland compositor'a açık, `isExposed=true` idi. Hedef/motor dosyaları gerçek Qt diyaloglarından seçildi; amaç ve model alanları klavye olaylarıyla dolduruldu. Eksik hedef hatası, çalışma sırasında ilerleme, planner/analyst/critic kararları ve gerçek Ghidra kanıtı **#32** doğrulandı. Model fonksiyonun `return x * 3 + 7` sonucunu kanıtla ilişkilendirdi. Critic **#44** değerlendirmesi `sufficient`, çekirdeğin nihai raporu ise `partial`, `goal_verified=false` kaldı. Bu kabul sayı alanı/overflow ve genel davranış eşdeğerliği ispatı değildir. [Kanıt manifesti](GOAL-STATIC-KDE-EVIDENCE.json)

Pencere kapatılıp ana menüden yeni amaç penceresi açıldı. Aynı `run.json` gerçek Qt diyaloğundan seçildi. Offline bölümünde model inference ve worker başlatma yolları engellendi; Critic satırına tıklamayla aynı kanıt JSON'u alt alanda görüntülendi. Yeniden açılan hedef, amaç, motor ve model alanları ayrıca değer karşılaştırmasıyla doğrulandı ve Wayland karesi yerleştikten sonra ekran görüntüsü alındı. Sonra Resume düğmesine basıldı. RUN_ID, rapor, **63 evidence, 11 task, 11 attempt, 6 checkpoint ve 0 native import** içerik hash'leri aynı kaldı. Tamamlanan işler ve model kararları tekrarlanmadı. Her görev tek attempt'te kaldı.

Dar filtre düzeltmesiyle **50 pakette 709/709 Linux testi** geçti. Önceki 708 test ve bir ELF varsayılan filtre regresyonudur. Bunlar otomatik/offscreen sözleşme testleridir; yukarıdaki görünür Wayland kabulünden ayrı tutulur.

İzolasyon karşılaştırması `.local/share/rehkc` ve `.config/rehkc` altındaki toplam **104.562 girdinin** içerik hash'lerini, dosya izinlerini ve symlink hedeflerini karşılaştırdı. **Değişen girdi sıfır.** Paket kopyası, test ayarları, SQLite, ekran görüntüleri ve tüm başarısız denemeler repo dışındaki kabul dizinindedir. İlk native hata veya başarısız sürücü denemeleri temiz başarıyla değiştirilmedi. Tamamlanmış raporu göstermek için yalnız son geliştirme penceresi açık bırakıldı; analiz worker'ı tamamlandı. GitHub'a gönderim yapılmadı.
