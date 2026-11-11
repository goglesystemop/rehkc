# Ghidra cleanup: kernel thread token taraması

11 Kasım 2026, başlangıç `f919aae`. Zorluk orta–yüksek; geliştirme/inceleme için önerilen model GPT-6.1 Sol High. Değişiklik REA'nın model tercihini sabitlemez.

## Kök neden ve kanıt sınırı

İlk Wayland koşusunda Java 21 geçerli rapor üretmesine rağmen `stage=cleanup` hatası alınmıştı. Oradaki `AgentTools` hata metni 3000 karakterde kesildiği için kesin aday PID kaydı yoktu. Bu tarihsel örneğin PID'sini geriye dönük kesinleştirmiyoruz.

Bu görevde aynı native yolun yeni doğal tekrarında `fixed-mcp-2.json` tam çıktısı korundu. Java exit 0 iken cleanup: `environment_errno_EACCES`, aday **PID 85179**. Hemen sonraki salt okunur host `ps` gözlemi **PPID 2, PGID 0, state I, `kworker/4:2-events`** gösterdi. Süreç daha sonra kendiliğinden bitti; ona sinyal uygulanmadı. Ghidra, Java veya model hatası yerine genel REA native ownership taramasındaki kernel-thread ayrımı eksikliği saptandı.

Motor başlangıç baseline'ından sonra ortaya çıkan tüm adayların `/proc/<pid>/environ` alanını tarıyordu. Kernel thread'inin kullanıcının okuyabileceği bir environment token'ı bulunmaması, yeni userspace adayındaki yetki belirsizliği gibi hata üretiyordu. Doğrulanmış kernel thread'i REA'nın sahip olduğu kullanıcı süreçleri grubunun üyesi olamaz. Linux `PF_KTHREAD=0x00200000` ve `/proc/status Kthread` alanı bu ayrımın kernel tarafından üretilen kanıtlarıdır. [Linux task flag tanımı](https://github.com/torvalds/linux/blob/master/include/linux/sched.h), [proc task/status üretimi](https://github.com/torvalds/linux/blob/master/fs/proc/array.c)

Kontrollü kabul, gerçek host kernel thread PID 2'yi yalnız test baseline'ından çıkararak yeni aday koşulunu kurar. Java ve `/proc` okumaları gerçektir; kernel durumu veya kimliği taklit edilmez. Önce **3/3 exit-0 Java cleanup hatası**, sonra aynı koşulda **3/3 başarı** gözlendi. Önceki hata sahipleri, testte aynı kernel kanıtı okuması kullanılarak pozitif cleanup ile kapatıldı. Ayrı negatif kontrolde testin oluşturduğu, dumpability'si kapalı ve kendiliğinden çıkan üç userspace Python süreci **3/3 reddedildi**; süreçler bitince aynı sahip pozitif uzlaştırıldı. Kernel veya başka kullanıcı süreçlerine sinyal uygulanmadı.

## Dar düzeltme

`rea_cleanup_runtime.py`, yalnız hash'i sabitlenmiş REA 6.7.0 bundle'ının iki Linux environment gözlem noktasını değiştirir. EACCES/EPERM durumunda kernel thread saymak için birlikte gereken kanıtlar:

- `/proc/stat` öncesi ve sonrası PID ve başlangıç tick kimliği aynı;
- iki gözlemde de `PF_KTHREAD` biti ve PGID 0;
- aradaki `/proc/status` PID eşleşmesi ve `Kthread: 1`;
- iptal sinyali hâlâ geçerli biçimde denetlenir.

Yalnız bu pozitif kanıt varsa boş userspace environment döner. İsme, köşeli paranteze veya PPID'ye dayalı tahmin yoktur. Userspace EACCES, kimlik değişimi, eksik kanıt ve bilinmeyen durumlarda özgün hata korunur. Sinyal/lease/fencing/karantina kuralları değişmedi. Timeout veya cleanup bekleme bütçesi artırılmadı; Java/analiz tekrar çalıştırılmaz. Kısa aynı-sahip cleanup retry prototipi araştırmada denendi, fakat final değişikliğe alınmadı.

Seçili motor/kurulu paket salt okunur kalır. Desteklenen launcher ve bundle hash'i doğrulandıktan sonra özel `REHKC_DATA_DIR/native-runtime` altında atomik, kilitli ve hash'le doğrulanan bir runtime overlay oluşturulur. Orijinal bundle ve companion varlıkları kendi manifest'iyle ayrıca doğrulanır. Değişmiş overlay reddedilir; tanınmayan motorlar kendi başlatma sözleşmesini kullanır. İlk overlay yaklaşık motor app dizini kadar disk kullanır; sonraki başlatmalar aynı doğrulanmış kopyayı kullanır. `engine_identity` bu adapter kodunu cache kimliğine ekler. Eski RUN_ID'lerin kod sabitlemesi gevşetilmedi; önceki raporlar offline okunur, değişen geliştirme kaynaklarıyla yeni analiz yeni RUN_ID açar.

## Doğrulama sınıfları

280 kısa Java sorgusu ve 12 gerçek Ghidra sorgusunda ilk hatanın kendiliğinden görülmemesi, sorunun yok olduğu sayılmadı. Sonraki doğal tekrarın kernel-worker PID kanıtı ve kontrollü kernel-baseline kabulü ayrıdır. Araştırmadaki non-dumpable testler, başarısız sürücü üretimleri ve retry prototipi ham dizinde korunur, final kabul yerine kullanılmaz.

`tests/test_cleanup_runtime.py` dört regresyon içerir. Enjekte edilen gerçek JavaScript gövdesi Node ile sınanır: kernel kanıtı, userspace reddi, yanlış PID, değişmiş başlangıç kimliği, eksik flag ve yanlış PGID; ayrıca hash/anchor reddi, bilinmeyen motorun sözleşmesi, özel overlay tekrar kullanımı ve tamper reddi. `tests/cleanup_runtime_live.py` yukarıdaki gerçek host kontrolünün tekrar çalıştırılabilir sürücüsüdür. Bu fixture kontrolünde baseline seçimi test amaçlıdır, doğal kernel-thread doğumu olarak sunulmaz.

## Final sonuçlar

Final kernel ayrımıyla **6/6 gerçek Ghidra MCP decompile** ve gerçek Gemma4/Wayland Planning → Analysis → Critic koşusu geçti. RUN_ID **`461630544a7d413193e5f81e870facfc`**. Kayıt yeni pencerede offline açıldı; aynı RUN_ID'de tekrar resume analiz tablosu hash'lerini değiştirmedi. Model yorumu yine `partial/goal_verified=false` kapsamındadır. Görünür Wayland ve otomatik QTest etkileşimi kullanıldı; fiziksel insan tıklaması veya VM analizi yapılmadı. [Kanıt manifesti](GHIDRA-CLEANUP-EVIDENCE.json)

Final kaynakla **51 Linux paketinde 713/713 test** geçti. Dört yeni regresyonun JavaScript bölümü gerçek Node runtime'ında kontrollü native-okuma fixture'larıyla çalışır; dokuz Java kontrolü ise gerçek Bun/native süreç yöneticisi ve host `/proc` ile yapılmıştır. Bunlar birbirinin yerine sunulmaz. Süre ve cleanup doğrulama bütçeleri değişmedi.

Kurulu 0.4.0 `.local/share/rehkc` ve `.config/rehkc` içerik/izin/symlink karşılaştırması **104.562 girdide sıfır değişiklik** verdi. Yeni kernel süreçleri doğurtmak veya sistem durumunu değiştirmek için işlem yapılmadı. Negatif fixture'ın yalnız kendi Python çocuğu PR_SET_DUMPABLE kullanır ve kendiliğinden çıkar. Final kontrollü kabulün cleanup sahipleri pozitif uzlaştırıldı. VM, Procmon, mevcut servisler ve GitHub üzerinde değişiklik yapılmadı. İlk hata kayıtları ve kullanılmayan cleanup-retry prototipi raw dizinde tarihsel araştırma olarak korundu; final patch yalnız kernel-thread kanıt ayrımıdır.
