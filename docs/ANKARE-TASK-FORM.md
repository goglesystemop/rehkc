# AnkaRe — JSON gerektirmeyen görev şartları formu

18 Kasım 2026. Dal `feat/local-orchestration-core`, HEAD `4a328ed`.
Değişiklikler yerel çalışma ağacındadır; commit/push/kurulum yapılmadı.

## Kullanım ve gerçekleştirilen değişiklikler

Geliştirme sürümündeki **Otonom analiz → Amaç odaklı statik analiz** penceresinde:

1. Hedef dosyayı, amacı ve mevcut model/analiz motoru yolunu seçin.
2. **Görev şartları** tablosuna fonksiyon adı veya `0x...` adresi ve tek tam
   sayı girdisini yazın. Ek fonksiyon/girdi çiftleri için **Fonksiyon ekle**,
   kaldırmak için **Satırı sil** kullanılır.
3. **Zorunlu motor** alanında Serbest, Ghidra, IDA, radare2 veya RetDec seçin.
   Varsayılan **Serbest**. Motor seçimi kurulu/erişilebilir sağlayıcı garantisi
   değildir; mevcut backend kullanılabilirlik ve hata kuralları korunur.
4. Gerekliyse **Açıkça izinli alternatifler** kutularını kendiniz seçin.
   Varsayılan hiçbir alternatif yetkisi yoktur. Serbest seçimine geçmek
   alternatif izinlerini temizler; primary motor kendi alternatifi olamaz.
5. `checksum(3) — motor: Ghidra — alternatif: yok` gibi şart özetini inceleyip
   **Başlat**'a basın.

Kullanıcının JSON hazırlaması veya dosya seçmesi gerekmez. Form mevcut
`TaskContract.create` üzerinden sözleşmeyi oluşturur; hedef SHA256 gerçek
dosyadan hesaplanır. Uygulama mevcut özel görev dizinine kendi sözleşme
kopyasını/hash'ini kaydeder ve var olan CLI/admission yolunu kullanır.
Yeni scheduler, validator, evidence store veya model transport eklenmedi.

Boş tek başlangıç satırı ek fonksiyon şartı belirtmez. Motor da Serbest ise
eski sınırsız statik seçim korunur. Yalnız motor zorunluluğu da belirtilebilir.
Bir çiftin tek alanı eksikse, eklenen başka satır boşsa, girdi geçersizse veya
aynı çift yineleniyorsa worker/görev dizini oluşturulmadan hata gösterilir.
Girdi mevcut bağımsız doğrulayıcıyla uyumlu **signed int32**'dir; `[3]` yerine
doğrudan `3` yazılır. Beklenen sonuç kullanıcıdan alınmaz veya sabitlenmez.

`rehkc_task_form.py` yalnız Qt giriş/özet/alan geri bildirimi sağlar. Sembol,
hedef, çift ve motor izinlerinin nihai doğrulayıcısı mevcut TaskContract'tır.
Kullanıcı cevabı veya modelin yanlış girdisi sessizce değiştirilmez.

## Kayıt ve resume uyumu

- Görev seçilince alanlar salt okunur; motor, alternatifler ve satır düzenleme
  kilitlenir. Aynı görevden devam, formdaki bir taslaktan sözleşmeyi yeniden
  üretmez; kaydedilmiş özel sözleşmeyi ve hash'i doğrular.
- Eski JSON kaynaklı kayıtların `task_contract`/hash/özel kopya biçimi değişmedi.
  Eski içe aktarma isteğe bağlı gelişmiş bölümde korunur; form ve dosya aynı
  yeni görevde sessizce birleştirilemez.
- Eski sözleşmesiz kayıtlar Serbest/şartsız görünür; otomatik Ghidra şartı
  eklenmez. Eski çoklu/boş argüman listeleri eksiltilmeden salt okunur
  gösterilir. Yeni formun tek-girdi sınırı eski veriyi yeniden yazmaz.
- Mevcut **code/config pin** korunur: uygulama kodu değişmeden oluşturulmuş
  yeni koşunun resume'u doğrulandı. Eski uygulama hash'iyle oluşmuş bir koşuyu
  yeni kodla yürütmek için koruma gevşetilmedi; offline okuma ayrı işlemdir.
- Küçük ekranlarda şartlar/model alanı kaydırılabilir; Başlat/Devam/rapor
  kontrolleri formun dışında kalır.

## Model kullanmayan doğrulama

Önce önceki kaynakla **1036/1036** baseline, sonra yeni kaynakla **1059/1059**
tam paket geçti: **0 başarısız, 0 skipped**. 23 yeni form/kayıt testi; mevcut
TaskContract, authority, repair, audit, decoder ve recovery testleri korunur.

Yeni testler: Serbest varsayılanı, tek/çoklu çift, eksik/boş satır, signed int32
sınırları/yanlış sayı biçimi, geçersiz sembol, yinelenen çift, alternatiflerin
açık seçimi/temizlenmesi, motor-only şart, satır limiti/silme, klavyeyle kilit
denemesi, eski çoklu-girdi görünümü, dosyasız başlatma/pin, resume'un kaydedilmiş
sözleşmeyi kullanması ve eski sözleşmesiz/JSON kayıtlarının korunması.
Bu paket **offscreen** Qt testidir; aşağıdaki canlı kabulden ayrıdır.

## Gerçek KDE/Wayland kabulü

Canlı RUN_ID **8cb9056616194af583abb435be070940**.
Test, gerçek geliştirme `GoalDialog` sınıfını izole bir pencerede açtı.
`QApplication.platformName=wayland`, oturum `wayland`, masaüstü `KDE`; pencerenin
`isExposed` durumu doğrulandı. QTest görünür Qt alanlarında gerçek klavye/fare
olayları üretti; offscreen veya insan tıklaması olarak sunulmaz. Bu tur ana
pencere menüsü ayrıca tıklanmadı; menünün açtığı aynı dialog sınıfı kullanıldı.

- Kullanıcı JSON dosyası seçmeden `checksum`, `3`, zorunlu `Ghidra` girildi.
  Satır ekleme/silme ve radare2 alternatifini açıkça seçip kaldırma sınandı.
- Eksik girdide **worker başlamadı**, görev dizini oluşmadı, model/native/
  decoder sayacı sıfır kaldı; ilgili alan ve hata gösterildi.
- Sonra formun otomatik ürettiği sözleşmeyle yalnız zaten yüklü
  **gemma4-12b** ve gerçek Ghidra kullanıldı. Model load/unload/download veya
  ayar değişimi yapılmadı. Tek-model işlev kaydı `functional_validation`
  etiketlidir; turnuva veya model karşılaştırmasına eklenmez.
- Native **#33** fonksiyon envanteri (`radare2/rabin2`) zorunlu Ghidra kanıtı
  sayılmadı. Gerçek Ghidra sonucu **#66** ve `checksum(3)=18` için bağımsız
  **#89, #91** proof'ları mevcut. Finite scope coverage `satisfied=true`.
- Toplam **8 model cevabı**, **2 native dispatch** (1 envanter + 1 Ghidra),
  **2 bağımsız objdump kontrolü**. Ghidra cleanup receipt'i gerçek çocuk
  PID'sinin exit code **0** olduğunu kaydetti.
- İlk GUI test supervisor'ı resume adımından önce **SIGTERM/exit 143** ile
  sonlandı. Sinyalin kaynağı doğrulanamadı. **Kontrollü SIGKILL başarısı diye
  raporlanmadı.** Tamamlanmış analiz/kanıtlar korundu; yeni analiz başlatılmadı.
- Aynı RUN_ID gerçek KDE penceresinde tekrar açıldı; alanlar doğru ve kilitli
  geldi. **Üç gerçek Devam düğmesi** çalıştırıldı. Model/native/decoder
  sayaçları; evidence, task, attempt ve import hash'leri; `run.json` ve özel
  sözleşme dosyası aynı kaldı. Testin duplicate-dispatch guard'ı hiç tetiklenmedi.
- Kayıt bir kez daha açılıp **#66** kanıtının `task_binding` ve gerçek motor
  bilgileri offline görüntülendi; yeni model veya native çağrı yapılmadı.

Genel sonuç mevcut politika gereği `partial / goal_verified=false` kalır;
finite sözleşmenin karşılanması genel program eşdeğerliği değildir. Tek
Gemma'nın farklı rollerde çalışması bağımsız model ailesi doğrulaması sayılmaz.

Canlı kanıtlar: `work/ankare-contract-form-20261118/live-kde/proof.json`,
`form-ready.png`, `invalid-input.png`, `completed-evidence.png` ve yerel SQLite.
İlk supervisor kesintisi ve devam sürücüsü ayrı kaydedilir; başarılı diye
gizlenmez. Teknik kaynak `tests/task_form_live.py` ve
`tests/task_form_gui_resume.py` dosyalarıdır.

## Değişen kaynaklar ve koruma

- `app/rehkc_task_form.py`: yeni form bileşeni.
- `app/rehkc_goal_ui.py`: formdan oluşturma, geri yükleme/kilit, eski dosya
  içe aktarma uyumu ve kaydırılabilir form alanı.
- `tests/test_task_form.py`: 23 model-free test.
- `tests/task_form_live.py`, `tests/task_form_gui_resume.py`: ayrı opt-in canlı
  GUI kabulü ve aynı koşunun resume doğrulaması.

Önceki kanıt köklerindeki hash'lenen **908 dosya değişmedi/silinmedi**.
Eski audit/TaskContract/TaskStore/model değerlendirmesi kaynakları değiştirilmedi.
Kurulu REA Desktop 0.4.0'a dağıtım veya ayar değişimi, VM/Procmon işlemi,
turnuva, GitHub işlemi veya commit yoktur. Test dosyaları/screenshot'lar yalnız
yeni izole köktedir. Companion manifest `ANKARE-TASK-FORM-EVIDENCE.json`.
