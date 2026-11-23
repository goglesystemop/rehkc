# AnkaRe — gerçek görev kabulü ve kararlılık doğrulaması

Tarih: 2026-11-18. Dal: `feat/local-orchestration-core`, HEAD: `4a328ed`.
Bu rapor mevcut, daha önceden değiştirilmiş çalışma ağacını değerlendirir;
yalnız commit içeriğinin testi değildir. Bu turda uygulama kodu değiştirilmedi,
commit veya push yapılmadı. Yeni özellik geliştirilmedi.

Kanıt kökü: `work/ankare-real-acceptance-20261118/` (bu reponun kardeş dizini).
Makine tarafından okunabilir indeks: `ANKARE-REAL-TASK-ACCEPTANCE-EVIDENCE.json`.

## Sonuç ve başarı kapsamı

Model kullanmayan Linux regresyonu önce çalıştırıldı: **68 paket, 1059 test,
1059 başarılı, sıfır başarısız/atlanan**. Ardından gerçek KDE/Wayland üzerinde
dört görev; yalnız mevcut LM Studio `gemma4-12b`, gerçek Ghidra/radare2 ve
bağımsız ELF/objdump değerlendirmesiyle yürütüldü.

Dört görevde sonlu fonksiyon/girdi/motor sözleşmesi karşılandı. Her görevde
kalıcı kuyruk `completed`; genel analiz sonucu **`partial`,
`goal_verified=false`** kaldı. Sonlu girdileri doğrulamak bütün programı veya
serbest metindeki her iddiayı doğrulamak değildir. Döngü görevinin son gerçek
Critic kararı **`insufficient`** olarak korundu.

## Hedef, model ve gerçek araçlar

Tek, kaynak kodu bilinen ELF içinde üç ayrı analiz davranışı sınandı:
`transform(x)=3*x+7`, `classify(x)` için `x<5` ve diğer dal,
`checksum(x)` için dört yinelemeli toplam. Bunlar dört görevdir; dört farklı
binary üzerinde test iddiası yoktur. Kaynaktaki `unsupported` yordamı seçilmedi.
ELF derlendi fakat hedef program host üzerinde çalıştırılmadı.

- Binary: `live-main-2/known.elf`.
- SHA256: `681540b144ed58855313cc40a328fd96e7611861f1f7abb53ef09f905bc4f76a`.
- `checksum` adresi `0x40113f`, ELF sembol tablosundan kurulum sırasında
  çözüldü; modelin tahmini değildir (`address-manifest.json`).
- Planner, Analysis, analyst-review ve Critic: aynı `gemma4-12b`.
- Transport: LM Studio `http://127.0.0.1:1234/v1/chat/completions`.
- Yüklü model metadata/pin'i önce ve sonra aynı. Model yükleme/boşaltma,
  GUI/servis ayarı veya alternatif model geçişi yapılmadı.
- İşlev testleri `--functional-only`; turnuva veya sıralama çalıştırılmadı.
- Ghidra gerçek kurulu 12.1.4, geliştirme native overlay'i üzerinden; radare2
  seçili yordam için gerçek `pdc` çıktısı üretti. Sembol keşfindeki
  `radare2/rabin2` işlemi Ghidra decompilation yerine sayılmadı.

## Senaryolar, kararlar ve kanıtlar

Kanıt numaraları yalnız ilgili RUN_ID içindeki SQLite dosyasında anlamlıdır.

| Senaryo | RUN_ID | İstenen kapsam / politika | Gerçek analiz ve bağımsız sonuç | Son Critic |
|---|---|---|---|---|
| `multi_ghidra` | `925bf0a20eca40f2a9e677be0edb1f22` | `transform(4)`, `classify(2)`; yalnız Ghidra | Ghidra #94/#100; `19`, `-1`: #105/#107 ve #109/#111 | #125 `sufficient` |
| `loop_hex` | `c89bbdc6939e44718ef1d4d8aab9422e` | `0x40113f(3)`; yalnız Ghidra | Ghidra #33; `18`: #60/#62/#71/#89/#91 | #69 **`insufficient`** |
| `free_branch` | `1892a419da2b49c58cb4013911a68dce` | `classify(8)`; zorunlu motor yok | radare2 #39; `17`: #66/#68/#77 | #75 `sufficient` |
| `explicit_alternative` | `ba5c24ef02cd48029ed486fbb6f57c5c` | `transform(4)`; Ghidra + açıkça izinli radare2 | radare2 #39; `19`: #64/#66/#75 | #73 `sufficient` |

Serbest motor testinin doğal dil amacı radare2'yi tercih etmeyi istedi, fakat
zorunlu motor alanı boştu. Bu bir motor kalite karşılaştırması veya rastgele
motor seçimi deneyi değildir. Alternatif motor testinde #39 provenance'ı
`actual_engine=radare2`, `authorized_alternative=true` olarak kaydedildi;
Ghidra kullanılmış gibi sunulmadı. Tüm dört SQLite dosyasında tüm evidence
satırlarının hedef SHA256/RUN_ID eşleşmesi ve `PRAGMA integrity_check=ok`
salt okunur sorgularla doğrulandı.

Gerçek karar zincirleri:

- Çoklu görev: Planner #28 → Analysis #32 → review #49 → Critic #54/#73 →
  yeniden Planner #81 → Analysis #87 → Ghidra #94/#100 → review #120 →
  Critic #125. İlk Planner yanıtı radare disassembly önerdiği için #25'te
  `task_contract_engine_mismatch` ile reddedildi; bu eylemler yürütülmedi.
  Bir düzeltme #27/#29 ile kabul edildi. Daha sonra Analysis'in kanıt
  referansı hatası #84, ayrı mantıksal karara ait tek düzeltme #86/#88 ile
  giderildi. Ham reddedilen yanıtlar saklandı.
- Hex döngü: Planner #25 → Analysis #28 → Ghidra #33 → review #49 →
  Critic #54/#69 → Planner #75 → Analysis #78. Son iki rol `sufficient`
  dese de yeni eylem önermedi; döngü `no_new_actions` ile durdu. Yeni bir
  Critic kararı üretilmiş gibi gösterilmedi. #69'un açıklaması doğru 18'i
  ifade ederken sınıflandırması `insufficient`; bu tutarsızlık korunmuştur.
- Serbest motor: Planner #25 → Analysis #28 → radare2 #39 → review #55 →
  Critic #60/#75. İlk sıfır iddiaları bağımsız kanıtla reddedilip 17'ye dönüldü.
- Açık alternatif: Planner #25 → Analysis #28 → radare2 #39 → review #53 →
  Critic #58/#73. İlk sıfır iddiası reddedilip 19 bağımsız doğrulandı.

Modelin canlı hataları gizlenmedi: sırasıyla **4, 2, 2, 1**, toplam **9**
yanlış sayısal iddia `elf-objdump-bounded-x86/1` ile çürütüldü. Aynı doğru
iddiaların farklı roller/turlar tarafından yinelenen kontrolleri toplam 21
`verified` verdict üretti; bu 21 ayrı kullanıcı girdisi değildir.
`effective_critic_assessment=scoped_claims_verified` sonlu iddia doğrulamasını
ifade eder; ham Critic veya genel `partial` sonucunun yerine geçmez.

## Araç çağrısı öncesi olumsuz kontroller

`negative-controls/proof.json`, RUN_ID `ed898091dc8e4cfc8eb4b1d2d4ba4835`.
Bu ayrı kontroller **kasıtlı sentetik, model kullanmayan isteklerdir**;
gerçek Gemma yanıtı gibi sunulmaz. Mevcut RunCoordinator/admission çalıştı,
native backend ve model çağrıları tripwire ile izlendi:

| İstek | Gerçek ret / doğrulama | Native / decoder çağrısı |
|---|---|---|
| `classify(2)` yerine `classify(4)` | #2 `task_contract_function_arguments_mismatch` | 0 / 0 |
| İzinli fonksiyonlar yerine `checksum` | #3 `task_contract_procedure_mismatch` | 0 / 0 |
| Yalnız Ghidra iken radare2 | #4 `task_contract_engine_mismatch` | 0 / 0 |
| Doğru kapsamda `transform(4)=0` | #6 bağımsız makine kodu sonucu 19 ile `refuted` | 0 / 1 |

Yanlış girdi/fonksiyonun canlı model tarafından kendiliğinden üretilmesi
zorlanmadı. Canlı yetkisiz motor önerisi ayrıca çoklu görevin #25 kanıtında
gözlendi. Doğrulayıcı gevşetilmedi ve modelin girdisi sessizce değiştirilmedi.

## Gerçek GUI kabulü ve resume

Gerçek Qt platformu `wayland`, masaüstü `KDE`; offscreen değildir.
`tests/real_task_acceptance_live.py` geliştirme ana penceresini gösterdi,
ilk `Otonom analiz → Amaç odaklı statik analiz` menü öğesini QTest ile tıkladı.
Gerçek Qt dosya seçiciden ELF seçildi; OS portal dosya seçicisi testi değildir.
Çoklu satırlar, signed int32 alanları, motor/alternatif seçimleri,
Başlat, ilerleme, kalıcı görev tablosu, rapor ve kanıt/provenance satırının
ayrıntı görünümü gerçek görünür widget'larla sınandı. Kayıt seçildiğinde
girdi alanları read-only ve motor seçimi kilitliydi. Kullanıcı JSON yazmadı.

Tamamlanan her kayıt kapatılıp yeniden açıldı; özgün sözleşme ve satırlar
korundu. Kanıt ayrıntıları yeni inference/native çağrısı olmadan okunabildi.
Yeniden açılışlarda aynı üretim QAction'ının `trigger()` yolu kullanıldı:
tekrar tekrar OS menü popup tıklamasının kararlı çalıştığı iddia edilmez.
Ana penceredeki ilgisiz model kataloğu/komut kataloğu/bellek polling metodları
yalnız test sürecinde bastırıldı; gerçek görev analizi, kararlar, araçlar,
admission, kalıcı kayıt ve resume mock değildi.

| Senaryo | Model HTTP | Native dispatch | Bağımsız decoder | Kanıt / görev / deneme |
|---|---:|---:|---:|---|
| Çoklu Ghidra | 11 | 3 | 14 | 164 / 34 / 34 |
| Hex döngü | 7 | 1 | 7 | 104 / 21 / 21 |
| Serbest dal | 5 | 2 | 5 | 95 / 18 / 18 |
| Açık alternatif | 5 | 2 | 4 | 93 / 17 / 17 |

Her satırdaki sayaçlar **iki GUI resume sonrasında aynı kaldı**. Evidence,
durable_tasks, durable_attempts ve durable_imports içerik SHA256'ları
karşılaştırıldı; yeni native dispatch, model yanıtı veya gözlem oluşmadı.
Checkpoint revizyonları değişebilir; değişmez veri karşılaştırmasına
checkpoint revizyonu dahil edilmedi. Sürücü tekrarlarında ilk iki tamamlanmış
görev de yeni analize başlanmadan geri okundu.

Eski kayıt RUN_ID `8cb9056616194af583abb435be070940` orijinali yerine
`legacy-copy/` kopyasından açıldı. İki resume sonrası 119 evidence,
20 görev, 20 deneme korundu; model/native/decoder çağrısı sıfır. Eski
orijinalin dosyaları hiçbir resume işlemine hedef olmadı.

Bu tur **tamamlanmış görev resume'u** sınadı; yeni bir in-flight SIGKILL,
native bağlantı kesme veya aktif checkpoint crash deneyi yapılmadı.
Önceki crash/recovery regresyonları baseline içinde geçti; bunlar bu turdaki
canlı tamamlanmış-resume testiyle karıştırılmamalı.

## Sürücü hataları ve tarihsel SIGTERM

Başarısız test denemeleri korunmuştur (`driver-attempts.json`):

1. `live-main/`: Qt dosya seçicisi görünür olmadan callback assertion'ı;
   supervisor çıkışı 134. Analiz/model başlamadı. Bekleme ve callback hata
   yönetimi test sürücüsünde düzeltildi.
2. `live-main-2/proof.json`: çoklu analiz ve iki resume tamamlandıktan sonra
   tekrarlanan menü popup görünürlüğü timeout'u; sürücü çıkışı 1.
3. `continuation-proof.json`: döngü analizi ve resume tamamlandıktan sonra
   aynı test popup sorunu; çıkış 1.
4. `final-proof.json`: tamamlanmış kayıtları yeniden kullanarak kalan
   senaryolar ve eski kayıt kontrolü tamamlandı; izlenen supervisor çıkışı 0.

Bunlar başarılı analizlerin tekrar yürütülmesiyle giderilmedi; yalnız
otomasyon sürücüsü değişti. Ürün hatası olduğu kanıtlanmadığı için uygulama
kodunda düzeltme yapılmadı. Son denemede test sürecine SIGTERM teslimi
`strace` kaydında görülmedi. Teste ait çalışan GUI/worker/native süreç
kalmadığı `/proc` üzerinden kontrol edildi; mevcut servisler durdurulmadı.

Önceki GUI sürücüsünün bildirilen **143** çıkışının kaynağı ise
**çözülemedi**. Kaydın zaman damgaları çevresinde salt okunur user/kernel
journal sorgularında ilişkilendirilebilir SIGTERM/OOM/süreç kaydı yoktu.
Kernel journal ayrıca bir eski dosyanın truncated olduğunu bildirdi;
günlük yokluğu olayın olmadığının kanıtı değildir. Önceki süreç için signal
sender/siginfo tutulmamış. 143 tek başına uygulama, test yönetimi veya dış
süreç yöneticisini suçlamaya yetmez. Yeni denemenin normal bitişi geçmiş
olayın nedenini ispatlamaz (`sigterm-retrospective.json`).

## Koruma, dosyalar ve açık sınırlamalar

Önce/sonra SHA256 karşılaştırması: mevcut **419 kaynak/test/belge** dosyası ve
seçilmiş eski kanıt köklerindeki **1121 dosya** aynen korundu. Bunların içinde
model değerlendirme/turnuva, önceki başarısız koşular, sözleşme ve GUI
kanıtları vardır. Geçmiş puanlar veya sonuçlar güncellenmedi.

Bu tur eklenenler:

- `tests/real_task_acceptance_live.py`: opt-in, gerçek KDE ana pencere kabul
  sürücüsü; normal model-free pakete otomatik canlı model testi eklemez.
- `tests/real_task_negative_controls.py`: opt-in admission/ELF negatif
  kontrolleri, model çağırmaz.
- Bu rapor ve kardeş JSON kanıt manifesti.

REA Desktop 0.4.0, VM'ler, Procmon ve mevcut LM Studio süreç/ayarları
değiştirilmedi. Commit/push yapılmadı. Test artefaktları yeni özel dizindedir.

Kalan sınırlar: tek zararsız ELF/tek int32 ABI kapsamı; syscall, dış bellek,
çağrı, floating-point ve sınırsız döngü için başarı iddiası yok. Aynı Gemma'nın
üç rolü üstlenmesi bağımsız model ailesi doğrulaması değildir; bağımsızlık
burada makine kodu değerlendiricisinden gelir. Genel hedef ispatlanmadı.
Modelin ilk sayısal hataları ve döngü Critic etiket tutarsızlığı devam ediyor;
doğrulayıcı bunları gizlemedi. Tarihsel SIGTERM kaynağı belirsiz. Gerçek
masaüstü menüsünün tekrarlanan popup otomasyonu da tam doğrulanmış değildir.
