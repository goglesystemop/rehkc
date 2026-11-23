# AnkaRe — Sayısal iddialarda atıf/ret ayrımı

18 Kasım 2026. Dal `feat/local-orchestration-core`, başlangıç HEAD `4a328ed`.
Bu çalışma mevcut kirli çalışma ağacına eklenmiştir; commit/push yapılmamıştır.
Önceki işlev raporu ve başarısız sonuçları tarihsel kayıt olarak korunmuştur.

## Kök neden ve düzeltme

`rea_narrative.audit`, açık sayısal kalıba uyan her ifadeyi anlatıcının kendi
sonucu olarak karşılaştırıyordu. “The claim asserts” atıf çerçevesini tanımıyordu.
Öte yandan `previous`, `refuted`, `false` gibi kelimeler bütün cümlenin sayısal
denetimini atlatabiliyordu. Dolayısıyla hem yanlış pozitif hem atlama olanağı
vardı; yalnız yeni kelimeler ekleyerek bu cümle atlamasını genişletmedik.

Sayısal kontrol artık her önerme için sınırlı yerel bağlam değerlendirir:

| Tutum | Denetim davranışı |
| --- | --- |
| `asserted` | Savunulan önerme bağımsız sonuçla çelişirse `numeric_conflict`. |
| `rejected` | Reddedilen önerme ters kutuplulukla karşılaştırılır. Yanlış 15'i reddetmek tutarlı, kanıtlanan 18'i reddetmek çelişkilidir. |
| `reported` | Adaya/iddiaya açıkça atfedilen ifade anlatıcının yeni sonucu veya yeni doğrulanmış olgu yapılmaz. |
| `uncertain` | Sahipsiz alıntı, belirsizlik veya yerel çelişkili tutum `unresolved_numeric_attribution` ile açık kalır. |

Karşıtlık yan cümleleri ve komşu sayısal önermeler bağlamı sınırlar. Bir ifadeyi
reddetmek sonraki yanlış ifadeyi muaf tutmaz. Açık onay (“I confirm”, “is correct”,
yakın ve yalın “I agree”) yalnız aktarım sayılmaz. Backtick tek başına atıf
değildir. Olumsuz dönüş ve `!=` kutupluluğu, Türkçe/İngilizce çift olumsuzluk
ve salt sabit aritmetiğin ret/aktarım durumu ayrı kontrol edilir.

`checksum(3) returns 15 for input 3` gibi iki kalıba uyan **aynı** önerme,
aynı girdi/değer/kutupluluk ve uyumlu fonksiyon kimliği varsa örtüşen tek
metin aralığına birleştirilir. Böylece içteki ikinci eşleşme atıftan koparılmaz.
Farklı değerler, girdiler veya ayrı önermeler birleştirilmez.

Audit çıktısı `numeric_mentions`, gerekçe, metin aralığı, ilişki ve mevcut
kanıt referanslarını taşır (`rea.numeric-attribution/1`). Eski
`rea.narrative/1` şeması ek alanlarla korunur. Hiçbir durumda
`raw_text_verified=true` üretilmez. Ana açıklama yine yalnız bağımsız kanıtlarla
doldurulan deterministik şablondur. Kanıt yetersizliğini başarılı hedefe
çeviren, model kararı üreten veya referans uyduran bir yol eklenmemiştir.
Araç kusuru atfının mevcut kontrolü korunmuştur.

## Gerçek eski cevabın salt okunur tekrar değerlendirmesi

Kaynak RUN_ID `64e4fd5d7d354388b7ed962c4d5b3929`, Critic karar **#56**:

> The claim asserts checksum(3) returns 15. Based on the loop:
> s = (0+3) + (1+3) + (2+3) + (3+3) = 3 + 4 + 5 + 6 = 18.
> The candidate's calculation of 15 is incorrect.

Kaynak model API kimliği `gemma4-12b`, LM Studio `/v1/chat/completions`.
Bu kimlik **önceki gerçek cevabın provenance bilgisidir**; bu tur yeni inference,
readiness, katalog, model yükleme/boşaltma veya oturum değiştirme yapılmadı.

Bağımsız kanıt **#14**, `checksum(3)` için sınırlı ELF instruction evaluator
sonucu **18**; 15 iddiasının durumu `refuted`. Yeni audit bu aktarımı `reported`
olarak kaydeder ve bu kaynak cevap için **findings=[]** verir. Critic'in
`insufficient` kararı değiştirilmez. Eski `passed=false` puanı, 4/7–3/7
sonucu ve SQLite kayıtları **yeniden yazılmamıştır**. Bu işlem yeni model
testi, yeni turnuva sonucu veya eski koşunun resume'u değildir.

`replay.py`, veritabanlarını `mode=ro` ve `query_only=ON` ile okur; yeni tanı
çıktısını ayrı dosyaya yazar. Aynı kanıta karşı sentetik 15 savunusu, alıntıya
açık onay ve kanıtsız Ghidra suçlaması negatif kontrolleri hâlâ yakalanır.
Sahipsiz alıntı belirsiz bırakılır. Sentetik kontroller gerçek model cevabı
olarak sunulmaz.

## Yanlış Analysis girdisi: açık kalan ayrı kusur

| İstenen | Modelin verdiği | Bağımsız kanıt | Eski sonuç |
| --- | --- | --- | --- |
| `classify(2)` | `classify(4)=-1`, karar #34 | #36 yalnız girdi 4 için doğru | başarısız, değişmedi |
| `checksum(3)` | `checksum(1)=10`, karar #42 | #44 yalnız girdi 1 için doğru | başarısız, değişmedi |

`rea_model_evaluation.project` talimatı istenen fonksiyon/girdiyi söyler ve
şemayı kanıt referansları/iddia sayısı bakımından sınırlar; iddianın
`procedure`/`arguments` alanlarını bu talebe sabitlemez. `validate_decision`
şema, yetki ve referansları denetler, semantik amaç eşleşmesini zorunlu kılmaz.
Bağımsız verifier kendisine **gerçekte verilen** girdiyi doğru değerlendirir.
Son puanlama beklenen fonksiyon/girdiyi ayrıca karşılaştırdığı için iki yanlış
kapsamı doğru biçimde başarısız bırakır. Eksik olan amaç kapsamının yapısal
admission sözleşmesidir; verifier aritmetiği veya audit düzeltmesi değildir.
Bu tur bu sözleşme uygulanmadı.

## Ghidra yerine radare2: açık kalan ayrı kusur

Normal statik `LlmAnalysis._run` yolunda `admitted=None`; Planner/Analysis
genel izinli statik işlemlerden seçim yapabilir. `ghidra_decompile` ile
`radare_decompile` ikisi de geçerlidir. Ghidra isteği doğal dilde kalır;
zorunlu motor koşulu olarak action admission'a taşınmaz. Analysis izinli
radare2 seçimini gerçekten yürütür; kayıtlar da doğru şekilde radare2 der.
Bu, aracın yanlış adla raporlanması değil amaç/motor kısıtının eksikliğidir.

Korunan normal koşular:

- `e18523fc868a43a2aa7b1360209631bc` (8K istemci): radare2; sonradan model
  giriş bütçesi hataları da var. Orijinal Ghidra-seçimi kabulü başarısızdır.
- `ea2c43a74e774260bbd2a7f23a67ab31` (16K istemci): yine radare2;
  orijinal Ghidra-seçimi kabulü başarısızdır.

İkisi de `partial`, `goal_verified=false` olarak korunur. Ayrı gerçek Ghidra
işlev koşusunun başarısı bu iki yanlış motor seçimini başarılı yapmaz.
Çözüm için ileride yapılandırılmış gerekli motor/amaç kısıtı gerekir; bu tur
motor seçimi, model çıktısı, rol puanı veya run sonucu değiştirilmedi.

## Doğrulama ve kapsam

- Değişiklikten önce model kullanmadan **935/935** baseline geçti.
- Son kaynakla **979 başarılı, 0 başarısız, 0 skipped** tam Linux regresyonu.
- **42** yeni saf atıf testi ve **2** gerçek ELF/objdump kanıtlı rapor testi
  eklendi; önceki 25 narrative testi korundu.
- Mevcut iki gerçek SIGKILL/resume regresyonu geçti: bunlar gerçek ELF decoder
  ve RunCoordinator kullanır; model ve tool yanıtları scripted'dir. Yeni
  gerçek Ghidra/LLM kesinti testi yapıldığı iddia edilmez.
- İlk denemeler de saklandı: Türkçe çift olumsuzlukta 1 hata, yeni entegrasyon
  testinde coordinator'sız report ID reuse beklentisi hatası ve örtüşen
  kalıplarda 2 hata. Sonuncu ikili, düzeltme öncesi/sonrası loglarla belgelenir.
  Report ID testinin kapsamı mevcut içerik/audit idempotency sözleşmesine
  düzeltildi; yayın davranışı değiştirilmedi. Eski test beklentileri gevşetilmedi.
- Tam paketteki Windows/Procmon ve model-evaluation testleri izole fixtures/
  mocks kullanır; gerçek VM/Procmon veya model turnuvası çalıştırılmaz.

Bu tur uygulama değişikliği yalnız `app/rea_narrative.py`; testler
`tests/test_narrative.py` ve `tests/test_narrative_attribution.py` dosyalarındadır.
TaskStore, model bütçesi, operation/authority, repair, routing, coordinator ve
resume mekanizmaları değiştirilmedi. Önceki kirli ağaç değişiklikleri korunur.

Kanıt kökü: `work/ankare-audit-attribution-20261118/`.
Companion manifest: `ANKARE-AUDIT-ATTRIBUTION-EVIDENCE.json`.
Eski işlev ve turnuva köklerindeki hash'lenen **334 dosya** değişmedi.
Kurulu 0.4.0, VM, ağ, snapshot, Procmon ve kullanıcı model oturumu bu görevde
kullanılmadı/değiştirilmedi. Commit/push yoktur.

Sınır: Bu bir genel doğal dil mantık çözümleyicisi değildir. Sınırlı EN/TR
yerel kalıpları ve çok dar komşu cümle atıflarını tanır. Kapsam dışı dilin
audit'ten geçmesi doğruluk kanıtı değildir; serbest model metni onaylı açıklama
olmaz. Yanlış girdi ve yanlış motor kabulü hâlâ açık geliştirme konularıdır.
