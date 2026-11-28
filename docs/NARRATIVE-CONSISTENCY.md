# Kanıta bağlı açıklama ve model kalitesi koruması

11 Kasım 2026. Başlangıç `cafaeda`, `feat/local-orchestration-core`.
Makine tarafından okunabilir sonuçlar ve artefakt hash'leri:
[NARRATIVE-CONSISTENCY-EVIDENCE.json](NARRATIVE-CONSISTENCY-EVIDENCE.json).

## Davranış

`rea_narrative.py` iki ayrı iş yapar:

1. Rationale/hypotheses içindeki tanınabilen açık sayısal ifadeleri, sabit tam sayı
   hesaplarını ve kanıtsız motor kusuru atıflarını denetler. `numeric_conflict`,
   `arithmetic_conflict`, `unsupported_tool_attribution` bulguları; kaynak karar,
   metin alanı/span/excerpt ve ilgili bağımsız kanıt ID'leriyle saklanır.
2. Kullanıcıya sunulan ana açıklamayı **yalnız bağımsız claim_verdict sonuçlarından
   deterministik şablonlarla** üretir. Model metni bu alana kopyalanmaz. Örneğin
   `checksum(3): ... sonuç 18`, reddedilen 15 ve motor kusurunun kanıtlanmadığı
   bilgisi birbirinden ayrılır.

Bu genel doğal dil doğrulaması veya bütün hatalı cümleleri tanıyan bir NLI sistemi
değildir. EN/TR kuralları sınırlı ve muhafazakârdır; **bulgu çıkmaması metni
doğrulamaz**. Tanınmayan yorum da ana, kanıta bağlı açıklamaya alınmaz. Ham model
yanıtları değiştirilmeden SQL kanıtlarında ve açıkça doğrulanmamış notlar olarak
raporda kalır. UI önce güvenli açıklamayı, sonra etiketli ham/teknik JSON'u gösterir.
GUI değişikliği offscreen Qt ile test edildi; bu turda gerçek KDE kabulü yapılmadı.
Sabit hesap kontrolü sınırlı matematiksel tam sayı `+`, `-`, `*` ifadelerini
değerlendirir; genel float/taşma veya doğal dil semantiği kanıtı değildir.

Kaynak fonksiyon, target, ABI, tek girdi, decoder/code kimliği ve dönüş değeri
bağımsız doğrulayıcıdan alınır. Aynı noktadaki bağımsız sonuç/kimlikler çelişirse
o sayısal sonuç yayımlanmaz. `validation_conflict` raporlanır. Bir 18 karşı örneği,
Ghidra'nın kusurlu olduğuna nedensel kanıt sayılmaz; hata nedeni açık bırakılır.
Genel `partial` / `goal_verified=false` korunur. Önceki ELF/ABI alt kümesi ve
diğer mimari/PE/semantik kapsam sınırları değişmedi.

## Mimari ve kayıtlar

Yeni scheduler, görev yöneticisi, yetki alanı veya evidence store yoktur.
Denetimler saf yerel kontrol hesabıdır; mevcut `RunCoordinator.once` ile atomik
`narrative-audit/{source}/{semantic-proof-basis}` checkpoint'leri kullanır.
`narrative_audit`, `narrative_report`, gerektiğinde `model_quality_issue` kanıtları
append-only saklanır. `llm_run_finished`, narrative_report'a parent ile bağlanır.

Mevcut run başına tek Critic yeniden değerlendirmesi, typed claim çelişkisiyle
birlikte açıklama bulgularını da kullanır. İkinci bir sınırsız model döngüsü yoktur.
Çağrı/token/süre sınırları aynı kalır; izin verilmeyen işlem veya model/target
kimliği değişimi kabul edilmez. Model yetersiz kaldığında ana açıklama yine
bağımsız kanıttan üretilir; güncel sorunlu model yorumu `narrative_withheld` olur.

Gerçek SIGKILL testinde bulunan resume kusuru da giderildi: inceleme admission'ı,
seçilen evidence ID'leri ve uygunluk kararı artık
`claim-review-admission/{critic_id}` checkpoint'ine sabitlenir. **İnceleme yok veya
bütçe yetersiz** kararları da sabittir. Sonradan oluşmuş audit'ler geçmiş kararın
Invocation kimliğini değiştiremez; tamamlanmış review bütçe azaldı diye yeniden
planlanmaz. Nihai dispatch bütçe rezervasyonu hâlâ mevcut coordinator tarafından
zorlanır. Eski code/config pin'leri veya belirsiz native işlem kuralları gevşetilmedi.

## Model bağımsızlığı ve eskalasyon

Çekirdek belirli model ismine bağlı değildir. LM Studio/Ollama adapterleri ve
mevcut izinli ChatGPT OAuth transport'u korunur; OAuth genel API anahtarı değildir.
Kalite olayında model kimliği, kaynak karar/audit ve `escalation_needed` saklanır.
Başka yapılandırılmış yerel model veya izinli bulut için yeni/versioned run
kullanılması gerektiği belirtilir; sabitlenmiş RUN_ID'nin modeli sessizce değiştirilmez.
Geçerli JSON içeren yetersiz yorum, cloud fallback'ini tetiklemek için bir
transport hatasıymış gibi yükseltilmez.

**Bu dilim otomatik kalite router'ı veya otomatik model indirme eklemez.**
`escalation.executed=false` bunu açıkça gösterir. Var olan bulut fallback'i
mevcut koşullarıyla çalışır; kalite yetersizliği tek başına yeni veri aktarımı
izni oluşturmaz. Yerel/bulut model seçimi ve kaynak yönetimi bu kalite sinyallerini
ileride tüketebilir. Aynı modeli tekrar çağırmak bağımsız doğrulama değildir;
bağımsız sayısal dayanak mevcut byte/objdump değerlendiricisidir.

Ayrı yeni RUN_ID ile mevcut `dolphin3.0-llama3.1-8b` üzerinde gerçek yerel model
denemesi yapıldı. Model tutarsız eski paragrafı kopyaladı; guard bunu yakaladı,
kalite sorunu kaydetti ve ana rapor 18'de kaldı. Bu model için başarılı açıklama
düzeltmesi veya genel performans üstünlüğü iddia edilmez. Bu tek örneklik,
operatörün seçtiği alternatif-model testidir; otomatik eskalasyon değildir.

Qwen denemesi inference'a ulaşmadı: yerel yükleyici
`qwen35.rope.dimension_sections ... expected 4, got 3` ile dosyayı reddetti.
Bu AI kalitesine kanıt değildir; dosya/runtime uyumluluğu ayrıca incelenmelidir.
Model dosyası indirilmedi, LM Studio runtime'ı güncellenmedi. Alternatif yükleme
mevcut küçük modelle ve 600 saniye TTL ile yapıldı; Gemma/LM Studio servisi kapatılmadı.
Bulut üzerinde canlı test veya gizli credential aktarımı yapılmadı.

## Doğrulama ve gerçek sınırlamalar

Başlangıç 759/759. Yeni anlatı testleri; gerçek bilinen ELF/objdump, 15/18 ve
Ghidra atfı, sabit ifadeler/zincir eşitlikler, doğru tarihsel reddi yanlış
etiketlememe, değişken ifadeyi sayısal son ek sanmama, kanıt çatışması, tanınmayan
metnin onaylanmaması, model bağımsızlığı, bulut aktarımının kendiliğinden
başlamaması, bütçe ve iki gerçek test-worker SIGKILL/replay senaryosunu kapsar.
Otomatik worker testindeki model/araç scripted fixture'dır; canlı Ghidra/model
testi diye sunulmaz. Bilinen ELF'ler hiçbir testte çalıştırılmadı.
Son kaynakla **54 Linux paketinde 785/785** geçti: 25 yeni narrative testi ve
bir yeni offscreen GUI kontrolü eklendi.

İlk geniş koşumda yeni offscreen fixture'ın target/goal alanı eksikti; fixture
düzeltildi. İlk canlı sonuca manuel bakış iki yanlış alarmı yakaladı:

- `sonuç 8 + 9 = 17`: ilk 8 dönüş değeri değildir. Literal sonrasında aritmetik
  ifade varsa erken sayı eşleştirmesi durdurulur.
- `... = 3 + 4 + 5 + 6 = 18`: zincirdeki her tam ifade karşılaştırılır; ilk 3
  sonuç diye alınmaz. Doğru 18 ve bozuk 15 zinciri ayrı regresyonlardır.

Önceki kayıtlar silinmedi veya başarılı diye yeniden etiketlenmedi. İlk serbest
motor koşusu radare2 seçtiği için Ghidra kabulü sayılmadı. Ghidra entegrasyon
profili ilk Planning/Analysis adımını açıkça ghidra_decompile ile sınırlar;
bu operatör/test admission'ı Invocation.constraints ve model_request'te görünür.
Yanıt veya seçilen action sonradan değiştirilmez; model hâlâ seçer/reddeder.
Bu motor yönlendirme benchmark'ı veya üretim fallback değişikliği değildir.

İlk gerçek narrative-checkpoint kesintisinde
`d55a7d64fb894ccc9179424e8aed40cd` run'ı güvenli şekilde paused oldu: eski
review `[52,39,67,70,71]` referanslarını kullanırken resume gelecekteki #81'i
admit etmeye çalıştı. Mevcut identity kontrolü bunu reddetti. Admission pin
düzeltmesi ve tam akışlı yeni SIGKILL regresyonu bunu kapatır. Eski run'ın
kanıtları tutulur; yeni kaynakla pin'ini geçersiz kılarak devam ettirilmedi.

Son otomatik ve canlı koşuların kesin sayıları, RUN_ID'leri, receipt'leri,
yeniden resume tablo hash'leri ve source kimlikleri manifestte bulunur. Üç
ELF'teki Ghidra/bağımsız sonuçlar; arithmetic=19, branch=-1/17, loop=18.
Tarihsel yanlış paragraf önceki gerçek run/evidence/hash ile açıkça import edilir;
bu genel prose extraction veya yeni kendiliğinden model çıktısı diye sunulmaz.

## Final canlı sonuçlar

Son app source kimliğiyle LM Studio gemma4-12b (16384 context / 1024 output,
reasoning off), Ghidra 12.1.4 ve bağımsız objdump değerlendiricisi kullanıldı:

| Örnek | RUN_ID | Model / Ghidra adapter / decoder çağrısı | Narrative kanıtı |
|---|---|---|---|
| arithmetic | `a8a75edb266149b9a2ca21b2f0c911f1` | 5 / 1 / 5 | #81 |
| branch | `b1ff5d9085d64afb86c1fb0340a3572c` | 5 / 1 / 10 | #91 |
| loop | `31e26c939e5e401ab11a7f9fd8007c21` | 6 / 1 / 6 | #90 |

Loop'un historical Critic #2'sindeki yanlış 15 ve decompiler atfı audit #67'ye
bağlandı. Son Gemma açıklaması doğru `(0+3)+...+(3+3)=3+4+5+6=18` zincirini
yazdı ve artık yanlış alarm üretmedi. Tüm run'larda son ham metin yine genel
olarak doğrulanmış sayılmaz; ana açıklama yalnız bağımsız kanıt şablonudur.

Loop'ta narrative #90 ve checkpoint commit edildikten sonra yalnız REA test
worker'ı SIGKILL aldı. Aynı RUN_ID'de tamamlanmış model/Ghidra/decoder görevleri
tekrarlanmadı, kanıt satırları değişmedi. Üç tamamlanmış run da iki kez daha
resume edildi: analiz tablolarının hash'leri, tüketim ve gerçek dispatch sayıları
değişmedi. Ghidra test-owned pool önceden pozitif drain edildi; sürmekte olan
native çağrı kesildiği iddia edilmez.

Alternatif Llama denemesinin son kaynak RUN_ID'si
`821fb6131b0245c7a8902a4bc0cd19ad`'dır: gerçek model bir çağrıda yanlış paragrafı
kopyaladı. Numeric/causal audit ve quality event bunu yakaladı; ana açıklama 18
kaldı. Model yanıtının düzeltilmesi başarı diye raporlanmaz.

## Kullanım

Geliştirme goal/LLM akışında `narrative.text` ana açıklamadır. `critic_assessment`
ham model verisidir; `raw_model_notes_verified=false` ve audit'ler ayrı tutulur.
Geçmiş raporlar veya kurulu 0.4.0 verisi değiştirilmez.

```bash
python3 -B tests/test_narrative.py
python3 -B tests/narrative_live.py --work /absolute/new/private-test \
  --engine /absolute/development/rea-engine --ghidra-install /absolute/existing/ghidra \
  --model gemma4-12b --archive-report /absolute/known-bad-narrative/final.json \
  --archive-target /absolute/same-sha256/known-loop.elf
```

`narrative_quality_live.py`, başka yerel modelin ayrı run'da kontrollü denenmesi
içindir; ürün router'ı değildir. Proxmox/VM/Procmon/SSH/IDA yapılandırması,
snapshot'lar ve kurulu 0.4.0 değiştirilmez. GitHub push/release yoktur.
