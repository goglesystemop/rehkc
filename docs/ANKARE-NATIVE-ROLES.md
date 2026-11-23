# AnkaRe — Native Reasoning Phase 3: rol karar kabulü

2026-11-19, feat/local-orchestration-core, HEAD 4a328ed.
Commit/push yok. Kanıt kökü: work/ankare-native-roles-20261119/.
İndeks: ANKARE-NATIVE-ROLES-EVIDENCE.json.

## Sonuç

**İlk gerçek Planner çıktısı format doğrulamasından geçmedi; kabul durduruldu.**
Sunucu/protokol başarısı ile ajan kararı kabulü ayrı sonuçlardır:

| Rol / ayar | Gerçek inference | Sunucu / instance / terminal | Karar kabulü |
| --- | --- | --- | --- |
| Planner / off | 1 | HTTP 200, gemma4-12b, chat.end | Reddedildi: message Markdown code fence içeriyor |
| Analysis (analyst) / on | 0 | Çağrılmadı | İlk red sonrası atlandı |
| Critic / on | 0 | Çağrılmadı | İlk red sonrası atlandı |

Üst sınır olan üç çağrı tüketilmedi; gerçek toplam **1 yerel inference**.
Bulut, native analiz, repair, retry, transport fallback, model load/unload: **0**.
Analyst Review canlı testi istenen üç çağrıya eklenmedi; modelsiz sınandı.

## Kaynak kodu ve özgün şemalar

`rea_llm_orchestration.decision_schema()` varsayılan statik ajanlar için
DECISION_SCHEMA'nın kopyasını üretir. Planner, analyst, analyst-review ve critic
için ayrı sabit schema tanımları yoktur; aynı temel şema, farklı rol talimatları,
TaskContract, evidence ve gerektiğinde action/citation projeksiyonları kullanılır.
IDA/sandbox/semantic etkinleştirmeleri başka açık konfigürasyonlara bağlıdır.
Bu görevde bunlar etkinleştirilmedi; Ghidra statik kapsamı korundu.

Bu deneyin **generation schema'sı decision_schema() ile aynıdır**. Önceki
Native fixture'ın case_schema fonksiyonu kullanılmadı. expected_return=19 enum'u,
zorunlu boş actions veya daraltılmış action alternatifleri eklenmedi.
Actions maxItems=2 ve temel claims alanı aynen korunur. Şema SHA256:
`aa864556c13dd06a0c963f5ecfb4314d629472eba72b3061c17dff3869b06105`.

Whole JSON parse başarılı olursa mevcut constrain_citations ve validate_decision
runtime admission aşamasında kullanılır; TaskContract.decision fonksiyon/girdi
ve zorunlu motoru denetler. Böylece yeni doğrulayıcı yazılmaz; generation şeması
test kolaylığı için daraltılmaz. Actions varsa yalnız karar önerisi olarak
kaydedilebilir; authority yalnız routing.inference içerir. Native analiz
çalıştırma yetkisi yoktur. Bu deney gerçek üç ajanlı workflow değildir: her rol
için aynı önceden doğrulanmış kanıtla ayrı karar kabulü hedeflenmiştir.

## Gerçek Planner başarısızlığı

RUN_ID: `355c41db05ee41489d003a6b36034155`.
Inference request ID:
`f238d2e03794db95014700b8dad0dcb6d63dce7182cbf8b7834697c84e8438b8`.

Yüklü model gemma4-12b, Q4_K_M; context=47360, istemci bütçesi=16384,
output üst sınırı=4096. Capability hash:
`6cfa3034ad2fcfad84dacddb91dc4f7a22ca6ce79b21fb535fa4ca19bc4c3b33`.
Kurulu LM Studio 0.4.28+2 ve artifact hash'leri önceki kabulle aynıdır.
Native istek reasoning=off, store=false, integrations=[], stream=true kullandı.
Function tool, submit_decision veya provider JSON Schema enforcement yoktur.

Yanıt tek message döndürdü; message **üç backtick ve json etiketiyle** başlıyor,
üç backtick ile bitiyor. Model prompt'taki tam JSON/no code fences talimatını
izlemedi. Parser `ModelOutputError: Expecting value: line 1 column 1 (char 0)`
ile reddetti. Çitler temizlenmedi, iç JSON çıkarılmadı ve sonradan tam şemadan
geçmiş gibi gösterilmedi. Authoritative schema, TaskContract ve citation kabulü
bu gerçek yanıtta **parse engeli nedeniyle ulaşılamadı**. Metindeki sufficient
ve 19 ifadeleri kabul edilmiş sonuç veya goal_verified=true yapılmadı.

Bu bir HTTP, yanlış instance veya kayıp inference vakası değildir. chat.start
ve chat.end doğru gemma4-12b instance'ını bildiriyor. Inference tamamlandığı
biliniyor; **kararın formatı geçersiz**. Root cause, Native message yolunun
prompt'a rağmen biçimi provider tarafından zorlamamasıdır; mevcut parser'ın
yanlışlıkla geçerli whole JSON'u reddetmesi değildir. Tek örnekten modelin
genel hata oranı veya bütün rollerde başarısız olduğu çıkarılmaz.

Provider usage: **1476 input + 237 output = 1713 total**; reasoning_tokens=0,
reasoning item/karakter=0. Provider'ın bildirdiği usage ayrı saklandı; bağımsız
tokenizer ölçümü değildir. Model reasoning içeriği karar JSON'una karıştırılmadı.

Kanıt #1/#2 önceki karma run b5ff2e70363141f1bcb3e506be3a2c15 içindeki
Ghidra #47 ve bağımsız ELF/objdump #71'in kaynak run/ref/hash özetleridir.
Kaynaklar salt okunur yeniden doğrulandı. Hedef zararsız ELF SHA256:
`681540b144ed58855313cc40a328fd96e7611861f1f7abb53ef09f905bc4f76a`.
Görev transform(4), zorunlu Ghidra, alternatif yok; yeni araç çalıştırılmadı.

## Kalıcı kayıt ve resume sınırı

Metered inference receipt #6, operation receipt #7, red kaydı #8 korunur.
Tek routing-call task, attempt=1, state=completed: burada completed,
**bilinen negatif inference outcome'unun kaydedildiği** anlamına gelir.
Receipt result.ok=false, kind=format'tır. Genel run completed değildir;
coordinator state=paused, kabul durumu stopped_no_retry. Unknown yanıt veya
başarılı ajan kararı gibi yeniden sınıflandırılmadı.

Bu tur başarılı gerçek rol koşusu yoktur; dolayısıyla **gerçek completed
resume sayısı 0**. Yeni inference'a dönüşme riski alınarak failed koşu resume
edilmedi. Önceki Phase 2'nin dört gerçek resume'u bu role genellenmedi.

Modelsiz test, negatif format receipt'ini iki resume'da yeniden okuyup aynı
ModelOutputError'ı üretir: yeni HTTP, evidence veya model/token rezervasyonu
yoktur. Bu fixture doğrulamasıdır, gerçek model resume başarısı değildir.
Native transport'un mevcut scripted in-flight/receipt SIGKILL ve unknown
reconciliation testleri de korunur. SQLite integrity_check=ok.

## Değişiklikler ve testler

Yalnız yeni tests/native_roles_live.py, tests/test_native_roles.py, bu rapor
ve manifest eklendi. Mevcut app adapterleri, karar politikası, scheduler,
RunCoordinator ve GUI değişmedi. Yeni canlı driver rol/model/reasoning ve
deney pin'ini mevcut coordinator konfigürasyonunda sabitler. Her case bir
inference ile sınırlıdır; önceki case başarısızsa sonraki case engellenir.

Başlangıç native suite: **28 passed**. Yeni role suite: önce **8 passed**;
gerçek format reddi sonrasında eklenen negatif receipt replay testiyle
**9 passed**. Önceki geniş koşuda bütün suite'ler geçti fakat yeni test
eklenirken source pin değişti; o koşu nihai sabit-source kanıt sayılmadı.
Nihai tam regresyon sonucu verified-regression/summary.json ve manifesttedir.
Son sabit kaynakla **80 suite, 1261 test: 1259 passed, 0 failed, 2 skipped**.
Skip'ler önceki blocked Codex native-probe opt-in testleridir. Bu modelsiz
regresyon başarısı, yukarıdaki gerçek Planner kabul reddini değiştirmez.

Yeni modelsiz kapsam: dört rolün özgün schema eşitliği, generation şemasının
admission tarafından değiştirilmemesi, dört role scripted Native JSON kabulü,
yanlış fonksiyon/girdi/motor/citation ve eksik alan reddi, geçerli Ghidra
önerisinin forced-empty yapılmaması, failure sonrası sonraki rolü engelleme,
aynı case'i tekrar göndermeme ve negatif receipt'in iki kez replay'i.
Scripted başarılı Analyst Review veya Analysis testleri canlı başarı sayılmaz.

## Mimari karar

1. **Mevcut Responses varsayılan karar yolu korunmalı.** Önceki function-call
   kabulü geçerlidir; bu tur değiştirilmedi. Gemma effort eşlemesi hâlâ bu
   sonuçtan çıkarılamaz; strict wire grammar garantisi varmış gibi sunulmaz.
2. **Native off/on kontrolü ile karar biçimi ayrı yeteneklerdir.** Önceki
   off/on gözlemi ve bu Planner/off parametre kabulü korunur. Fakat özgün
   rol şemasıyla ilk gerçek message, tam JSON sözleşmesini ihlal etti.
   Native rol transport'u deneysel/üretime kapalı kalmalıdır.
3. **Panel bağlantısı için engeller:** rol/transport/schema bazında güvenilir
   biçim kabulü; support/proof kapsamını ayıran capability admission;
   sürümlü immutable role policy ve preference-sensitive adapter paylaşımı;
   her rol için tamamlanmış gerçek receipt replay kanıtı. Analysis/on ve
   Critic/on canlı kapsamı bu tur doğrulanmadı. Thinking kutuları açılmadı.

Önerilen sonraki üretim adımı yeni denemelerle sonucu zorlamak veya Markdown
temizlemek değil, Responses varsayılanını korumak ve resmî Gemma per-request
reasoning + structured output desteğini sağlayan transport sözleşmesini
beklemek/kanıtlamaktır. Ayrı bir Native araştırması istenirse bu format
başarısızlığı korunarak yeni açık bütçeyle tasarlanmalıdır; otomatik repair
veya mevcut şemayı gevşetme çözüm değildir. Böyle bir tasarım/değerlendirme
görevi için GPT-6.1 Sol / High uygundur; bu tur başlatılmadı.

Koruma hash sonuçları manifesttedir. Eski run/receipt/kanıtlar, turnuva,
0.4.0, OAuth, VM'ler, Procmon ve LM Studio ayarları değişmedi. Son salt okunur
katalog/artifact kontrolünde Gemma profile/config ve sunucu aynı kaldı.
