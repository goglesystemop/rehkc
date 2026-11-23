# AnkaRe — Native /2 gerçek receipt kabulü

2026-11-20; feat/local-orchestration-core, HEAD 4a328ed. Commit/push yok.
Kanıt kökü: work/ankare-native-v2-live-20261120/.
İndeks: ANKARE-NATIVE-V2-LIVE-EVIDENCE.json.

## Gerçek sonuç

**Doğrulanmış terminal + geçersiz karar → negatif /2 receipt gerçek modelle
doğrulandı. Karar kabulü başarısızdır.** Sonuç önceden negatif olmaya zorlanmadı.

RUN_ID: **1db1e8b8255a4b439b991949cc5e1480**.
Tek rol: Analysis (analyst), mevcut gemma4-12b, Native reasoning=on.
Yerel inference=**1**, cloud/native analiz/model yönetimi/retry/repair/fallback=**0**.
max_output_tokens=**4096** değişmedi. Terminal ve model/instance doğrulandı:
HTTP 200, chat.start → chat.end, gemma4-12b.

Çıktıda ayrı reasoning ve message item'ları var. Message **Markdown json kod
çiti** içerdiğinden whole-message JSON parse başarısız oldu. Hata:
Expecting value: line 1 column 1 (char 0). Çit temizlenmedi; JSON çıkarılmadı;
schema veya TaskContract admission'ın geçtiği iddia edilmedi. İç metindeki
sufficient veya transform(4)=19 ifadesi başarılı karara dönüştürülmedi.

| Ölçüm | Değer |
| --- | ---: |
| Provider input | 1755 |
| Provider output (reasoning dahil) | 1276 |
| Provider reasoning alt kümesi | 1052 |
| Total = input + output | 3031 |
| Muhafazakâr token rezervasyonu | 20480 |
| Model calls / attempt rezervasyonu | 1 / 1 |
| Coordinator pencere rezervasyonu | 240000 ms |

Provider stats hem terminal tanığında hem negatif receipt'te kalıcıdır;
usage_summary tek request üzerinden **bir kez** toplar. Reasoning, 1276'nın
üzerine tekrar eklenmedi. Bu sayılar provider bildirimidir, bağımsız tokenizer
ölçümü değildir. Bu gerçek çağrı çıktı sınırına **ulaşmadı**; tarihsel 4096-token
reasoning-starvation vakasıyla karıştırılmamalıdır. Buradaki red biçim ihlalidir.

## Deneysel bağlantı ve immutable kimlik

Yalnız yeni tests/native_v2_live.py ve tests/test_native_v2_live.py eklendi.
App adapterleri, normal worker/factory, Responses yolu ve GUI değiştirilmedi.
Yeni koşu Native receipt_version=2, register_routing_operations(...,
receipt_version=2) ve yalnız routing.inference.v2 yetkisi kullanır.
RunCoordinator, MeteredAdapter, TaskStore ve EvidenceStore mevcut olanlardır.

Gerçek Analysis talimatı ve tam decision_schema() korunur. OUTPUT_CONTRACT ve
güvenilmeyen kanıt ayrımı önceki Phase4 prompt'undan aynen alınır. Model/instance,
config, transport, capability, prompt/schema/messages hash'leri immutable run
config içindedir. Admission identity: analyst rolü, TaskContract hash'i,
required refs, allowed_actions=None, tam şema hash'i ve kullanılan mevcut
accept validator kaynak dosyasının SHA256'sı. I/O'suz callback mevcut citation,
validate_decision ve TaskContract kontrollerini çağırır. Bunların çalışması
modelsiz pozitif/negatif admission testleriyle doğrulandı; gerçek çitli yanıtta
JSON parse engeli nedeniyle callback'e ulaşılmadı.

Şema SHA256:
aa864556c13dd06a0c963f5ecfb4314d629472eba72b3061c17dff3869b06105.
Capability SHA256:
6cfa3034ad2fcfad84dacddb91dc4f7a22ca6ce79b21fb535fa4ca19bc4c3b33.
Prompt protokolü: ankare.native-phase4-prompt/1,
353b5b8cada082b9d1d3a9a3be8631a88b5f1c643f6ebceace94d8e99117b1d2.
Model Q4_K_M, loaded context 47360, istemci bağlam bütçesi 16384;
LM Studio 0.4.28+2. Son ayrı salt okunur GET ve artifact kontrolü aynı değerleri
doğruladı. Hiçbir model yüklenmedi/boşaltılmadı veya ayarı değiştirilmedi.

Kaynaklar önceki Ghidra/ELF doğrulaması ve gerçek kabul edilmiş Planner
receipt'idir. Hash/target/run/ref kontrolü salt okunur yapıldı. Hedef SHA256:
681540b144ed58855313cc40a328fd96e7611861f1f7abb53ef09f905bc4f76a.
TaskContract transform(4), required_engine=ghidra, alternatif yoktur. Araç
dispatch yetkisi verilmedi ve yeni Ghidra/objdump/ELF çalıştırılmadı.

## Kalıcı negatif sonuç

Evidence #1–#3 kaynak özetleri; #4–#6 provider event'leri; **#7 doğrulanmış
inference_terminal_v2**, **#8 inference_outcome_v2**, **#9 operation_receipt**.
Outcome status=terminal_rejected, ok=false, decision_accepted=false;
genel run state=**failed**, goal_verified=false. Operation task completed
yalnız muhasebenin kapandığını gösterir; başarılı analiz veya yeterli karar
anlamına gelmez. Task sayısı=1, attempt=1, receipt=9, checkpoint=4, import=0.

Task / inference request kimliği:
routing-v2/b4761d3cddcf9021fab76132ca5e65766a10fd9a9c2312ea5eb9106b5c85d235.
Provider request SHA256:
2df51130391d30755bc430b59857c3387596088e3f2d577239d4eb26e12f8635.
Wire body aynı hedef/kanıt/ayarlar korunduğundan eski Phase4 isteğiyle aynı
hash'e sahiptir; bu **yeni run, yeni /2 ledger request'i ve yeni inference**tır.
Eski RUN_ID tekrar çalıştırılmadı veya migrate edilmedi. Native store=false
yanıtı response ID sağlamadı; HTTP request ID de yoktu, ikisi uydurulmadı.

## İki çevrimdışı negatif receipt replay

Aynı RUN_ID iki ayrı süreçte yeniden açıldı. Her replay:

- Strace **0 connect**: model POST, katalog GET veya başka HTTP yok.
- Aynı negatif receipt ve usage'ı okudu; yeni admission/model çalıştırmadı.
- Model/token/attempt/active_ms rezervasyonları ve bütün snapshot hash'leri aynı.
- Evidence=9, task=1, attempt=1, checkpoint=4 korundu; duplicate evidence yok.
- Sonuç failed / terminal_rejected kaldı.

First/replay-1/replay-2 belgeleri eşit. Bunlar **başarısız kararın negatif receipt
replay'leri**dir; gerçek completed-resume veya başarılı karar testi değildir.
SQLite integrity_check=ok, foreign_key_check boştur.

Unknown olsaydı sürücü hiçbir yeni coordinator penceresi/inference başlatmadan
salt okunur unknown tanısını tekrar okuyacaktı. Native not_sent de ayrı outcome
olarak korunur. Bu alternatif yollar modelsiz fixture ile sınandı; bu tek
gerçek çağrının sonucu olarak sunulmaz.

## Modelsiz regresyon

Başlangıç /2 receipt suite: **24 passed**. Yeni sürücü entegrasyonu:
**7 passed**; pozitif terminal, negatif terminal, yanlış girdinin admission
reddi, unknown, not_sent, pin değişiminin HTTP öncesi reddi ve ikinci fresh
çağrının engellenmesi. Her fixture iki replay'de yeni HTTP/rezervasyon/evidence
olmadığını kontrol eder; gerçek terminal durumlarıyla karıştırılmaz.

Son sabit-source tam Linux/offscreen paket:
**84 suite, 1307 test; 1305 passed, 0 failed, 2 skipped**.
Skip'ler önceki blocked Codex native-probe opt-in testleridir. Gerçek model
karar reddi bu modelsiz başarı sayılarıyla gizlenmez. Kaynaklar koşu boyunca
değişmedi. Kanıtlar final-regression/summary.json, live-proof.json ve manifestte.

## Teknik değerlendirme ve sonraki ayrı çalışma

Negatif terminal / usage muhasebesi ile iki replay gerçek modelde doğrulandı.
Ancak Native JSON format güvenilirliği bu çağrıda yine başarısızdır. Önceki
Planner/off başarısı genel rol desteği sayılmaz. Mevcut Responses varsayılanı
ve GUI Thinking kilidi korunmalıdır.

Reasoning'in karar çıktısı bütçesini tüketmesini önlemek ayrı bir problemdir:

1. [Resmî Native API](https://lmstudio.ai/docs/developer/rest/chat) reasoning
   seçimi ve **ortak** max_output_tokens sınırını belgeler. Gemma katalogda yalnız
   off/on bildiriyor; low/medium/high destekleniyormuş gibi gönderilmemeli.
   On modunda final message için ayrı sert token rezervasyonu sağlayan bir
   Native REST alanı bu belgede bulunmadı. Cap'i büyütmek veya daha kısa düşün
   demek böyle bir garanti sağlamaz. Bu tur 4096 sınırı sabit kaldı.
2. Kısa ve kanıtı zaten yeterli işlerde açıkça yetkilendirilmiş **off** seçimi,
   desteklenen ve önceki deneyde gözlenmiş bir seçenektir. Bu görev on istediği
   için off'a geçilmedi. Gelecekte açık rol politikası kararı olabilir;
   otomatik fallback veya global model ayarı değişimi olmamalıdır.
3. [Resmî SDK kaynak tipindeki experimental reasoningBudget](https://github.com/lmstudio-ai/lmstudio-js/blob/e346b4f8e2369c4d96fc47dc9be0a9979e7b9003/packages/lms-shared-types/src/llm/LLMPredictionConfig.ts)
   structured chat prediction'da reasoning bölümünü toplam maxTokens'tan ayrı
   sınırlamayı amaçlar; kullanılabilir reasoning delimiter'ları olan runtime/chat
   template gerektirir, raw model.complete() için geçerli değildir. Bu özellik
   kurulu LM Studio/Gemma ikilisinde doğrulanmış sayılmaz. Sonraki araştırmada
   önce kurulu runtime ve SDK sürüm sözleşmesi salt okunur doğrulanmalı; uygunsa
   ayrı izinli dar kabulde final output payı ve tam şema birlikte sınanmalıdır.
   reasoningBudget bir Native REST parametresi gibi uydurulup gönderilmemeli.
   [SDK API referansı](https://lmstudio.ai/docs/typescript/api-reference/llm-prediction-config-input)
   bu kombinasyonu kurulu sürüm için kanıtlamaz. Yeni bağımlılık kurulmadı.

Önerilen ayrı çalışmanın zorluğu orta-yüksek; **GPT-6.1 Sol / High** uygundur.
Öncelik, desteklenmiş bir ayrı reasoning bütçesi sözleşmesi bulmaktır. Yoksa
Native/on için sert final-token garantisi vaat edilmemelidir. Bu çağrının
format hatası ayrıca çözülmeden bütçe kontrolü tek başına üretim engelini kaldırmaz.
Bu tur hiçbir sonraki deney veya yeni inference başlatılmadı.

Koruma: 497 önceki workspace dosyası, /2 geliştirme kanıtlarının 257 artefaktı,
tarihsel Analysis/on'un 107, Planner'ın 112, Responses'ın 282, GUI'nin 26
artefaktı ve 2310 tarihsel kayıt hash'i aynı. Turnuva, 0.4.0, OAuth, VM/Procmon,
LM Studio ayarları ve model/context üzerinde değişiklik yoktur. App kodu
değişmedi; yalnız yeni deney sürücüsü/testi/rapor/manifest eklendi.
