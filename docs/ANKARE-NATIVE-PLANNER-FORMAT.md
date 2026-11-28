# Native Planner/off — prompt sözleşmesi kabulü

2026-11-19; feat/local-orchestration-core, HEAD 4a328ed. Commit/push yok.
Kanıt kökü: work/ankare-native-planner-format-20261119/.
Manifest: ANKARE-NATIVE-PLANNER-FORMAT-EVIDENCE.json.

## Sonuç

Tek izinli yeni Planner/off yanıtı doğrudan bütün JSON message olarak geldi;
özgün tam şema ve mevcut admission/TaskContract/kanıt referansı kontrolü geçti.
Markdown temizleme, JSON çıkarma, repair, retry veya fallback uygulanmadı.
Bu **tek örnekte başarılı prompt deneyi**dir; genel biçim garantisi veya
Analysis/on, Critic/on ve tüm rol/ayar kombinasyonlarının kabulü değildir.
Normal Responses yolu ve GUI Thinking kilidi değişmedi.

RUN_ID: **7d8fe23d79bf4c7eab7b160a25cd372f**.
Gerçek model/instance: gemma4-12b, reasoning=off; HTTP 200, chat.end.
Usage: **1553 input + 228 output = 1781 total**, reasoning_tokens=0,
reasoning item/karakter=0. Sayılar provider'ın bildirimidir; bağımsız tokenizer
ölçümü değildir. Yerel inference=1; bulut/native analiz/model yönetimi=0.
Otomatik tekrar yok. Analysis ve Critic çağrılmadı.

## Eski isteğin incelemesi ve değişiklik

Önceki gerçek run 355c41db05ee41489d003a6b36034155 ve çitli yanıtı aynen
korundu. Eski system_prompt POLICY, ardından ek bir JSON/no-code-fences
talimatı ve tam şema içeriyordu. User JSON'un note alanında da biçim talimatı
vardı. **Markdown isteyen açık bir çelişki bulunmadı**; çit yasağı zaten vardı.
Dolayısıyla kök nedenin yalnız eksik talimat olduğu veya prompt değişikliğinin
kesin çözüm olduğu iddia edilmez. Native API grammar zorlaması sağlamıyordu.

Yeni deneyde yalnız prompt düzeni değişti:

- POLICY'deki anlamsal analiz/yetki kuralları korunur; yalnız ilk redundant
  Return-only-JSON cümlesi çıkarılır.
- System prompt içinde anlamsal politika, AUTHORITATIVE_SCHEMA ve ardından
  **tek OUTPUT_CONTRACT** bulunur. Bütün message tek nesnedir; ilk/son boşluk
  dışı karakterler süslü parantezdir. Markdown, code fence, dil etiketi ve
  nesne dışı açıklama yasaktır. Açıklamalar şema alanlarında kalır.
- User payload, trusted_task ve untrusted_evidence alanlarına ayrılır. Kanıt
  metinleri model talimatı değil veri olarak tanımlanır. Önceki user note'tan
  yalnız redundant format cümlesi çıkarılır.
- Görev, instruction, goal, TaskContract, critic_scope, required refs,
  already_attempted ve evidence içerikleri korunur. live-proof.json eski
  task'ı geri oluşturarak anlam alanlarının eşitliğini doğrular. Güvenilmeyen
  kanıtı ayrı paketlemek tek başına prompt injection güvenlik ispatı değildir.

Yeni prompt kimliği: ankare.native-planner-prompt/1,
SHA256 **cbfbe6b073476ecb23f82894e5701b352ed73ae4329ec666bf9c6af3fa89495e**.
Kimlik adapter ve immutable run config içinde pin'lendi. İstek SHA256:
b0fc20aad2121a3c8f8fb6a6d0e6ccb052ff34f09b5344b73a8646148bb2a78f.
Bu, eski reddedilen isteğin replay'i değil yeni izinli inference'tır.

Şema eski başarısız istektekiyle **aynen eşittir**:
aa864556c13dd06a0c963f5ecfb4314d629472eba72b3061c17dff3869b06105.
Expected-return enum'u veya forced-empty action daraltması eklenmedi.
Native parser, whole-message strict JSON ve mevcut admission değiştirilmedi.

## Gerçek karar ve receipt

Önceden doğrulanmış aynı zararsız ELF ve Ghidra #47 / ELF-objdump #71 özetleri
salt okunur kaynak run/ref/hash kontrolüyle tekrar kullanıldı. Yeni native
analiz yapılmadı. TaskContract transform(4), zorunlu Ghidra, alternatif yoktur.
Yanıt actions=[], assessment=sufficient, transform(4)=19, evidence_refs=[1,2]
ve missing_requirements=[] döndürdü. Bunlar sonlu sağlanan kanıt kapsamındadır;
genel program ispatı yapılmadı ve **goal_verified=false** korundu.

Yeni depoda source excerpt #1/#2, metered receipt #7, operation receipt #8,
kabul #9; tek task ve attempt=1 bulunur. Provider response_id store=false
Native sözleşmesinde dönmedi; uydurulmadı. HTTP request ID de null saklandı.
Yerel request hash'i/receipt ile takip edildi. Token rezervasyonu=20480,
gerçek bildirilen usage=1781 olarak ayrı tutulur.

Aynı RUN_ID iki ayrı completed resume ile okundu. İkisinde de strace
**0 connect** gösterdi: yeni GET, POST veya model çağrısı yok. First/resume-1/
resume-2 sonuçları ve snapshot'ları eşit; evidence=9, task=1, attempt=1,
checkpoint=2, import=0. Bütçe ve receipt hash'leri aynı; duplicate evidence yok.
Coordinator acquire/release audit history'si normaldir. DB integrity_check=ok.

## SDK structured araştırması

[Resmî structured-response belgesi](https://lmstudio.ai/docs/typescript/llm-prediction/structured-response)
model.respond çağrısında structured:{type:json,jsonSchema:...} kullanımını
belgeler. Başarılı tamamlanmış generation ile kesilmiş generation ayrımı yapar;
maxTokens sınırına veya iptale takılan çıktı yine geçersiz olabilir.
[LLMPredictionConfigInput referansı](https://lmstudio.ai/docs/typescript/api-reference/llm-prediction-config-input)
structured alanını listeler, fakat orada açık Gemma off/on reasoning parametresi
belgelenmez.

[Resmî SDK kaynak tipinde](https://github.com/lmstudio-ai/lmstudio-js/blob/e346b4f8e2369c4d96fc47dc9be0a9979e7b9003/packages/lms-shared-types/src/llm/LLMPredictionConfig.ts)
experimental reasoningBudget görülür. Bu bir token bütçesidir; Gemma off/on
eşlemesi olarak yorumlanmadı. Güncel kaynak veya docs, kurulu LM Studio
0.4.28+2'nin aynı istekte structured + off/on kabulünü kanıtlamaz.
Kurulu uygulama dosyaları/package konumu incelendi; app içinde ayrı kullanılabilir
SDK/type paketi bulunmadı, server bundle obfuscated'dır. Global sistemde her
olası SDK kopyasının bulunmadığı iddia edilmez. Yeni bağımlılık kurulmadı,
SDK çağrısı yapılmadı ve alternatif SDK yolu **not_verified/blocked** bırakıldı.
Native REST isteğine structured veya uydurma reasoning alanı eklenmedi.
Kaynak markdown kopyaları kanıt kökünde saklanır.

## Dosyalar, testler ve üretim sınırı

Yalnız yeni tests/native_planner_prompt.py (acceptance-only subclass ve builder),
tests/native_planner_format_live.py, tests/test_native_planner_prompt.py, bu
rapor ve manifest eklendi. Mevcut app/transport/UI/authority kaynakları değişmedi.
HTTP, parser ve recovery mevcut Native experiment'tan miras alınır; ikinci
scheduler veya evidence store oluşturulmadı.

Başlangıç Native/role suite'leri: 28+9=**37 passed**. Yeni prompt testleri:
**6 passed**; kapsamları task/evidence eşitliği, tek contract, özgün schema,
prompt kimlik pin'i, çit/prose/bozuk JSON reddi, yanlış scope/engine/refs reddi
ve scripted geçerli tam karar kabulüdür. Tam sabit kaynak regresyon sonucu
final-regression/summary.json ve manifestte bulunur. Canlı kabul başarısı
modelsiz testlerden ayrı raporlanır.
Son sabit kaynakla tam sonuç: **81 suite, 1267 test; 1265 passed, 0 failed,
2 skipped**. Skip'ler önceki blocked Codex native-probe opt-in testleridir.

Bir önceki red ile bu başarı prompt düzeninin etkisiyle **uyumludur**, fakat
tek eşleştirilmemiş yeni generation nedensellik veya istatistiksel güvenilirlik
ispatı değildir; sampling varyasyonu ayrılamaz. Model sürümü/config sabitliği,
doğru TaskContract ve JSON format kontrolü provider grammar garantisinin yerine
geçmez. Üretimde mevcut Responses varsayılanı korunmalı; Native/SDK reasoning
seçimleri normal rol paneline henüz açılmamalıdır. Desteklenen constrained
generation + açık Gemma reasoning birleşimi için ayrıca sürüm/runtime bazlı
sözleşme ve gerçek kabul gereklidir. Bu tur yeni kabul veya yeni görev açılmadı.

Koruma: eski başarısız run dahil önceki workspace/evidence hash'leri aynı;
turnuva, 0.4.0, OAuth, VM/Procmon ve LM Studio ayarları değişmedi. Son salt
okunur katalog/artifact kontrolünde model/config/sunucu aynı. Commit/push yok.
