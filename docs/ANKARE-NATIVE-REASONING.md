# AnkaRe — Gemma Native API off/on deneysel kabulü

2026-11-19; `feat/local-orchestration-core`, HEAD `4a328ed`.
Commit/push yok. Önceki çalışma ağacı ve kanıtlar korundu.
Kanıt kökü: `work/ankare-native-reasoning-20261119/`.
İndeks: `ANKARE-NATIVE-REASONING-EVIDENCE.json`.

## Sonuç

Kurulu **LM Studio 0.4.28+2 / gemma4-12b** üzerinde Native
`POST /api/v1/chat` ile açık `reasoning=off` ve `reasoning=on` kabul edildi.
İki yanıtta da tek message'ın tamamı JSON olarak tam AnkaRe authoritative
schema, TaskContract, evidence referansı ve action admission kontrolünden geçti.

| Koşu | Parametre/terminal | Ayrı reasoning çıktısı | JSON karar kabulü | Usage: input / output / total |
| --- | --- | --- | --- | --- |
| off | HTTP 200, chat.start → chat.end, doğru instance | 0 item, 0 karakter, 0 reasoning token | Geçti | 1079 / 132 / 1211 |
| on | HTTP 200, chat.start → chat.end, doğru instance | 1 item, 6825 karakter, 2259 reasoning token | Geçti | 1077 / 2438 / 3515 |

İsteklerin **tek farkı reasoning alanıdır**; aynı prompt, tam şema, kanıt
özetleri, hedef, model/instance/config ve sunucu kullanıldı. Bu, açık seçimin
gözlemlenebilir çıktıyı değiştirdiğine ilişkin yerel kanıttır. Gizli/iç reasoning
mekanizmasının eksiksiz ispatı veya diğer modellerin kabulü değildir. Provider
usage değerleri aynen saklanır; bağımsız tokenizer ölçümü yapılmadı. Reasoning
tokenları output'un alt kümesidir, tekrar total üzerine eklenmez.

Toplam **2 yerel inference**, **0 bulut**, **0 native analiz dispatch**,
**0 model load/unload**, **0 repair/retry/fallback**. Toplam bildirilen usage:
2156 input + 2570 output = 4726 token. Kabul başarısızlığı yaşanmadı; başka
inference gönderilmedi. GUI Thinking ve normal karma ajan transport'u açılmadı.

## #2592 ve API sözleşmesinin değerlendirilmesi

[Resmî hata takip deposundaki #2592](https://github.com/lmstudio-ai/lmstudio-bug-tracker/issues/2592)
bir kullanıcı raporudur; maintainer'ın sürüm garantisi veya yayımlanmış fix
belgesi değildir. Kaydı okuduğumuzda açıktı. Ana rapor farklı Gemma 4
26B/31B modellerini, Windows ortamını, OpenAI-compatible reasoning ile
structured output birleşimini ele alıyor. Sürüm satırı örnek/placeholder
biçiminde; bizim build ile kesin eşitlik çıkarılmadı. Native davranışın
anlatımı da alternatifli/kararsızdır. Bir yorum custom tool calling ile
Native reasoning arasındaki kısıtı bildiriyor; diğer yorum farklı Qwen/MLX
ortamından. Hiçbiri bizim Gemma 12B testimizin yerine kullanılmadı.

[Native chat resmî belgesi](https://lmstudio.ai/docs/developer/rest/chat)
istek reasoning alanını doğrudan off/on dahil seçeneklerle tanımlar. Responses
effort değerlerine eşleme gerekmez. Native API custom function tools veya
response_format JSON Schema sağlamaz; MCP integrations farklı bir özelliktir.
Bu deneyde **submit_decision yoktur**. `integrations=[]` gönderilir.

Native store varsayılanı true olduğundan açıkça **store=false** kullanılır.
Belgeye göre response_id yalnız store=true için döner; iki gerçek yanıtta da
response_id yoktu. Bu eksiklik uydurma ID ile doldurulmadı. Kalıcı izleme
AnkaRe RUN_ID, inference request hash'i, operation ID ve receipt ile yapılır.
İstek previous_response_id kullanmaz. Client stateless kullanımı ve offline
resume kanıtlandı; sunucunun disk retention uygulaması denetlenmedi.

[Streaming sözleşmesi](https://lmstudio.ai/docs/developer/rest/streaming-events)
`chat.start` içinde gerçek model_instance_id, `chat.end.result` içinde tam
output ve stats tanımlar. Bu gerçek terminal kullanıldı; Responses'ın
response.completed olayı Native API'ye yakıştırılmadı. `stats.input_tokens`,
`total_output_tokens`, `reasoning_output_tokens` mevcut ortak usage alanlarına
toplamı çift saymadan dönüştürülür. Raw stats ayrıca provenance'ta korunur.
Kullanılan üç kaynak sayfanın yerel kopyaları source-0/1/2.md içindedir.

## Uygulama ve izin sınırı

Yeni `app/rea_native_reasoning_experiment.py` yalnız açıkça oluşturulan
deneysel adapter/parser'dır. Mevcut Chat Completions, Responses, OAuth,
rol politikası/factory, UI ve inference routing kodları değiştirilmedi.

- Mevcut LocalModelAdapter kuyruğu ve complete sözleşmesi kullanılır.
- Tam şema prompt'a verilir; provider tarafında grammar enforcement olduğu
  iddia edilmez. Yalnız tek message'ın **bütün** içeriği JSON olarak okunur.
  Markdown, prose, birden fazla JSON, yinelenen anahtar ve NaN reddedilir.
  Reasoning içinden JSON çıkarılmaz; çıktı onarılmaz.
- Reasoning ve message ayrı output item/stream bloklarıdır. Delta ve terminal
  içerikleri karşılaştırılır. Tool_call, invalid_tool_call ve model_load
  olayları kabul edilmez. Native response'da custom function varmış gibi
  davranılmaz. Hiçbir model metni çalıştırılabilir koda dönüştürülmez.
- Yanlış instance, bozuk/eksik terminal, bozuk/eksik usage, çakışan stream,
  beklenmeyen store/history ve byte/timeout ihlalleri fail-closed durdurulur.
  Terminal alınmadan kaybolan istek unknown/unresolved kalır; tekrar yoktur.
- `rea.native-reasoning-experiment/1` kimliği transport, reasoning, capability
  hash, server version/artifact hash, model/instance ve bütçeleri sabitler.
  Eski `/1` ve `/2` kayıtları yeniden yorumlanmaz.
- Mevcut RunCoordinator, MeteredAdapter, TaskStore/EvidenceStore ve authority
  kullanılır. Authority yalnız routing.inference içerir. Başka scheduler,
  evidence store veya karar doğrulayıcı eklenmedi.

Yeni `tests/native_reasoning_live.py` iki izinli vakayı ayrı immutable run'larda
çalıştırır. Fresh case yeniden başlatılamaz. Off hata/unknown/karşıt reasoning
gözlemi verirse on çağrısı engellenir. Her run'ın model_calls üst sınırı 1,
output üst sınırı 4096, ortak deney üst sınırı 2'dir. On seçimi off başarısına
bağlıdır. Başarısız/unknown run otomatik resume ile yeniden gönderilmez.
Normal uygulama bu deneyi otomatik seçmez.

## Gerçek run ve receipt kanıtları

Önceki zararsız ELF ve doğrulanmış Ghidra/ELF-objdump özetleri tekrar
kullanıldı. Hedef SHA256:
`681540b144ed58855313cc40a328fd96e7611861f1f7abb53ef09f905bc4f76a`.
Önceki karma run `b5ff2e70363141f1bcb3e506be3a2c15`, Ghidra #47 ve bağımsız
validator #71 salt okunur hash/target kontrolünden geçti. Yeni depolardaki
#1/#2 source_evidence_excerpt kayıtları kaynak run/ref/hash bilgilerini taşır.
Yeni Ghidra/objdump çalıştırılmadı; bu testler yeni analiz veya program ispatı
olarak sunulmaz.

Her iki TaskContract: `transform(4)`, zorunlu Ghidra, alternatif yok.
İki gerçek karar da actions=[], assessment=sufficient, beklenen dönüş=19,
ABI=sysv_amd64_int32_1arg, evidence_refs=[1,2], missing_requirements=[] döndürdü.
Sonlu sağlanan kanıt kabulü ile genel amaç ayrıldı: **goal_verified=false**.

- **off RUN_ID:** `d7d70c6d3f3c49a1a60cec36972dfc35`.
  Inference request:
  `7fbdb06087c3e40333f013d5be44df861441ce277bc04865bff8bf599d8fd9fa`.
- **on RUN_ID:** `fb2d641b1835415a9eb7692ff8302072`.
  Inference request:
  `985895254dd1cadd1b57ef55ecc342225c010510770fe65cd916f36aebd92526`.

İki ayrı SQLite depoda da metered receipt #7, operation receipt #8, sonuç #9.
Her birinde tek routing-call task, attempt=1, state=completed. Sunucu ayrı
HTTP request ID döndürmedi; null saklandı. Gerçek model_instance_id iki
terminalde de gemma4-12b. Ağırlık dosyasının digest'i doğrulanmış sayılmadı.
Model calls rezervasyonu run başına 1, ihtiyatlı token rezervasyonu 20480'dir;
rezervasyon, yukarıdaki gerçek bildirilen usage ile aynı şey değildir.

## Resume ve modelsiz regresyon

Her run iki ayrı süreçte completed resume edildi: toplam **4 resume**.
Strace her resume'da **0 connect** gösterdi; yeni katalog GET, model POST,
başka HTTP veya inference yoktur. Her case'in first/resume-1/resume-2 sonuçları
ve snapshot'ları eşit. Evidence=9, task=1, attempt=1, checkpoint=2, import=0;
kanıt/receipt hash'leri ve bütçe tüketimi değişmedi. Beklenen acquisition/
fencing audit history analizin tekrarı sayılmaz. İki DB integrity_check=ok,
foreign_key_check boştur. Ayrıntılar live-proof.json içindedir.

Başlangıç Responses + capability suite'leri: **52 passed**.
Yeni `tests/test_native_reasoning.py`: **28 passed**.
Son sabit-source tam modelsiz Linux/offscreen regresyon: **79 suite,
1252 test; 1250 passed, 0 failed, 2 skipped**. Skip'ler önceki blocked Codex
native-probe opt-in testleridir. 317 app/test kaynak hash'i aynı kaldı.

Yeni testler: serialization/no-tools/store=false; reasoning/transport/profile
pin; whole JSON/no repair; yanlış fonksiyon/girdi/sayı/engine/ref reddi;
instance/terminal/usage/stream sınırları; timeout, disconnect, 4xx/5xx ayrımı;
çağrı bütçesi; ilk vaka başarısızken ikinciyi engelleme; receipt ve resume.
In-flight/receipt sonrası SIGKILL yalnız fixture worker ve scripted HTTP ile
test edildi. Bu tur gerçek inference SIGKILL yapılmadı. GUI/KDE veya Windows
canlı testi bu kapsamda yoktur.

## Mimari karar ve sonraki üretim adımı

| Seçenek | Kanıtlanan özellik | Sınır / karar |
| --- | --- | --- |
| Mevcut Responses, provider default | Önceki gerçek tek submit_decision + tam yerel kabul, tekrarsız resume | Korunur; Gemma açık off/on eşlemesi hâlâ blocked |
| Native off/on, whole JSON message | Bu makinede iki açık parametre, ölçülebilir reasoning farkı, iki geçerli karar ve dört resume | Provider schema/function garantisi yok; normal rol transport'u ve GUI seçimi bu tur blocked, deneysel kalır |
| Gelecekte resmî Responses per-request Gemma kontrolü | Henüz bu görevde doğrulanmış destek yok | Model/sürüm/transport sözleşmesi ve ayrı gerçek schema+reasoning kabulü gerekir |

Native açık kontrol için teknik gözlem olumlu, fakat iki kolay karar tüm
Planner/Analysis/Critic şemalarında üretim güvenilirliği kanıtı değildir.
Mevcut karar yolunu buna sessizce geçirmek doğru olmaz. Kısa vadede Responses
varsayılanını koruyup bu native kabulü yalnız model/sürüm/config'e bağlı
deneysel kanıt olarak tutmak en dar güvenli adımdır.

Üretime geçiş istenirse sonraki ayrı görev: mevcut capability/rol politikasında
transport'a bağlı kabul referansı/admission tasarlamak; role özgü şemalar ve
bozuk çıktı/unknown/receipt senaryolarıyla dar bir format güvenilirliği kabulü
yapmak. Onay olmadan yeni canlı çağrı yapılmaz. Schema prompt'u provider
garantisi olarak etiketlenmez; bilinmeyen yeni model/sürüm fail-closed kalır.
Reasoning tercihi çağrı/token bütçesinden ayrı pin'lenir. İdeal uzun vadeli
yol, resmî Responses desteği geldiğinde aynı kontrollerle onu kabul etmektir.
Önerilen geliştirme zorluğu orta-yüksek; **GPT-6.1 Sol / High**, çünkü çalışma
mevcut policy/adapter/admission ve immutable resume sınırlarına dokunur.
Bu üretim bağlantısı bu tur uygulanmadı.

Koruma: 474 önceki workspace dosyası, önceki Responses kabulünün 282 artefaktı,
26 GUI, 10 capability, 153 eski karma ve 2310 tarihsel kayıt hash'leri aynı.
Son salt okunur GET ve kurulu artifact kontrolünde Gemma profile/config/
quantization/capability ve LM Studio sunucusu değişmedi. Turnuva, kurulu 0.4.0,
OAuth, VM'ler, Procmon ve LM Studio ayarları üzerinde değişiklik yoktur.
