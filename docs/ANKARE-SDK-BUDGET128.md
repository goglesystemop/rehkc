# AnkaRe — SDK reasoning bütçesi 128 sınır kabulü

2026-11-20, feat/local-orchestration-core, HEAD 4a328ed. Commit/push yok.
Kanıt kökü: work/ankare-sdk-budget128-20261120/.
Manifest: ANKARE-SDK-BUDGET128-EVIDENCE.json.

## Nihai karar

**128 bütçesinin konfigürasyonda kabulü ve son geçerli karar doğrulandı.
Reasoning'in bütçe dolduğu için zorunlu kesildiği doğrulanmadı: not_verified.**

Tek gerçek Analysis/on çağrısı yapıldı. SDK yaklaşık 127 reasoning tokenı,
bir reasoning kapanış işareti ve şemaya uygun final JSON bildirdi. Etkili
prediction config'te 128 var. Bunlar bütçe davranışıyla tutarlı gözlemlerdir;
modelin kendiliğinden bitirmesini dışlayan nedensel kanıt değildir.

## Ön koşullar ve doğrudan sinyal araştırması

Önceki a588813acd674922980eb6db3327335b kabulüyle aynı SDK 2.0.0,
LM Studio 0.4.28+2, gemma4-12b / Q4_K_M ve yüklü context 47360 doğrulandı.
SDK listLoaded() tarafından dönen belirli LLM nesnesi kullanıldı; instance
reference agFGmxC9sHuhK5OQQcdMa63k. Önceki SDK inventory ile yeni preflight
inventory tam eşit; son inventory de eşittir. Model yüklenmedi/boşaltılmadı.
Çalışan llama-server executable ve mapped library gözlemi Vulkan AVX2
llama.cpp backend 2.79.0'ı doğruladı.

Kurulu SDK'nın stats/protocol şeması ayrı budget-exhaustion nedeni veya olayı
sunmuyor. stopReason tüm generation içindir. reasoningEndTag fragment'i
kapanışı gösterir, kapanış nedenini göstermez. Yeni koşuda görülen internal
synthetic end marker, önceki 1024 koşusunda doğal bitişte görülen marker ile
aynıdır; yeni veya farklı bir zorunlu-kesme işareti olarak yorumlanmadı.

Backend binary'sinde reasoning budget sampler/force sembolleri ve bütçe/end-tag
sözleşmesi mevcut; bunlar statik uygulama kanıtıdır, bu istekte ilgili yolun
çalıştığının kanıtı değildir. stdout/stderr yönetilen socket'lere bağlıydı;
bu socket'ler tüketilmedi, sürece debugger/probe bağlanılmadı. Mevcut server
logunun çağrı aralığında eklenen 3826 byte'ı salt okunur incelendi; request'e
bağlanabilir bir cap-exhaustion kaydı bulunmadı. Log ayarları değiştirilmedi.

Reasoning Budget Message, önceki load config'teki boş metin olarak kaldı.
Bu alan reasoning token sınırı değildir; template/load ayarı değiştirilmedi.

Başlangıçta sistem diski doldu ve sandbox iki komutu başlatamadı. Bu sırada
inference yoktu. Kullanıcı bilgilendirildi; dosya silinmedi. Tekrar ölçümde
22 GiB alan görüldükten sonra testler devam etti. Canlı çağrı öncesi kalıcı
diskte en az 1 GiB boş alan şartı ayrıca kontrol edildi.

## Dar kaynak değişiklikleri

- app/rea_sdk_reasoning_experiment.py: deneysel bütçe, yalnız açık 128/1024
  seçenekleriyle immutable config'e bağlandı. Eksik yeni alan eski 1024
  davranışını korur. Gönderilen ve terminaldeki bütçe aynı değerle doğrulanır.
  Yeni budget_observation raporu yaklaşık sayı/end marker/stopReason'dan
  nedensel zorunlu-kesme sonucu çıkartmaz.
- app/rea_sdk_bridge.cjs: aynı sabit respond köprüsü açık 128 seçimini de
  doğrular. Diğer seçenekler değişemez; .model(), .act(), araç veya model
  yönetimi eklenmedi.
- tests/sdk_combined_live.py: mevcut tek çağrı/replay sürücüsü açık 128 koşusunu
  da kabul eder; aynı RunCoordinator, MeteredAdapter ve routing.inference.v2.
- tests/test_sdk_budget.py: 14 yeni modelsiz test.

Normal factory, Responses varsayılanı, GUI, authority, authoritative şema,
admission, usage ölçüm sözleşmesi ve /2 receipt kodu bu tur değiştirilmedi.
Eski run/receipt kimlikleri, SQLite satırları ve başarısız kayıtlar korunur.
Eski source/config pin'leri gevşetilmedi; orijinal değişen kaynaklar ayrıca
kanıt kökündeki original-sources/ altında arşivlendi.

## Sabit istek karşılaştırması

Yeni RUN_ID: **cad72b1b35c941ba8b4a69b7ee9f3635**.
Inference request: ef60dbfb0dc2abd3a73e48e7bd1813d8efd2fbb22b88c601de4506c02eced2a9.

Önceki kabulün görev/prompt mesajları, tam schema, evidence excerpt'ları,
TaskContract ve SDK model/instance/config snapshot'ı aynıdır. İstemci prediction
seçenekleri ve gerçek terminal effective config karşılaştırmasında **yalnız
reasoning.budgetTokens 1024 → 128** değişti; terminal loadConfig tam eşittir.
Yeni run'ın kaynak/provenance kimlikleri doğal olarak yenidir.

Messages SHA256: 19c3e26e7e5af69eef3ff68857a5927bc23d9486b3adc8dbd1d28bd489295c89.
Tam schema SHA256: aa864556c13dd06a0c963f5ecfb4314d629472eba72b3061c17dff3869b06105.
TaskContract SHA256: f27efca5d5c65cc5b96aaf2fabafa2d50c7ece76c6b858c956cae44ee333ee55.
Hedef: 681540b144ed58855313cc40a328fd96e7611861f1f7abb53ef09f905bc4f76a.

## Gerçek sonuçlar

| Kabul ölçütü | Sonuç |
| --- | --- |
| Runtime 128'i aldı mı? | Evet; actual effective config checked=true,value=128 |
| Reasoning nasıl kapandı? | Bir synthetic reasoningEndTag, ardından final JSON |
| Neden kapandı? | SDK neden sunmuyor; zorunlu kesme ve doğal bitiş ayrıştırılamadı |
| Yaklaşık reasoning | 127; kesin tokenizer sayımı değildir |
| Kesin reasoning | Bilinmiyor, null; sıfır yapılmadı |
| Final JSON | Tek, doğrudan geçerli JSON; temizleme/repair yok |
| Tam schema/citation/TaskContract/admission | Geçti; transform(4)=19, refs=[1,2,3], claim refs=[1,2] |
| Karar | sufficient, actions=[]; genel goal_verified=false |
| Terminal | eosFound; tüm yanıtın bitişi, cap-exhaustion nedeni değil |
| /2 sonuç | decision_accepted, run completed |
| Inference/cloud/native analiz | 1 / 0 / 0 |
| Retry/repair/fallback/model yönetimi | Hepsi 0 |

| Usage ve rezervasyon | Değer |
| --- | ---: |
| Kesin provider input | 1754 |
| Kesin provider output, reasoning dahil | 354 |
| Kesin provider total | 2108 |
| SDK fragment reasoning tahmini | 127 |
| Muhafazakâr token rezervasyonu | 20480 |
| Model / attempt rezervasyonu | 1 / 1 |
| Süre rezervasyonu | 240000 ms |
| Provider totalTimeSec | 8.370158 |

Reasoning output toplamına tekrar eklenmedi. Bu sayılar performans turnuvasına
eklenmedi. Önceki Ghidra/ELF kanıtları kullanıldı; yeni araç dispatch'i veya
hedef yürütmesi yapılmadı. Karar kabulü bütün program ispatı değildir.

Evidence #1–#3 kaynaklar, #4 gönderim gözlemi, **#5 inference_terminal_v2**,
**#6 inference_outcome_v2**, **#7 operation_receipt**. Task=1, attempt=1,
checkpoint=4, import=0. Cap enforcement raporu başarılı kararın dışında,
not_verified olarak korunur.

## Modelsiz regresyon ve çevrimdışı replay

Önceki SDK baseline 31/31 geçti. Yeni 14/14 test; 128 civarında/altında/üstünde
yaklaşık sayının kanıt sayılmamasını, reasoning kapanışı ve final JSON'u,
final mesaj yokken negatif receipt'i, tüm generation cutoff'unun cap nedeni
sayılmamasını, kesilmiş terminal/missing usage unknown durumunu, uydurma
cap-cause alanının güvenilmemesini, immutable budget ve resume pin'ini,
gerçek SDK serializer'ının ağsız 128 isteğini doğrular. Bunlar fixture
testleridir; gerçek runtime'da forced-close kanıtı değildir.

Sabit Python+CJS kaynakla tam paket: **86 suite, 1352 test; 1350 passed,
0 failed, 2 skipped**. Skip'ler önceki blocked Codex native-probe testleri.
Canlı çağrı ve replay boyunca bu kaynaklar değişmedi.

İki ayrı süreçte completed receipt replay yapıldı. Her ikisinde strace
**0 connect**: model/catalogue/SDK bağlantısı ve yeni inference yok.
First/replay-1/replay-2 sonuçları ve bütün snapshot hash'leri eşit; yeni
token/model/süre rezervasyonu ve duplicate evidence yok. SQLite integrity=ok,
foreign_key_check boş. 1084 önceki dosyada yalnız üç izinli source değişikliği
var; tarihsel receipt/evidence/rapor dosyaları aynı kaldı.

## Teknik değerlendirme ve üretim sınırı

Bu runtime için **konfigürasyon kabulü + kısa reasoning + geçerli karar**
doğrulandı. **Bütçe zorlaması doğrulanmış değildir.** 127≈128 veya düşünce
metninin ani bitmesi tek başına ispat sayılamaz; yeni inference yapılmadı.

Üretim için internal port.createChannel sarmalayıcısı yerine kendi immutable
serializer/issued kaydı ve public .respond()/fragment/result sınırları
kullanılmalı. SDK sürümü ve schema/protocol uyumluluğu pin'lenmeli; gerçek
effective config erişiminin deprecated/raw niteliği ayrı ele alınmalıdır.
Bu, üretim entegrasyon önerisidir; bu tur uygulanmadı.

Zorunlu kesmeyi güvenilir ilan etmek için runtime'ın request'e bağlı,
belgelenmiş reasoning_end_cause/budget_exhausted telemetrisi gerekir. Mevcut
olmayan bir alan gönderilmemeli veya SDK'nın kaybettiği bir sinyal varsayılmamalı.
Ek yakın-sınır çağrılarını çoğaltmak bu kanıt eksikliğini çözmez. Daha büyük
output limiti, prompt talimatı veya template/Reasoning Budget Message değişimi
bu kontrollü karşılaştırmanın yerine geçmez. Responses varsayılanı ve GUI
Thinking kilidi korunmalıdır; normal rol zincirine bu tur bağlanmadı.

Turnuva, 0.4.0, OAuth, VM'ler ve Procmon'a dokunulmadı. LM Studio ayarları,
yüklü model/config, eski kanıtlar korunmuştur. Commit/push yapılmadı.
