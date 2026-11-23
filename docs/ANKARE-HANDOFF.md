# Analysis handoff, causal citation ve sayısal karar kabulü

Tarih: 20 Kasım 2026. Dal: `feat/local-orchestration-core`.
HEAD: `4a328ed3abd1a49fd5c03f324f2c56db99127048`; commit/push yapılmadı.
Bu belge yalnız bu paketin değişikliklerini anlatır; önceden kirli çalışma ağacı korundu.

**Sonuç: görev devri, gerçek refutation ve completed replay doğrulandı;
sayısal TaskContract tamamlanmadı.** Yeni koşu dört ajan aşamasını gerçekten
çalıştırdı. Analysis'in üç yanlış typed claim'i bağımsız binary doğrulayıcıyla
reddedildi. Review doğru değerleri serbest metinde gördü fakat yeni typed claim
üretmedi. Critic `sufficient` dediği hâlde yeni bir yanlış sayı yazdı.
Kalıcı sonuç `workflow_completed=true`, `status=partial`,
`finite_task_contract.satisfied=false`, `goal_verified=false` olarak korundu.

Kanıt manifesti: [ANKARE-HANDOFF-EVIDENCE.json](ANKARE-HANDOFF-EVIDENCE.json).
Ham kayıt kökü:
`work/ankare-handoff-20261120/live-final` (repo ile aynı üst dizinde).
Önceki `ANKARE-MULTISTAGE.md` ve manifesti değiştirilmedi.

## Uygulanan dar değişiklikler

| Dosya | Bu paketteki değişiklik |
|---|---|
| `app/rea_multistage.py` | Yeni opt-in `interprocedural-handoff/2`, sürümlü prompt kimliği, kaynak hash'li immutable faz devri, Ghidra pseudocode fonksiyon dizini ve kayıpsız receipt projeksiyonu. `/1` politika ve projeksiyonu korundu. |
| `app/rea_llm_orchestration.py` | Mevcut karar/context/checkpoint yoluna yeni projeksiyon ve handoff bağlandı; frozen input geri yüklenirken doğrulanıyor. Yeni yol claim citation whitelist'ini mevcut doğrulayıcıya verir. |
| `app/rea_decision_repair.py` | Mevcut `validate_decision` içine opsiyonel analitik claim-ref sınırlaması. Legacy çağrılarda davranış aynı. Causal-only claim kaynağı reddedilir. |
| `app/rea_context.py` | Yeni projeksiyonun JSON nesne gösteriminde gerçek serialized excerpt byte uzunluğu ve `representation=json-object/1`. Retrieval sırası/lifecycle politikası değişmedi. |
| `tests/multistage_live.py` | Açık `--handoff-v2` hazırlığı, bütün ilgili app/tests/fixture kaynaklarının pin'i, 16384 client context kontrolü ve offline handoff doğrulaması. Model yükleme/ayar değişikliği yok. |
| `tests/test_multistage.py` | Eski varsayılan korunarak yeni handoff test kurulumu ve gerçek gözleme uygun fixture pseudocode desteği. |
| `tests/test_handoff.py` | 20 yeni modelsiz regresyon. |
| `tests/fixtures/handoff-*.json` | Eski ham request/response'un değişmemiş kopyaları ve açıkça fixture olarak etiketli Ghidra örnekleri. Gerçek prompt bu fixture'ları okumaz. |

Yeni scheduler, router, evidence store, receipt sistemi veya hesap yapan model
katmanı oluşturulmadı. Normal rol factory, role-policy, RunCoordinator,
MeteredAdapter, EvidenceStore ve independent verifier kullanılıyor. Yeni
projeksiyon receipt `/2` anlamına gelmez; `/1`–`/3` inference sözleşmeleri değişmedi.

## Görev devri ve kaynak sunumu

Her yeni faz devri mevcut `coordinator.once()` ile kalıcı kaydedilir. Handoff
belgesi rol, target/contract hash'i, required refs ve kaynak evidence hash'lerini
bağlar. Analysis'in gerçek girişinde:

- Causal handoff: Planner kararı **#6**, yalnız delegation/provenance.
- Analytical evidence: **#11, #17, #23, #29, #35, #41**; sırasıyla
  `normalize_units`, `base_charge`, `discount_charge`, `delivery_charge`,
  `loop_charge`, `quote_total`.
- Üst düzey zorunlu atıfların tamamı: `[11,17,23,29,35,41,6]`.
- Üç typed claim yalnız altı analitik kaynağı atıf yaptı; #6 claim'e eklenmedi.

Gerçek ID'ler kayıtlardan türetildi. Eski koşuyla numaraların aynı olması yeni
SQLite'ın aynı işlem sırasından kaynaklanır; kaydırılmış ID'lerle regresyon da
geçti. Model cevabına hiçbir ID eklenmedi.

Fonksiyon dizini #41 içindeki beş doğrudan çağrıyı ve `uVar1` değerinin #11'deki
normalizasyon sonucundan dört katkı fonksiyonuna taşınmasını gösterdi. Aggregate
return ifadesi `iVar5 + (iVar2 - iVar3) + iVar4` olarak kaynak bağlı taşındı.
Bu, sınırlı metinsel pseudocode gözlemidir; eksiksiz binary call graph veya genel
C data-flow ispatı değildir. Yorum/string içindeki sahte çağrılar atlanır;
tanınan değişkene ara yazma/adres kaçışı olduğunda producer bağı iptal edilir.
Tam pseudocode altı kaynakta aynen kaldı; kesilmedi. Kaynak kod/oracle model
girdisine konulmadı. Source/oracle yalnız ayrı holdout dizininde saklandı.

## Context ve receipt maliyeti

Yeni projeksiyon `data_excerpt` alanını ikinci kez JSON string olarak kodlamak
yerine doğrudan JSON nesnesi taşır. Pozitif routing receipt'teki karar kopyası
ancak seçili admitted `agent_decision`, model/usage/provenance eşitliği, causal
model request ve iki operation receipt bağlantısı doğrulanırsa `value_ref` ile
temsil edilir. Kaynak ID, kaynak SHA256, karar SHA256, alan yolu ve
`unverified_model_assertions` niteliği korunur. Failure/unknown, eksik/çelişkili
kaynak veya metadata eşitsizliğinde bütün eski gövde tutulur.

| Ölçüm | Sonuç |
|---|---:|
| Eski gerçek Analysis serialized input | 14.703 byte |
| Aynı eski seçim/prompt, yalnız yeni gösterimle salt okunur karşılaştırma | 12.923 byte |
| Yalnız gösterim farkıyla çıkarılan tekrar | 1.780 byte |
| Yeni gerçek Analysis, yeni prompt + tam handoff dâhil | **14.813 / 14.848 byte** |
| Yeni gerçek Planner / Review / Critic | 5.342 / 14.826 / 14.747 byte |

1.780 byte karşılaştırması yeni gönderilmiş bir istek değildir; yeni handoff
maliyeti o karşılaştırmada yoktur. Gerçek yeni Analysis eskiye göre 110 byte
daha büyüktür, çünkü yeni dizin/politika da taşınır. Retrieval boşalan alanı
mevcut kurallarla doldurur. Seçilen ID listeleri ve immutable manifest hash'leri
manifestin `stages` alanındadır. Zorunlu pseudocode/kanıtlar kırpılmadı.

Yeni Analysis'in seçtiği Planner receipt #4'ün JSON gövdesi 2.552'den
1.693 byte'a düştü; karar alanının tekrarı 859 byte azaldı. Metadata korundu ve
kaynak referansıyla yeniden kurulan gövdenin aslıyla tam eşitliği kontrol edildi.

İlk güçlendirilmiş modelsiz preflight'ta tam Review kararından sonraki Critic
zorunlu context'i sığmadı ve güvenli durdu. Bu başarısız kayıt korundu; o sırada
inference yapılmadı. Yalnız yeni opt-in politika metni kısaltıldı. Son sabit
kaynakla pozitif ve refuted-then-corrected fixture yolları dört aşamada da
14.848 byte altına sığdı (en yüksek 14.842). Geçerli output witness'ları
1024-token sınırı için muhafazakâr byte zarfına sığdı; bunun gerçek generation
uzunluğu veya doğruluğu garantisi olmadığı preflight'ta açıkça belirtildi.

## Yeni gerçek koşu

RUN_ID: **`02991e9389e8426c9cc852bc59317590`**.

Target SHA256:
`69053581fb5a514424c27162dcfb5556a747595453642e1a990edd8c122512b4`.
Aynı altı fonksiyonlu benchmark, aynı derleme bayrakları, yeni yol/SQLite ve
yeni immutable run/config/source pin'i kullanıldı.

Gerçek model: LM Studio **`gemma4-12b`**, instance aynı kimlikte,
quantization **Q4_K_M**. Mevcut loaded context **47360** değişmedi; AnkaRe client
context'i **16384**, output **1024** olarak sabitlendi. Mevcut transport
`/v1/chat/completions`, wire `reasoning_effort=none` korundu. Katalog `off/on`
bildirse de bu wire parametresinin Thinking'i gerçekten kapattığı bağımsız
doğrulanmadı; böyle bir sonuç çıkarılmadı. Model/runtime/capability kimliği
immutable role-policy içinde mevcut snapshot/hash ile bağlıdır.

| Rol | Evidence | Gerçek karar | Input / output / toplam token |
|---|---:|---|---:|
| Planner | #6 | `insufficient`, gerekli altı Ghidra gözlemini istedi | 970 / 399 / 1369 |
| Analysis | #49 | `sufficient`, üç yanlış typed claim | 4025 / 551 / 4576 |
| Analyst Review | #74 | `sufficient`, refutation'ları kabul etti; typed claim yok | 3868 / 312 / 4180 |
| Critic | #80 | `sufficient`, serbest metninde yeni yanlış 81 değeri | 3657 / 512 / 4169 |
| Toplam | | **4 gerçek inference** | **12520 / 1774 / 14294** |

Dört terminal `finish_reason=stop`; JSON/schema/TaskContract kapsamı ve citation
admission geçti. Bu yalnız kararın kabul edilmesidir, iddiaların doğru olması
değildir. Provider dört yanıtta reasoning usage'ını 0 bildirdi; output'a ikinci
kez eklenmedi ve Thinking enforcement kanıtı sayılmadı. Raw request/response
ID'leri, usage ve hash'leri manifestte saklandı.

Gerçek Ghidra dispatch: **6**. Gerçek bounded objdump decode: **6 benzersiz
fonksiyon**; sonraki üç claim değerlendirmesinde aynı decode receipt'leri
yeniden kullanıldı. Cloud, retry/repair/fallback/probe ve hedef ELF yürütmesi:
**0**. Bağımsız kontrol executable çalıştırmaz; byte/disassembly üzerinde
mevcut sınırlı SysV AMD64 int32 evaluator'ını kullanır.

| `quote_total` girdisi | Analysis typed değeri | Bağımsız gözlenen dönüş | Verdict |
|---:|---:|---:|---|
| -2 | 30 | **45** | **#67 refuted** |
| 6 | 54 | **93** | **#65 refuted** |
| 12 | 114 | **129** | **#63 refuted** |

Bu verdict'ler gerçek binary/decoder kimliği ve decode evidence
**#52,#54,#56,#58,#60,#62** ile bağlıdır. Review ve Critic'in frozen input'larında
üç verdict seçiliydi; her ikisi de #63,#65,#67'yi üst düzeyde atıf yaptı.

### Sayısal disiplinin gerçekten kalan sorunları

Analysis üç hypothesis kullandı ve typed sayılarıyla tutarlıydı; ancak istenen
normalize/base/discount/delivery/loop ara hesaplarını yazmadı. Yalnız
"sum of charges ... is calculated" açıklamaları vardı. Bu nedenle aritmetik
hatasının içeride tam hangi adımdan doğduğu kanıtlanamıyor. Pseudocode eksikliği,
çıktı token kesilmesi veya Ghidra hatası gösteren kanıt yok. Üç değer eski
reddedilmiş Analysis ile aynı yanlış değerlerdir.

Review, refutation'ları açıkça kabul edip hypotheses içinde **45,93,129** yazdı;
fakat talimata rağmen typed düzeltme claim'i üretmedi. Mevcut şema `claims`
alanını zorunlu kılmaz; boşluğu sessizce doldurulmadı. Yeni verified typed claim
olmadığından coverage üç fonksiyon/girdi proof'unu da eksik tuttu.

Critic #65'te 93'ü ve Review'in doğru değerini görmesine rağmen serbest metinde
`base_charge(6)=60` ve `quote_total(6)=81` yazdı. Gerçek Ghidra/binary katkısı
`30 + 7*6 = 72` olduğundan bu açıklama yanlıştır. Critic'in `sufficient` kararı
korundu; otomatik başarıya çevrilmedi. Review/Critic ayrıca istenen kısa açıklama
disiplinine uymadı (üç hypothesis; Critic uzun rationale). Tam şema bu çıktılara
izin verdiğinden bunlar format/schema reddi olarak yeniden etiketlenmedi.

Mevcut narrative audit **#82**, `unchecked_free_text`, `numeric_mentions=[]`,
`raw_text_verified=false` döndürdü. Sınırlı regex grameri `results in`/`For x`
tarzındaki bu anlatımı kapsamadı. Bu yeni gözlem audit'in kapsam sınırıdır;
"metin temiz/doğrulanmış" sonucu değildir. #69,#70,#76 da aynı sınırlı niteliktedir.
Deterministik evidence-only nihai açıklama yalnız **45,93,129** ve refuted model
değerlerini yayımladı; 81'i doğrulanmış sonuca taşımadı.

Dolayısıyla başarılı workflow ile başarılı sayısal görev ayrıdır. Üç doğru
bounded binary gözlemi mevcut olsa bile mevcut coverage sözleşmesi içinde
`verified` typed claim oluşmadı; `partial / goal_verified=false` korundu. Serbest
metinden claim üretmek veya verifier'ı gevşetmek uygulanmadı.

## Bütçe, kalıcılık ve tekrar yürütme

| Kaynak | Tavan | Kalıcı tüketim / gerçek gözlem |
|---|---:|---:|
| Model çağrısı | 4 | 4; her role 1 |
| Token reservation | 139264 | 139264 muhafazakâr reservation; gerçek provider toplamı 14294 |
| `active_ms` | 3600000 | 1800000 ayrılmış çalışma penceresi; gerçek elapsed olarak yorumlanmadı |
| Attempt | 64 | 23; her task yalnız 1 attempt, tamamı completed |
| Native / decode | 6 / 6 | 6 / 6 |
| Evidence | 1024 / 32 MiB | 83 evidence; SQLite yaklaşık 632 KiB |
| İzole disk | 4 GiB | audit anında yaklaşık 179 MiB, runtime kopyası dâhil |
| Pencere / wall | 1800 / 7200 saniye | canlı kaynak örnekleri arasındaki süre yaklaşık 60 saniye |

Gerçek model süreleri 10.803, 19.156, 12.528, 16.705 saniye. En düşük gözlenen
boş disk yaklaşık 20.5 GiB, kullanılabilir RAM 15.7 GiB. Bunlar örneklenmiş
gözlemlerdir; kesin tüm-süre tepe ölçümü diye sunulmadı.

Workflow tamamlandıktan sonra iki **ayrı süreçte offline completed replay**
çalıştırıldı. HTTP bağlantısı, model request, native dispatch ve decoder tekrarları
test sürücüsünde doğrudan assertion ile kapalıydı. Her iki işlem exit 0:

- Aynı RUN_ID/config/target ve sonuç korundu.
- 83 evidence, 23 task, 23 attempt, 45 checkpoint, 0 import: sayı ve tablo hash'leri aynı.
- Manifest, serialized input, handoff ve operation receipt/spec hash'leri doğrulandı.
- 4 model çağrısı/139264 token/23 attempt rezervasyonu artmadı.
- Yeni inference, HTTP bağlantısı, Ghidra/decode veya duplicate evidence oluşmadı.

Normal coordinator sahiplik/fence/heartbeat olayları nedeniyle bütün SQLite
dosyasının byte hash'inin replay öncesiyle aynı olması iddia edilmez; belirtilen
semantik tablolar ve consumed/config/result snapshot'ları karşılaştırıldı.
Bu iki işlem, eski başarısız koşunun salt okunur incelemesinden farklı olarak
gerçek completed workflow replay'idir. Canlı koşuya ek SIGKILL uygulanmadı;
SIGKILL/unknown garantileri aşağıdaki scripted süreç testlerinde sınandı.

Kendi Ghidra istemcisi PID **651534** exit 0 ile kapandı; cleanup confirmed.
Altı kayıt aynı paylaşılan istemciyi gösterir, altı ayrı süreç diye sayılmadı.

## Regresyon ve tarihsel koruma

- Yeni dar paket: **20/20 geçti**.
- Son sabit app/tests/fixture kaynaklarıyla **94 suite, 1530 test: 1528 geçti,
  2 mevcut Codex optional skip, 0 başarısız**.
- Son kaynak pin'i tam regresyon öncesi/sonrası, canlı kabul ve replay'de aynı.
- Eski gerçek ham Analysis, eksik Planner atfıyla hâlâ reddediliyor; test cevabı
  değiştirmiyor. Fixture kopyaları eski dosyaların aynı byte'larıdır.
- Doğru typed claim/verified, doğru atıflı yanlış claim/refuted, insufficient,
  causal-only claim reddi, eksik causal ref, negatif/unknown receipt, aşırı uzun
  hypothesis, receipt metadata uyuşmazlığı/kaynak yokluğu ayrı test edildi.
- Scripted provider + gerçek SQLite/coordinator + bilinen ELF byte fixture:
  receipt sonrası gerçek child SIGKILL, in-flight unknown ve iki süreç replay
  testleri geçti. Bunlar yeni canlı LM Studio SIGKILL testi olarak sunulmuyor.
- Normal role factory/LocalModelAdapter wire ve ortak metering dört rolle test
  edildi. Eski `/1` projeksiyonunun arşiv request'iyle tam eşitliği doğrulandı.

Eski RUN `ebd90ab7133b4e4faef8979912865b03` için başlangıçta hash'lenen **21**
JSON/SQLite/holdout dosyasının tamamı değişmeden kaldı. Eski koşu hâlâ
2 inference / 6 Ghidra / 0 binary decoder, Analysis admission rejected durumunda.
Kullanılmamış eski slotlar yeniden kullanılmadı. Yeni koşu 4/6/6; handoff refs
geçti ve üç yanlış sayı gerçekten refuted oldu. Eski sonuç değiştirilmedi.

## Kalan sınır ve teknik değerlendirme

Bu paket causal citation problemini ve kanıt devrini düzeltti; hesap yapma
talimatı tek başına Gemma'nın sayısal güvenilirliğini düzeltmedi. Sayı/receipt
kurtarma ve bağımsız ret, model değerlendirmesinden daha güçlü koruma sağladı.
Atıf sayısını doğruluk puanı olarak kullanmamak bu koşuda gerekliydi.

En önemli açıklar: (1) Review'in düzeltmeleri typed claim'e taşımaması ve
Critic'in finite coverage ile `sufficient` kararının uyuşmaması; (2) narrative
audit'in sınırlı gramerinin bu yanlış serbest metni yakalayamaması;
(3) genişleyen zorunlu context'in 14.848 byte tavanına çok yaklaşması.
Bunlar yeni model çağrısıyla örtülmedi. Model önerisi veya prompt uzatma
doğruluk garantisi değildir; daha sonraki dar bir işte typed düzeltme kapsamı
ve serbest metnin güven statüsü açıkça ele alınabilir. Bu rapor kapsamında yeni
optimizasyon/araştırma/inference zinciri başlatılmadı.

SDK production block, normal Responses davranışı, GUI Thinking kilidi ve
role-policy güvenliği değişmedi. LM Studio modeli/ayarları, turnuva, OAuth,
REHKC 0.4.0, VM/snapshot/ağ ve Procmon üzerinde işlem yapılmadı.
