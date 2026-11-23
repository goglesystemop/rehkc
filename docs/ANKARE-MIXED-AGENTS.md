# AnkaRe — ilk gerçek yerel/bulut karma ajan kabulü

2026-11-19; dal `feat/local-orchestration-core`, HEAD `4a328ed`.
Commit/push yok. Kanıt kökü: `work/ankare-mixed-agents-20261119/`.
İndeks: `ANKARE-MIXED-AGENTS-EVIDENCE.json`.

## Kabul kapsamı ve sonuç

Tek RUN_ID **`f5913736e8c342d783ca7ee624008a30`** üzerinde gerçek Gemma Planner,
doğrudan OAuth Analysis, gerçek Ghidra ve Gemma Critic zinciri tamamlandı.
Kalıcı workflow durumu **completed**, analiz raporu **partial**,
sonlu TaskContract coverage **satisfied=true**, Critic **sufficient**,
etkin değerlendirme **scoped_claims_verified**, genel **goal_verified=false**.
Bu durumlar aynı anlama gelecek biçimde yeniden etiketlenmedi.

Hedef, daha önce kaynak koduyla doğrulanan zararsız `known.elf` örneğinin
yeni koşuya kopyasıdır. Kaynak `known.c` yanında saklanır. ELF çalıştırılmadı.
SHA256 `681540b144ed58855313cc40a328fd96e7611861f1f7abb53ef09f905bc4f76a`.
Sözleşme yalnız `transform` + `[4]`, zorunlu **Ghidra**, alternatif motor **yok**.
Beklenen 19 değeri modele goal üzerinden cevap olarak verilmedi; gerçek
decompilation ve bağımsız bayt doğrulamasından geldi.

## Gerçek karar/araç/kanıt zinciri

| Adım | Model / araç | Kanıt ve gözlem |
|---|---|---|
| Planner | LM Studio `gemma4-12b` | #27, Ghidra transform önerdi; yanlış typed return=0 iddiası da üretti |
| Analysis seçimi | OAuth `gpt-6.1-sol` | #36; Planner'ın sonuç iddiasının kanıtsız olduğunu söyledi, doğru Ghidra görevini seçti |
| Native analiz | Ghidra **12.1.4** | #41; gerçek `procedure_pseudo_code`, `return param_1 * 3 + 7;` |
| Bağımsız doğrulama | ELF/objdump bounded x86 | #46; Planner'ın 0 iddiası **refuted**, gözlenen sonuç **19** |
| Analysis yorumu | OAuth `gpt-6.1-sol` | #58; Ghidra #41 ve verdict #46'yı kullanarak transform(4)=19 iddiası |
| Bağımsız doğrulama | Aynı deterministik validator | #65, cloud Analysis iddiası **verified**, sonuç 19 |
| Critic | LM Studio `gemma4-12b` | #70; zorunlu causal refs **[58,65]**, actual refs [1,41,46,58,65]; sonlu kapsam sufficient |
| Bağımsız doğrulama | Aynı validator | #76; Critic'in 19 iddiası verified |
| Mevcut metin incelemesi | LM Studio `gemma4-12b` | #85; ayrı text_claim_correction, 19 korunur; #87 ile verified |

Cloud'a giden #41 excerpt'ı gerçek pseudocode'u eksiksiz içeriyor
(`truncated=false`). #46 excerpt'ı 0'ın çürütüldüğünü ve observed_return=19'u
içeriyor. İki cloud isteği de aynı hedef sözleşmesi, motor zorunluluğu,
izinli excerpt'lar ve gerekli kanıt referanslarını taşıdı. `reasoning` ayarı
gönderilmedi. Kaynak/account/client/resource/model kimlikleri koşuya pin'lidir.

Bağımsız decoder, transform girişini `0x401106`, fonksiyon bayt hash'ini
`360cfb4a05b207a33022ebd9b8ce1a9498affcf78e02b9631dd69091d15f907a`
olarak kaydetti. Disassembly'deki iki add ve `add eax,0x7` üzerinden input 4
için 19 hesaplandı. Bu yorumlayıcı yalnız beyan edilen ABI ve sınırlı statik
instruction kümesini kapsar; canlı hedef yürütmesi veya tüm girdiler için
eşdeğerlik ispatı değildir. Üç verified claim aynı bağımsız decoder yöntemine
aittir; üç farklı bağımsız doğrulama motoru varmış gibi sayılmaz.

## Gerçek çağrılar ve bütçeler

| Rol | Inference | Sınır |
|---|---:|---:|
| Gemma Planner | 1 | Yerel ortak 12 |
| OAuth Analysis seçim + yorum | 2 | Bulut 2 |
| Gemma Critic + metin incelemesi | 2 | Yerel ortak 12 |
| Toplam yerel | **3** | 12 |
| Toplam model | **5** | 14 |
| AgentTools/native analysis dispatch | **1** | 4 |

Native sayısı Ghidra/analiz araç dispatch'idir. Bootstrap header/string
okumaları ve bağımsız objdump doğrulayıcı alt süreçleri modelin yeni native
analiz talepleri olarak sayılmadı; bunlar ayrı deterministik altyapı işleridir.
Bu koşuda dört typed claim için dört objdump doğrulama alt süreci çalıştı;
“native=1” toplam işletim sistemi süreç başlatma sayısı değildir.
İkinci bir Ghidra session/dispatch veya başka motor fallback'i olmadı.

İki gerçek Responses çağrısı:

| Rol | Response ID | Input | Output | Toplam |
|---|---|---:|---:|---:|
| analyst | `resp_0a295cd07fbe9071016afe54cc1cc087d2905af3cb2bbb9092` | 2539 | 143 | 2682 |
| analyst-review | `resp_075353f864c83af1016afe54dea45c87d293122db5244e47f7` | 3068 | 158 | 3226 |
| Toplam | | **5607** | **301** | **5908** |

İkisi de gerçek `response.completed`, gerçek model `gpt-6.1-sol`, kalıcı
metered inference receipt'i (#34 ve #56), schema/wire digest ve hesap
referansı içerir. HTTP request ID header'ı gelmedi; null korundu.
Reasoning tokenları usage'da 0 bildirildi; bu bir Thinking capability testi
değildir. Token rezervasyonu 174080 gerçek tüketim değildir; model_calls=5.

## En küçük bağlantı değişiklikleri

- **`app/rea_role_models.py`**: role → operator group → mevcut adapter
  bağlaması. Provider seçen bir LLM/router değildir; sabit sözleşmedir.
  Bütün inference'lar mevcut **MeteredAdapter / RunCoordinator** üzerinde.
  Grup kabulü mevcut atomik `once` checkpoint'leriyle kalıcıdır; cloud 2 ve
  local 12 rezervasyonları bağımsız rollerde bile ortak sınırı paylaşır.
  Bilinmeyen rol, değişmiş identity ve belirsiz inference durur; alternatif
  modele sessiz geçiş yoktur. İkinci scheduler/evidence store eklenmedi.
- **`app/rea_llm_orchestration.py`**: assigned role response kimliği mevcut
  doğrulama kapısında denetlenir. Yeni opt-in `ordered_review` yalnız run'a
  `review_order=analysis_before_critic` pin'lenmişse açılır. Normal varsayılan
  paralel review davranışı korunur. Bu modda Critic'in scheduler bağımlılığı
  analyst-review'dır; arada mevcut bağımsız claim validator çalışır ve Critic
  hem Analysis kararını hem ilgili verdict ID'lerini cite etmek zorundadır.
- **`tests/mixed_agents_live.py`**: tek-run opt-in kabul sürücüsü; mevcut
  engine ve kaynak kodu bilinen hedef; gerçek HTTP sayacı local12/cloud2/
  total14 ve native4 guard'ı. Excerpt/TaskContract aktarımı açık izinlidir.
  Tamamlanmış resume'da metadata/readiness dahil HTTP ve native çağrıları
  engellenir; önceki pin/result yerelden okunur. OAuth kaydı ayrı ve mevcut
  AnkaRe store'udur, Codex credential veya API key kullanılmaz.
- **`tests/test_role_models.py`**: yedi yeni modelsiz test; sabit bağlama,
  ortak grup limiti, cached receipt, unknown/no-switch, kimlik değişimi,
  review-order pin'i ve gerçek ELF decoder + scripted araç/model ile
  Analysis → verdict → Critic causal sıra doğrulaması.

Sınırlı yeni model bağlantısı arayüz değişikliği değildir; rol dağıtım GUI'si,
otomatik model değerlendirmesi veya yeni model yükleme yapılmadı.

## Testler ve completed resume

Başlangıçta ilgili yedi mevcut suite **162/162 passed**. Yeni rol suite'i
**7/7 passed**. Son kaynakla tam modelsiz regresyon: **75 suite, 1151 test;
1149 passed, 0 failed, 2 skipped**. Skip'ler önceki blocked Codex native
probe'larının opt-in testleridir. Modelsiz Ghidra fixture testleri gerçek
Ghidra kabulü yerine sunulmaz; gerçek motor yukarıdaki #41'dir.

İki completed resume aynı RUN_ID'yi kullanır:

- Model HTTP sayısı **5 → 5 → 5**; cloud **2 → 2 → 2**, local **3 → 3 → 3**.
- Native dispatch **1 → 1 → 1**.
- Her resume'da **0 yeni HTTP** (hazırlık GET'leri de yapılmaz), inference ve
  native call; sıfır yeni observation veya duplicate receipt.
- Her üç raporda aynı **105** evidence kaydı ve aynı hash:
  `8d681839a086267a3e0c8803ae590be913bdc1f1352e3a13586665e19bd29aaa`.
- SQLite integrity `ok`; kendi Ghidra process/session cleanup'ı true.
  Local Gemma loaded-instance ve config'i ilk koşu öncesi/sonrası aynıydı.
  Resume'da uzak servis tekrar sorgulanmadığı için runtime readiness hakkında
  yeni gözlem iddiası yoktur; run/config/receipt kimliği yerelden denetlenir.

Yeni kesinti üretme istenmediğinden bu canlı koşuda SIGKILL yapılmadı.
Unknown inference/no fallback davranışı modelsiz gerçek journal/SIGKILL
regresyonlarından doğrulanır; bu koşunun completed resume'uyla karıştırılmaz.

## Kalan gerçek eksik

Mevcut `claim_review` politikası, Critic'in kendi iddiası doğru olsa da
run'daki eski refuted Planner iddiası #46 nedeniyle ek bir metin incelemesi
başlattı. İlk Critic #70 sufficient ve doğruydu, kendi narrative audit'inde
findings yoktu; sonraki #82 isteği `text_claim_correction`, required refs
[70,46] idi. Dolayısıyla bir ek yerel çağrı verimlilik açısından gereksiz
görünüyor. Bu **şema repair veya yeniden planlama değildi**, başka model
seçilmedi, hedef yeterlilik kararı değiştirilmedi ve bütçe aşılmadı.
Kanıtı gizlemek veya koşuyu yeni kodla yeniden üretmek yerine açık eksik
olarak bırakıldı. Dar sonraki görev, text review tetiklemesini hâlâ geçerli
olan güncel Critic sorunu ile tarihsel/refuted başka rol iddiasından ayırmak.

Bu kabul tek zararsız ELF, tek input ve bu sabit model dağılımı içindir.
Planlayıcı/Critic aynı Gemma ailesindendir; bu iki LLM rolü birbirinden
bağımsız doğrulama sayılmaz. Sayısal bağımsızlık objdump/bayt validator'ından
gelir. Genel program ispatı, bütün modeller, reasoning ve farklı hedefler
doğrulanmış kabul edilmez.

## Koruma

Mevcut turnuva sonuçlarına veri eklenmedi; aynı run'daki beş `model_outcome`
yalnız pasif functional_validation kaydıdır. LM Studio ayarları/model
oturumları, 0.4.0 kurulumu, VM/snapshot/ağ ve gerçek Procmon değiştirilmedi.
Önceki kanıtlar SHA256 karşılaştırmasıyla korundu. Git commit/push yoktur.
