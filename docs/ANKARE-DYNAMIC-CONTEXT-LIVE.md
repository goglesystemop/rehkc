# AnkaRe — Dinamik Context / Gerçek Gemma + Ghidra kabulü

2026-11-20; feat/local-orchestration-core; HEAD 4a328ed. Commit/push yok.
Önceki rapor: [ANKARE-DYNAMIC-CONTEXT.md](ANKARE-DYNAMIC-CONTEXT.md).
Kanıt kökü: work/ankare-context-live-20261120/.
Manifest: ANKARE-DYNAMIC-CONTEXT-LIVE-EVIDENCE.json.

## Sonuç ve prompt değerlendirmesi

**Tek gerçek Ghidra analizi + tek gemma4-12b Responses kararı kabul edildi.**
RUN_ID: **e3b90957fc9243039a5f1247e17983e0**.
Response ID: resp_62ffd4a5b08bc1faa0f028700e57b285f7f83e56d3f95431.
İki ayrı süreçte completed offline replay, yeni dispatch/rezervasyon/kanıt üretmedi.

Prompt yeterliydi; iki sınır uygulamadan önce açıklandı:

- Tek inference bütçesiyle bütün Planner/Analysis/Critic zinciri sınanamaz. Bu
  kabul yalnız gerçek **Analysis** kararını çalıştırdı; Critic çalıştırılmadı.
- Katalog GET veya açık endpoint gerçek Responses kabulü sayılmadı; gerçek
  response.completed ve tek submit_decision yalnız izinli tek çağrıda doğrulandı.

CLI kabul sürücüsü `tests/dynamic_context_live.py --work ... --durable
--dynamic-context` ile çalıştı. Gerçek mevcut LlmAnalysis.decide, RunCoordinator,
TaskContract, dynamic context input checkpoint, MeteredAdapter ve LocalResponsesAdapter
kullanıldı. Bu normal factory'ye yeni transport veya SDK bağlama değildir; GUI
kabulü, tam ajan döngüsü veya yeni orkestratör olarak sunulmaz.

Kullanıcının promptları değerlendirme tercihi workspace kökündeki AGENTS.md'ye
kaydedildi. Önemli eksik/çelişki/alternatif belirtilir; yeterli prompt gereksiz
onay istenmeden uygulanır. Kayıt bu çalışma alanını kapsar.

## Bütçe, preflight ve izolasyon

| Kaynak | İzin | Gerçek kullanım |
| --- | ---: | ---: |
| Yeni Ghidra native analiz | en fazla 1 | **1** |
| Yerel Gemma inference | en fazla 1 | **1 POST /v1/responses** |
| Model inference süresi | en fazla 240 sn | **27.493 sn** |
| max_output_tokens | en fazla 4096 | 4096 gönderildi; output 824 |
| Bulut / retry / repair / fallback | 0 | **0** |
| Model load/unload veya context değişimi | 0 | **0** |

Önce yalnız GET /api/v1/models ve GET /v1/models ile preflight yapıldı. Hazırlıkta
hiç probe inference yapılmadı. Kurulu LM Studio **0.4.28+2**, API kimliği
**gemma4-12b**, Q4_K_M; yüklü instance katalog ID'si gemma4-12b. Yüklü context
**47360**, advertised maksimum **262144**, AnkaRe client sınırı **16384**.
Inference sonrasında seçili capability/config snapshot'ı eşitti; ayar değiştirilmedi.

Responses terminali model_instance_id alanı vermedi (null). Model kimliği terminalde
gemma4-12b olarak doğrulandı ve o alias'a karşılık tek yüklü profil pin'lendi.
Bu, SDK opaque instance reference veya bağımsız runtime attestation'ı değildir.

Ghidra **12.1.4**, mevcut JDK 21.0.13+9 ve geliştirme paketindeki mevcut rea-engine
salt okunur kullanıldı. REHKC_CONFIG_DIR/DATA_DIR/TOOLS_DIR ve XDG cache yalnız yeni
kabul kökündedir. Mevcut paket, kurulu 0.4.0, paylaşılan servis, VM ve ağ değişmedi.
Ghidra istemcisi bu teste aitti: PID 382155, exit 0; AgentTools.close confirmed=true.
Model çağrısından önce bu Ghidra oturumu kapatıldı. Başka süreç öldürülmedi.

## Gerçek hedef, görev ve Ghidra kanıtı

Önceden doğrulanmış küçük ELF'nin kopyası live/known.elf:

- SHA256: 681540b144ed58855313cc40a328fd96e7611861f1f7abb53ef09f905bc4f76a.
- TaskContract: transform, arguments=[4], required_engine=ghidra, alternatif yok.
- Contract SHA256: f27efca5d5c65cc5b96aaf2fabafa2d50c7ece76c6b858c956cae44ee333ee55.
- Native task: stage-000/analysis-tool-0; action ghidra_decompile/transform.
- Gerçek tool_result **#6**, operation receipt **#8**. Pseudocode param_1*3+7.
- TaskContract binding target/hash/fonksiyon ve actual_engine=ghidra ile bağlıdır.
- Gerçek bağımsız ELF/objdump claim verdict **#20**, status=verified, observed_return=19.

Örnek executable çalıştırılmadı. Native Ghidra statik analiz ve bağımsız yerel
machine-code disassembly/evaluation ayrıdır; objdump doğrulayıcı ek bir Ghidra
analizi değildir. Bu live run'a scripted Ghidra veya sentetik tersine mühendislik
bulgusu eklenmedi. #1 TaskContract ve #2 operator request, araç kanıtı diye etiketlenmedi.

## Context ve kalıcı manifest

Manifest SHA256:
**e239ef65eb8374ec5eafe317ac738398e3aa8404507ee4d759ab9428ac24c0cd**.

Serialized decision-input/schema SHA256:
**0b8eee5d1988264e83767ea5c2bb79178b8af59d6b4a7f6cc11fdf543ac68e65**.

Rol analyst; watermark **10**; seçim sırası **[2,1,6,8,10,9,7,3]**.
Bütün kaynak SHA256, parent, skor/gerekçe ve projection alanları frozen-input.json
ve live-acceptance-summary.json içindedir. Aşağıdaki kısa SHA'lar yalnız okunabilir
prefix'tir; doğrulamada tam SHA256 kullanıldı.

| ID | Tür | Skor / gerekçe | Kesit | Kaynak SHA prefix |
| --- | --- | --- | --- | --- |
| 2 | analysis_request | 10280; zorunlu/dependency + fonksiyon + girdi | 0..199 | c7aed140d06a |
| 1 | task_contract | 10280; zorunlu + fonksiyon + girdi | 0..345 | 250e68407589 |
| 6 | gerçek Ghidra tool_result | 10270; zorunlu + fonksiyon + dependency + gözlem | 0..253 | 0ca64a14e219 |
| 8 | operation_receipt | 40; dependency | 0..193 | bc5580185506 |
| 10 | run_finished | 0; bounded recent | manifestte tam kayıt | manifestte |
| 9 | task_completed | 0; bounded recent | manifestte tam kayıt | manifestte |
| 7 | task_completed | 0; bounded recent | manifestte tam kayıt | manifestte |
| 3 | plan | 0; bounded recent | manifestte tam kayıt | manifestte |

Projector LlmAnalysis.snapshot/1; bu koşudaki seçili kesitlerin truncated alanı
false. Bütün manifest gerçek HTTP POST öncesinde mevcut input checkpoint'inde
commit edilmişti. HTTP logger, persisted manifest olmadan gönderime izin vermedi;
POST kaydı manifest SHA'sını taşır. Mevcut TaskStore checkpoint hash/config guard'ları
ve source digest kontrolleri zayıflatılmadı.

Ghidra kaydı #6 doğal olarak son 10 kayıt içindeydi. **Bu canlı koşu eski/son 10 dışı
kanıt recall kabulü değildir.** Önceki 1000 ilgisiz kayıt testi scripted kalır;
onun history veya etiketleri değiştirilmedi. Canlı koşuyu büyütmek için sahte
Ghidra kaydı veya gereksiz analiz eklenmedi.

## Karar, admission ve kapsam

Gerçek Analysis kararı: actions=[], assessment=sufficient; transform(4) için
function_return / sysv_amd64_int32_1arg / expected_return=19; evidence_refs=[6].
Provider response.completed, tek submit_decision, doğru model, terminal/status,
usage ve mevcut tam authoritative karar şeması kabul edildi. TaskContract ve
required causal citation #6 kontrolleri geçti. Typed sonucu provider şemasında
19'a sabitleyen bir fixture enum'u kullanılmadı.

| Değerlendirme | Sonuç |
| --- | --- |
| Workflow | completed |
| Analysis karar kabulü | accepted, source #18 |
| Model assessment | sufficient; yalnız Analysis kararı |
| Critic | çalıştırılmadı; sufficient kararı atfedilmez |
| Finite TaskContract | satisfied=true, missing=[]; tool #6 + bağımsız proof #20 |
| Genel program ispatı | goal_verified=false; kapsam sınırlı |

Karar/model/routing receipt #16, receipt #17; agent_decision #18 ve onun operation
receipt'i #19. Gerçek karar ve kanıtlar değiştirilmedi, yeni success etiketiyle
eski başarısız bir run yeniden yazılmadı.

## Token muhasebesi ve gözlem sınırı

| Ölçüm | Değer | Anlam |
| --- | ---: | --- |
| Context serialized input + authoritative schema | **9125 byte** | Güvenli yerel tahmin; kesin token değil |
| İzinli input byte bütçesi | **11776** | 16384 client -4096 output -512 pay |
| Provider input_tokens | **3424** | response.completed ile routing response aynı |
| Provider output_tokens | **824** | output toplamı |
| Provider reasoning alt kalemi | **824** | provider telemetry; output'a tekrar eklenmez |
| Provider total_tokens | **4248** | 3424+824 |
| Kalıcı token rezervasyonu | **40960** | Mevcut ihtiyatlı issue: 2*(16384+4096) |
| Model rezervasyonu | **1** | Replay'de değişmedi |

Byte tahmini ile input token sayısı farklı kapsam/ölçümdür: yerel byte ölçümü
karar zarfı + tam authoritative şemayı; wire transport ise provider projection
ve function tool tanımını içerir. Orandan genel tokenizer doğruluğu çıkarılmaz.

Provider, reasoning_tokens=output_tokens bildirdiği hâlde function-call final
kararı da vardı. Bu rapor ham alt kalemi yeniden hesaplamaz; buradan final kararın
0 token olduğu sonucu çıkarılmaz. Bu tek telemetry, Thinking ayarı enforcement
veya bağımsız hard-cap ispatı değildir. Açık off/on parametresi gönderilmedi;
provider_default, store=false ve tek işlem yürütmeyen submit_decision kullanıldı.

Kabul sürücüsünün ilk first.json özetinde usage alanı yanlışlıkla provenance
sözlüğünü taşıyordu. Gerçek usage response.completed, routing receipt #16 ve
agent_decision #18 içinde doğruydu. **İlk çıktı ve replay kayıtları korunmuştur.**
Sayısal muhasebe live-acceptance-summary.json'da terminal/receipt eşitliği ile
çıkarıldı. Gelecek sürücü çıktısı usage ile provider_provenance'ı ayrı üretir;
modelsiz integration testi bunu kontrol eder. Bu raporlama düzeltmesi için ikinci
inference gönderilmedi. Gerçek gönderimdeki sürücü kopyası live-driver-at-dispatch.py'dadır.

## İki ayrı completed offline replay

Aynı RUN_ID ile iki ayrı Python sürecinde, aynı explicit --durable --dynamic-context
ve --replay bayrakları kullanıldı. Yeniden başlatılan farklı bir görev değildir.

- İlk/iki replay snapshot'ı bit düzeyinde aynı.
- Evidence **21**, tasks **4**, attempts **4**, checkpoints **8**, imports **0**.
- Model reservation **1**, token reservation **40960**; active_ms ve attempts da aynı.
- Manifest SHA, serialized input SHA, source seçim sırası ve excerpt hash'leri aynı.
- Toplam native dispatch **1**, HTTP POST **1** olarak kaldı.
- Her iki strace kaydında **0 connect**. Prepare/catalogue veya yeni retrieval yok.
- Ghidra/LM Studio servisleri kapalı olmasa da replay onlara bağlanmadı.

Gerçek inference sırasında SIGKILL yapılmadı. Mevcut scripted SIGKILL testleri
modelsiz pakette yeniden geçti. Unknown durumunda otomatik retry/fallback kontrolü
korundu; bu canlı koşuda unknown oluşmadı.

## Dar kaynak düzeltmesi ve regresyon

Preflight'ta henüz gerçek çağrı yapılmamışken metadata eksikliği bulundu:
LocalResponsesAdapter observed profile taşımasına rağmen budget_for yalnız
role-policy/SDK snapshot'ını okuyordu. Yüklü context manifestte null kalıyordu.

rea_context.budget_for artık mevcut adapter.profile'ı validate_profile ve
provider/model/capability hash eşitliği ile kullanır. Yüklü 47360, advertised
262144 ve client 16384 ayrı kaydedilir. Bu salt metadata düzeltmesidir; transport,
input/output sınırı, Thinking parametresi veya production admission değişmedi.
Yeni test çelişen profili de reddeder. Düzeltme **0 inference tüketilmişken** yapıldı.

Dar paketler: context **31/31**, Responses **27/27**, live driver **4/4**.
Fixture entegrasyonun ilk hatası fake response'ta elapsed alanının eksik olmasıydı;
fixture gerçek adapter return sözleşmesine uyduruldu. İlk hata logu korundu;
validator/admission gevşetilmedi. Fake Ghidra/model koşuları canlı kabulden ayrıdır.

Son sabit kaynakla tam modelsiz Linux/offscreen regresyon:
**91 suite, 1470 test; 1468 başarılı, 0 hata, 2 mevcut skip**. Skip'ler mevcut Codex
native-probe block'larıdır. Windows/Procmon paketleri fixture'dır, VM'ye gidilmedi.
Model turnuvası veya performans karşılaştırması yapılmadı.

Değişenler:

- app/rea_context.py: mevcut observed adapter profilinden context metadata okuma.
- tests/test_dynamic_context.py: ek Responses metadata/çelişki testi.
- tests/dynamic_context_live.py: tek Ghidra/tek Responses, mevcut coordinator/metre
  üstünde sınırlı kabul sürücüsü; kalıcı tek-POST ve tek-native guard, repair kapalı.
- tests/test_dynamic_context_live.py: modelsiz bütçe/transport/opt-in + coordinator
  ve iki replay fixture testi.
- Yeni rapor/manifest; workspace AGENTS.md kullanıcı prompt inceleme tercihi.

## Sonraki gerekli tek teknik adım

**Provenance bağı veya zorunlu referansı olmayan operasyonel lifecycle kayıtlarını
prompt aday havuzundan ayırmak.** Bu canlı manifestte #3/#7/#9/#10, score=0 ile
analitik kanıtların yanında yer aldı. Mevcut kabulü bozmadılar, fakat uzun görevlerde
context tüketebilirler. Dar, deterministik bir aday filtresi; TaskContract,
zorunlu closure ve operation receipt bağlarını koruyarak modelsiz test edilebilir.
Bu öneri bu tur uygulanmadı; yeni inference deneyi veya geniş mimari iş başlatılmadı.

Eski evidence/receipt/run ve başarısız sonuçlar korundu. SDK production admission
blocked, Responses/default davranışı ve GUI Thinking kilidi aynı. LM Studio
ayarları/yükleme durumu, OAuth, REHKC 0.4.0, VM'ler/ağ/snapshot ve Procmon değişmedi.
Commit veya push yapılmadı.
