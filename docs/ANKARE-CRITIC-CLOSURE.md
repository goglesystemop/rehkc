# AnkaRe — kapsamı açık Critic ve sınırlı kapanış

2026-11-18; `feat/local-orchestration-core`, HEAD `4a328ed` üzerinde mevcut
değiştirilmiş çalışma ağacına uygulanmıştır. Commit/push yoktur.
Kanıt kökü reponun kardeşi `work/ankare-critic-closure-20261118/` dizinidir.
Makine tarafından okunabilir sonuçlar kardeş `ANKARE-CRITIC-CLOSURE-EVIDENCE.json`
manifestindedir. Önceki kabul kaydı ve sonuçları güncellenmemiştir.

## Sözleşme ve uygulama

Critic model girdisi artık açık `critic_scope` içerir: inceleme amacı,
`finite_task_contract` / sözleşmesiz durumda gözlenen kapsamla sınırlı kullanıcı
amacı, mevcut TaskContract'ın deterministik kapsam kontrolü ve bunun genel
analiz ispatı olmadığı. `general_analysis=unverified`, `goal_verified=false`
korunur. Deterministik kapsam, mevcut `TaskContract.coverage()` ile hesaplanır;
ikinci bir görev doğrulayıcısı eklenmemiştir.

Critic'ten `insufficient` olduğunda eksik şartları, ilgili kanıtı ve belirsizliği
açıklaması istenir. Geriye uyumluluk için yeni `missing_requirements` alanı
opsiyoneldir; modelin gap açıklamaları raporda **model kaynaklı, bağımsız
doğrulanmamış** olarak tutulur. Bunlar `coverage.missing` ile karıştırılmaz.
Alanı boş bırakması veya bir eksik öne sürmesi otomatik yeterlilik/başarısızlık
kanıtı değildir. Eski adapter yanıtları desteklenir; ham etiket değiştirilmez.

İnceleme amaçları ayrı kaydedilir:

- `goal_sufficiency`: asıl Critic yeterlilik kararı.
- `text_claim_correction`: gerekçe/sayısal iddia düzeltmesi. Eski kontrol
  çağrısı korunur, fakat sonucu asıl Critic kararının yerine atanmaz.
  Düzeltilmiş metin ilgili kaynağa bağlı olarak narrative denetimine girebilir.
- `no_new_actions_closure`: tek, araç çalıştırmayan kapanış değerlendirmesi.

`no_new_actions` hâlâ araç/planlama döngüsünü bitirir. Önce mevcut bağımsız
claim doğrulaması tamamlanır. Son Critic'ten sonra ortaya çıkan, daha önce
aynı rol için doğrulanmamış bir kaynak iddia ancak `verified` verdict ile
kapanışa dayanak olabilir. Yeni doğrulanan eski kaynak da kapsanır. Aynı
doğrulanmış iddianın aynı rolde kopyası, yalnız yeni model metni, refuted iddia,
audit satırı veya Critic'in kendi sayısal iddiasının kontrolü tek başına yeni
dayanak sayılmaz. Önceden hatalı Planner/Analysis iddiasının doğru ve bağımsız
doğrulanmış biçime dönüşmesi değerlendirmeyi etkileyen bir değişikliktir.

`rea_critic_closure.py` yalnız bu admission/kapanış yordamlarını içerir;
scheduler, evidence store veya görev yöneticisi değildir. `RunCoordinator.once`,
mevcut `agent.decision` operation/receipt ve mevcut claim-verifier kullanılır.
Kapanış `allowed_actions=[]` ile çağrılır. Araç isteyen yanıt admission'da
reddedilir; yeni planlama ya da native dispatch açılmaz. Yapılandırılmış
Critic model yönlendirmesi korunur; aynı native gözleme ait olağan incelemeyi
tekrarlamaktan farklı olarak tek kabul edilmiş kapanışın kanıt kapsamı ayrıdır.

## Bütçe, kesinti ve resume

Çağrı, token, süre, authority ve code/config pin sınırları değiştirilmemiştir.
Admission mevcut model/persistent çağrı sınırları, token rezervasyonu ve kalan
süreye bakar. Tek mantıksal kapanış için olağan bir format/citation repair
ihtimali de hesaba katılır. Bu, modelin istediği etiketi elde edene kadar
tekrar denemek değildir: en fazla tek mevcut repair; ikinci geçersiz yanıt
terminaldir. Native işlem sayısı artmaz.

Admission ve kapanış sonucu sabit `critic-closure/` checkpoint'lerindedir.
Tamamlanan karar mevcut receipt'ten döner. Kapanış çağrısı issued iken sonucu
kalıcı kayda geçmemişse yeni inference körlemesine gönderilmez. Mevcut
transport receipt/cache güvenilir cevabı döndüremiyorsa `closing_response_unknown`
ve `unresolved` kaydedilir. Bu durum başarıya çevrilmez.

Sonlu kapsam tamam olsa bile kapanışın gerçek `insufficient` kararı korunur.
Genel sonuç `partial / goal_verified=false` kalır. `critic_closure`, ham
`critic_assessment`, `critic_text_revision` ve `critic_evaluation` ayrıdır.

## Otomatik doğrulama

Önce 1059 model kullanmayan baseline testi çalıştırıldı. İlk restricted
denemede yedi paket soket/IPC `Operation not permitted` nedeniyle geçmedi;
kayıtları `baseline-restricted/` içinde korundu. Uygun yerel test izinleriyle
tam tekrar **1059/1059** geçti. Model servisine test çağrısı yapılmadı.

Yeni `tests/test_critic_closure.py` kapsamı:

- Yeni bağımsız doğrulanmış kaynak iddia ile tek kapanış; native çağrı yok.
- Yeni kanıt olmaması, yinelenen doğrulama, refuted iddia ve Critic'in kendi
  verdict'inin tek başına kapanış açmaması.
- Önceden oluşmuş kaynağın yeni doğrulanmasının dikkate alınması.
- Çağrı, token ve süre yetersizliğinde model çağrısı yapılmaması.
- Sonlu kapsam doğrulansa da son Critic `insufficient` kararının ve genel
  `partial` durumunun korunması; kanıtsız gap'in bağımsız eksiklik sayılmaması.
- Kapanıştaki araç önerisinin dispatch edilmeden reddedilmesi.
- Tek şema repair'inin iki çağrı olarak bütçelenmesi, ikinci hatadan sonra durma.
- Gerçek adapter byte guard'ı; yalnız HTTP cevabı test double'dır.
- Tam Planning/Analysis/Critic/no-actions akışında metin düzeltmesinin asıl
  yeterlilik kararını değiştirmemesi.
- Gerçek OS SIGKILL: kapanış sonucu checkpoint'i sonrasında, kabul edilmiş
  karar outcome'u ile üst receipt arasında, issued çağrıdan sonra ve üretilmiş
  scripted yanıtın receipt'inden önce. Aynı RUN_ID ile iki resume yapılır;
  model/native işlemler tekrar edilmez, kayıp yanıt belirsiz kalır.

Bu testlerde LLM yanıtları ve native Ghidra çıktısı açıkça fixture'dır;
derlenmiş ELF/objdump sayısal doğrulaması ve SIGKILL gerçektir. Canlı model
ve Ghidra sonucu olarak sunulmaz.

İlk yeni test denemesinde fixture'ın küçük varsayılan token bütçesi kapanışa
yetmedi ve bir test EvidenceStore'u context manager sanıyordu. Fixture,
gerçek CLI'ın zaten kullandığı bütçeyle açıkça yapılandırıldı; üretim bütçesi
artırılmadı. Ayrı bütçe tükenme kontrolleri korunmuştur. Adapter HTTP test
double'ının positional argüman imzası da düzeltildi. İlk başarısız test logları
silinmedi. Ara kaynakla geçen 1076 ve 1078 testlik paketler final kaynak
sonucu yerine sunulmaz; final sayılar manifestte yer alır.

## İlk canlı denemede bulunan ve giderilen bağlam sorunu

İzole `live-natural` RUN_ID: `bf2a60ad138e4692a92d8f3ab78b2d7b`.
Yalnız zaten yüklü `gemma4-12b` kullanıldı; gerçek yerel Ghidra ile
`checksum(3)` incelendi. Ghidra kanıtı #39, ilk asıl Critic #60 `insufficient`,
metin düzeltmesi #78 `sufficient`, sonra Planner #85/Analysis #88 `sufficient`.
#66/#91/#93 bağımsız yeni kaynak doğrulamaları kapanış admission'ı #95'i açtı.

Kapanış #96 isteği HTTP gönderilmeden adapter'ın
`Model input byte budget exceeded` kontrolüne takıldı (#97). Kapanış sonucu
#99 **unresolved** olarak saklandı. Bu başarılı kapanış değildir. Mevcut
işlev sürücüsünün `proof.status=passed` etiketi yalnız fonksiyon sözleşmesi
ve resume kontrollerini ifade eder; kapanış başarısı olarak yorumlanmamalıdır.

Kök neden: kapanış hem bağımsız verdict'leri hem bunların kaynaklarının ham
LLM zarflarını zorunlu model bağlamına pin'liyordu. Bu zarflar tekrar eden
gerekçe, usage ve transport metadata'sı taşıyordu. Adapter'ın sınırı
değiştirilmeden, yalnız son Critic, bağımsız yeni verdict'ler ve doğrudan araç
kanıtları pin'lendi. Kaynak kararlar silinmedi: verdict'in `source_decision`
ve SQLite parents zinciri tam provenance'ı koruyor. Model bağlamında zorunlu
olmayan tekrarlar mevcut byte-budget projeksiyonuyla elenebiliyor.

İlk koşuda 8 gerçek HTTP/model yanıtı, 2 native dispatch (keşif + Ghidra),
7 decoder çağrısı oluştu. Persistent model rezervasyonu 9'dur; gönderilemeyen
kapanış rezervasyonu HTTP çağrısı gibi sayılmadı. İlk metin düzeltmesinde ayrıca
bir causal-reference hatası ve tek repair vardı. Hepsi korunmuştur.
Test-owned native cleanup sonrasında worker SIGKILL edildi; aynı RUN_ID ile
üç resume model/native/decoder ve evidence/görev/deneme/import sayılarını
değiştirmedi. Bu resume başarısı kapanış hatasını başarılıya dönüştürmez.

## Son kaynakla canlı doğrulama

Byte-budget düzeltmesi ve gerçek adapter boyut kontrolü regresyonundan sonra
tam model kullanmayan paket yeniden, baştan sona çalıştı:
**69 paket, 1079 test; 1079 başarılı, sıfır başarısız, sıfır atlanan**.
Bunun 20 testi yeni kapanış dosyasındadır. `final-source-pin.json` ile
119 uygulama modülünün hash'i test öncesinde sabitlendi; son canlı koşu
sonrasında aynı kaldığı kontrol edildi.

Yeni izole `live-final` RUN_ID: `b0372bf64b394ea5bd2503e1bcdad445`.
İlk başarısız koşudan ayrı veritabanıdır. Aynı kaynak kodlu ELF SHA256:
`681540b144ed58855313cc40a328fd96e7611861f1f7abb53ef09f905bc4f76a`.
Hedef host üzerinde çalıştırılmadı; gerçek Ghidra ve bağımsız byte
değerlendiricisi kullanıldı. Hiçbir model yanıtı değiştirilmedi veya sabit
yanıtla değiştirilmedi; kapanış yolu doğal ajan akışında oluştu.

Gerçek sıra:

1. Planner #25 ve Analysis #28, Ghidra decompilation ve sembol keşfi seçti.
2. Gerçek Ghidra `checksum` çıktısı #39'a kaydedildi.
3. analyst-review #51 `18` iddiasını oluşturdu; Critic #56 `insufficient`
   dedi. Critic'in ileri sürdüğü eksik şart açıklamaları model raporu olarak
   kaldı; bağımsız eksiklik kabul edilmedi.
4. #62, analyst-review iddiasını; #64, Critic'in sayısal iddiasını doğruladı.
5. Yeniden Planner #71 ve Analysis #74, kanıta dayanarak `sufficient` ve
   boş eylem listesi döndürdü. Bu tur yeni native işlem olmadı.
6. #77/#79 bu rollerin `checksum(3)=18` iddialarını bağımsız doğruladı.
7. `no_new_actions` ardından kapanış admission #81,
   yeni #62/#77/#79 kanıtlarını, asıl Critic #56'yı ve Ghidra #39'u dayanak aldı.
8. Tek gerçek kapanış isteği #82 → Critic kararı #83: **`sufficient`**,
   `actions=[]`, `checksum(3)=18`. Gerekçesi açıkça **sonlu sözleşme kapsamını**
   yeterli buldu; genel eşdeğerlik iddia etmedi.
9. #85, kapanış Critic'inin sayısal iddiasını bağımsız doğruladı. Kapanış
   sonucu #87 `completed` kaydedildi. Yeni planlama/araç döngüsü açılmadı.

Son rapor: sonlu sözleşme `satisfied=true`, ham son Critic `sufficient`,
`effective_critic_assessment=scoped_claims_verified`; genel sonuç
**`partial`, `goal_verified=false`**. Hedef bağlamı ve SQLite integrity kontrolü
geçti. Bu koşuda model hatası veya repair oluşmadı.

| Koşu | Gerçek HTTP / model yanıtı | Persistent çağrı rezervasyonu | Native dispatch | Decoder | Kapanış |
|---|---:|---:|---:|---:|---|
| İlk deneme, korunmuş | 8 / 8 | 9 | 2 | 7 | `unresolved`: adapter byte sınırı |
| Son kaynak, yeni koşu | 7 / 7 | 7 | 2 | 5 | Tek çağrı; gerçek `sufficient` |

Her iki koşuda native sayısı bir sembol keşfi ve bir Ghidra analizidir;
kapanışın native sayısı **0**. Son koşunun yedi model çağrısı: iki Planner,
iki Analysis, bir analyst-review, bir asıl Critic, bir kapanış Critic.
Gerçek API kimliği `gemma4-12b`, transport LM Studio
`http://127.0.0.1:1234/v1/chat/completions`. Yüklü modelin mevcut 47360 context
metadata'sı değişmedi; istemcinin muhafazakâr girdi bütçesi 16384 ve çıktı
limiti 1024 olarak kaldı. Model yükleme/boşaltma/ayar değişikliği yapılmadı.

Son koşuda test-owned Ghidra cleanup doğrulandıktan ve son checkpoint
yazıldıktan sonra yalnız test worker gerçek SIGKILL ile kesildi. Aynı
RUN_ID ile **üç resume** yapıldı. Model/native/decoder sayaçları 7/2/5 kaldı;
evidence, durable_tasks, durable_attempts ve durable_imports içerik hash'leri
değişmedi. Kapanış kararı ve receipt yeniden kullanıldı. Canlı testte
in-flight uzak LLM yanıtı kaybı yaratılmadı; bu belirsizlik senaryosu yukarıda
etiketlenen scripted yanıt + gerçek SIGKILL regresyonlarında doğrulandı.

## Dosyalar ve sınırlar

Değişen mevcut modüller: `rea_llm_orchestration.py`, `rea_critic_routing.py`,
`rea_decision_routing.py`. Eklenen modül: `rea_critic_closure.py`.
Yeni regresyon dosyası, bu rapor ve JSON manifesti eklenmiştir.

Eski kabul/başarısız analiz ve model değerlendirme kayıtları korunur. Yeni
canlı işlev koşuları `--functional-only` kullanır; turnuva veya model sıralaması
yapılmaz. Yüklü model metadata'sı önce/sonra karşılaştırılır; model yükleme,
boşaltma veya LM Studio ayarı değiştirme yoktur. REA Desktop 0.4.0, VM'ler ve
Procmon'a işlem yapılmaz. Native cleanup yalnız teste ait engine oturumudur.
Önce/sonra hash kontrolünde önceki kanıt köklerindeki **1282 dosya** değişmedi.

Kapanış yine `insufficient`, geçersiz veya belirsiz olabilir. Bu mekanizma
bir model kalite garantisi ya da bağımsız model ailesi doğrulaması değildir.
Bağımsız sayısal kapsam hâlâ beyan edilen ABI/tek girdiler/bounded ELF
değerlendiricisiyle sınırlıdır. Mevcut code/config pin'i nedeniyle eski
tamamlanmış koşular yeni kodla otomatik migrate edilmez veya yeniden analiz
edilmez; bu geliştirme yeni sürümlü koşular içindir.
