# AnkaRe — Context/Preflight /4 kabul raporu

## Karar

Sürümlü `/4` projeksiyon, context-policy `/3`, context-manifest `/3` ve kalıcı pre-dispatch negatif admission uygulandı. Modelsiz kabul geçti. **Gerçek canlı kabul BLOCKED**: gerçek case için Critic predictive üst sınırı **14.890 bayt**, giriş sınırı **14.848 bayt**. Kapı 42 bayt nedeniyle kapalıdır; güvenlik payı, kanıt veya şema küçültülerek aşılmadı. Yeni canlı RUN veya inference oluşturulmadı.

Dal `feat/local-orchestration-core`, HEAD `4a328ed3abd1a49fd5c03f324f2c56db99127048`. Çalışma ağacındaki önceki değişiklikler korundu. Commit/push yok.

## Uygulanan sözleşme

`rea_context.capacity_policy/build_capacity/verify_capacity` ve `rea_multistage.capacity_project` üç ayrı kümeyi bağlar:

1. **Tam yerel closure:** scoped snapshot içindeki tüm kaynakların ID/kind/actor/parents/payload SHA256 pinleri ve tamamlanmış receipt/spec bağları. Yeni kanıt eski frozen girdiye katılmaz.
2. **Zorunlu görünür veri:** tam Ghidra pseudocode, typed model iddiaları, bağımsız subject/status/value/scope, kaynak claim/observation bağlantılı comparison, olumsuz audit bulguları. Unverified metin alanları kaynak snapshot hash + evidence ID + kontrollü selector üzerinden çözülür; gerekli metin için `notes_inline_for` seçimi vardır ve kapasitesi yetmiyorsa reddedilir.
3. **Doğrudan citation roots:** en fazla 16. Observation/comparison/audit görünürlüğü top-level zorunlu citation listesiyle aynı şey değildir. Refuted iddialar veya karşı kanıtlar listeden düştüğü için kaybolmaz.

Ham kayıtlar, özgün top-level/claim citation alanları ve model metni değiştirilmez. `resolve_capacity_ref` yalnız hash'i doğrulanan yerel journal alanlarını okur; keyfi dosya/ağ erişimi yoktur. Referanslaştırılmış metin absent/verified kabul edilmez. Genel proof veya model doğruluğu türetilmez.

Yeni politika yalnız opt-in altı fonksiyon/üç finite input workflow'u içindir. `/1`–`/3` projeksiyonları, eski context-policy ve receipt sözleşmeleri yeniden yorumlanmaz. Normal Responses, GUI, rol factory ve SDK production block aynı kaldı.

## Exact ve predictive ölçüm

Eski `fd265dc87c6f482d8e1a6b2162c1eea5` veritabanı **read-only/immutable** açıldı; eski request gerçekten gönderilmedi ve run resume edilmedi.

| Ölçüm | Sonuç |
|---|---:|
| Eski `/3` mandatory Critic girdisi | 15.567 bayt |
| Aynı tarihsel veri, yeni `/4` exact preview | 10.542 bayt |
| Azalma | 5.025 bayt (%32,3) |
| İzinli giriş | 14.848 bayt |
| Planner predictive üst sınır | 14.347 bayt |
| Analysis predictive üst sınır | 14.340 bayt |
| Review predictive üst sınır | 14.390 bayt |
| Critic predictive üst sınır | 14.890 bayt — **BLOCKED** |

Preview görünür ID'leri: `[1, 11, 17, 23, 29, 35, 41, 49, 63, 65, 67, 69, 71, 73, 80]`. Direct roots: `[11, 17, 23, 29, 35, 41, 80, 63, 65, 67]`. Tam yerel closure **82 kaynak / 24 completed receipt** içeriyor. Observation #63=45, #65=93, #67=129 ve refuted comparisons #69/#71/#73 görünür kaldı. Yanlış model iddiaları düzeltilmedi veya yeni verified claim'e dönüştürülmedi. Eski 350 tarihsel artefaktın SHA256'sı aynı.

Bu exact preview yeni generation'ın sığacağını kanıtlamaz. Predictive hesap gerçek goal, TaskContract, role-policy, aynı authoritative schema/serializer, case hash ve implementation hash'e bağlıdır. Unicode/escaping, schema maksimum model metinleri, Analysis ve Review'in toplam altı typed claim/comparison'ı, üç observation, bütün görünür model kararları ve doğrudan root genişlikleri hesaba katılır.

Yeni politikanın açık kapıları: 23 görünür kart, Ghidra kart grubu 3.600 serialized bayt, audit grubu 900 bayt, diğer sabit markerlar için 400 bayt, evidence ID üst sınırı 1024. Sonuncusu yalnız exclusive fresh SQLite + bounded run kabul sürücüsünde kullanılır; büyük/shared ID alanında kısa ID varsayılmaz ve varsayılan 64-bit aralık bu kapasitede bloklanır. Daha büyük raw native/audit veri saklanır, kırpılmaz; sonraki inference yerel olarak reddedilir. Büyük/başka workflow için genel kapasite garantisi ilan edilmez.

Planner'ın schema-izinli nonempty claim'i mevcut analytic-ref admission'dan geçemediğinden continuation envelope'unda Planner claim yoktur; karar şeması daraltılmadı. Analysis/Review/Critic öncesi altı task-bound Ghidra observation koşulu ayrıca kontrol edilir. Gerçek future verinin bound/envelope'u aşması `predictive_bound_violation` veya ilgili kapasite reddidir; tahmini üst sınır körlemesine başarı sayılmaz.

## Negatif admission ve recovery

`decision_admission_rejected` + mevcut `RunCoordinator.once` checkpoint/operation receipt kullanılır. `inference_issued=false`, provider/usage=null, model-call/token rezervasyonu ve HTTP POST=0 kalıcıdır. Kayıt sonrası SIGKILL olursa aynı completed negatif sonuç reconcile edilir; model çağrısı yapılmaz. Issued witness varsa bu sonuç negatif admission'a çevrilemez. Genel unknown recovery gevşetilmedi.

Son kaynakla kalıcı scripted kanıtlar:

| Senaryo | Sonuç |
|---|---|
| Admission checkpoint sonrası SIGKILL | Bilinen negatif, model/token/native=0; tekrar yayın/dispatch yok |
| Analysis provider beklerken SIGKILL | Unknown/paused; otomatik yeniden istek ve negatif admission yok |
| Adjudication checkpoint sonrası SIGKILL | Dört scripted rol/six native stub korunarak tamamlandı; iki ayrı completed offline replay tüm semantic snapshot/rezervasyonları aynı tuttu |

Duraklatılmış bir görevin yeniden açılması mevcut `active_ms` window ve recovery checkpoint muhasebesini ilerletebilir. Bu, sıfır yeni model/token rezervasyonundan ayrı raporlanmıştır. Negatif/unknown resume, completed workflow replay'i olarak sunulmadı. Scripted native stub'lar gerçek Ghidra değildir. Test binary decode/evaluation, zararsız derlenmiş fixture üzerinde deterministiktir; canlı native kabul sayılmaz.

## Regresyon

Son sabit kaynak: **96 suite / 1577 test; 1575 geçti, 2 mevcut Codex canlı-test skip, 0 başarısız.** Source pin değişmedi. Yeni capacity paketinde 24 test var: maksimum Unicode/metin/claim, citation 17 reddi, byte sınırı -1/0/+1, required metin, unsupported/conflict, foreign/hash/selector bozulması, envelope ve ID sınırı, gerçek coordinator SIGKILL ve process replay.

İlk dar denemelerde test sürücüsü SQL kolon adı, overly strict paused snapshot beklentisi, 5 saniyelik fixture deadline ve fixture evidence-limit kurulumu hataları görüldü; başarısız loglar korunuyor. Test window'u 30 saniye yapıldı (üretim/live window'u değişmedi). Negatif/unknown kontrolünde gerekli model/token/evidence invariant'ları, completed replay'de tam snapshot eşitliği denetleniyor. ID boyut hesabındaki decimal-boundary eksikliği muhafazakâr olarak düzeltildi. İlk tam koşuda source değiştiği için 1576 testte hata çıkmasa da temiz final baseline kabul edilmedi; tüm paket yeniden çalıştırıldı.

## Dosyalar ve kanıtlar

Kaynak değişiklikleri: `app/rea_context.py, app/rea_durable_analysis.py, app/rea_llm_orchestration.py, app/rea_multistage.py, tests/multistage_live.py, tests/test_context_capacity.py, tests/test_multistage.py`.

Tek manifest: [ANKARE-CONTEXT-CAPACITY-EVIDENCE.json](ANKARE-CONTEXT-CAPACITY-EVIDENCE.json).
Ham kayıtlar: `/home/poyrazhkc/Documents/Codex/2026-10-26/kanka-imdi-bizim-githubda-rehkc-adl/work/ankare-context-capacity-20261120`. İçerik: final source archive/pin, gerçek-case certificate, salt okunur historical preview, iki full-run log grubu, scripted SIGKILL SQLite'ları ve replay snapshot'ları, hash koruma listesi. Candidate case dosyaları modelsiz hazırlıktır; hiçbirinde live RUN/state.sqlite/started yoktur.

## Kalan sınır ve teknik değerlendirme

Gerçek dört rol/Ghidra/final adjudication kabulü **yapılmadı**; dolayısıyla bu paket için gerçek completed offline replay iddiası yoktur. Canlı çağrılar: local=0, cloud=0, Ghidra=0, kabul decoder/evaluation=0, rezervasyon=0. Eski run'ın final/assessment/goal durumu değiştirilmedi.

Temel kalan engel, sonlu workflow için bile tüm izinli geleceğe güvenli kapasite sertifikasının mevcut 16.384/1.024 istemci bütçesine sığmaması. 42 baytı görmezden gelmek veya raw metni rastgele kesmek uygun değildir. Yeni bir optimizasyon/deney zinciri başlatılmadı. Daha genel akışlar için doğrulanmış, typed görünür veri sözleşmesinin genişletilmesi ayrı yetki ve kabul gerektirir; bu uygulama arbitrary büyüyen history'yi sınırsız model context'i yapmaz.

REHKC 0.4.0, LM Studio model/ayarları, OAuth, turnuva, VM/snapshot/ağ ve Procmon üzerinde işlem yapılmadı. LM Studio yalnız yüklü katalog GET ile okundu. Mevcut modelin 47.360 loaded context'i değiştirilmedi; bu case'in client context'i 16.384'tür.
