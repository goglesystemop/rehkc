# AnkaRe — Dinamik context ve kalıcı kanıt geri çağırma / İlk uygulama

2026-11-20; dal feat/local-orchestration-core; HEAD 4a328ed.
Commit/push yok. Önceki güvence: [ANKARE-ASSURANCES-PHASES.md](ANKARE-ASSURANCES-PHASES.md).
Kanıt kökü: `work/ankare-context-20261120/`.
Manifest: `ANKARE-DYNAMIC-CONTEXT-EVIDENCE.json`.

## Sonuç ve üretim sınırı

Mevcut LlmAnalysis karar-input checkpoint'i, EvidenceStore, RunCoordinator ve
bütçeler üzerinde açık opt-in deterministik retrieval uygulandı. Yeni SQLite,
vektör DB, hafıza servisi, scheduler, router, embedding veya LLM özeti yok.
Yeni rea_context.py yalnız mevcut kayıtların seçim/manifest/özet yardımcılarıdır.

Normal davranış opt-in verilmedikçe son kayıtlar yaklaşımıyla devam eder. Normal
Responses/SDK transport/factory, GUI, Thinking kilidi ve SDK production block
aynı kalır. Bu çalışma SDK'yı genel role factory'ye açmaz ve sunucu enforcement
kanıtı üretmez. Gerçek yerel/bulut inference, model yönetimi, yeni canlı motor/laboratuvar
dispatch, OAuth refresh, VM ve Procmon işlemleri bu tur **0**. Tam regresyonun
mevcut yerel compiler/objdump doğrulayıcı testleri bu canlı dispatch sayısına dahil
değildir; kendi zararsız fixture dosyalarını kullanırlar.

Yeni kabul örnekleri gerçek SQLite, mevcut coordinator ve gerçek worker SIGKILL
kullanır. Model ve analiz gözlemleri **scripted fixture**'dır. Test hedefi inert
baytlardır; ELF etiketi gerçek decompilation kabulü anlamına gelmez. Yeni Ghidra
veya model doğrulaması yapılmış gibi sunulmaz. Gerçek olan burada retrieval,
kalıcılık, citation/admission ve süreç kurtarma davranışıdır.

## Opt-in kullanım

Mevcut durable CLI'ye `--dynamic-context` eklenir. Aynı bayrak resume sırasında
da immutable konfigürasyonu oluşturmak için gerekir. Örneğin mevcut geliştirme
komutundaki diğer target/provider/model/TaskContract parametreleri aynı kalırken
`--durable --dynamic-context` kullanılır; resume'da aynı RUN_ID ve konfigürasyon
korunur. Bu tur böyle bir gerçek model komutu çalıştırılmadı.

Programatik kullanımda coordinator configuration'a rea_context.POLICY kopyası
`context_policy` alanında eklenir. Sürüm veya alanlar uyumsuzsa ret vardır;
legacy'ye sessiz düşüş yoktur. GUI'ye yeni kontrol eklenmedi.

Bu ilk lane doğrudan durable kararlar içindir. Mevcut role-assigned modeller
aynı altyapıyla bütçelenebilir; seçili rolün adapteri kullanılır. DecisionRouter'ın
ayrı child/mirrored frozen_input yolu ile quality-routing bu opt-in sürümde
etkinleştirilmedi. CLI bu kombinasyonları reddeder; programatik çağrı da fail-closed
kalır. Eski routed/quality davranışları opt-in olmadan korunur.

## Seçim, kapsam ve provenance

POLICY: rea.context-policy/1, relevance-v1, en fazla 24 normal aday; zorunlu
kanıtların provenance/dependency closure'ı bu normal aday sınırına feda edilmez.
İçerik bütçeye sığmazsa inference öncesinde kontrollü ret olur.

- TaskContract ve required_refs zorunludur. Zorunlu kaydın yerel parent zinciri
  de korunur. Eksik/noncausal/yabancı parent ve eksik referans reddedilir.
- Fonksiyon/normalize edilmiş hex adres, argüman dizisi, hedef modül adı ve
  dependency ilişkileri yapısal alanlardan okunur. Serbest model talimatları
  authority veya query komutu sayılmaz. Test fonksiyonlarına özel kural yoktur.
- Aynı role göre deterministik sayısal skor ve gerekçeler üretilir. Zorunlu veya
  dependency +10000, fonksiyon/adres +180, aynı girdi +100, modül +35,
  zorunlu parent bağlantısı +40; ilgili doğrudan gözlem +50. Validation/comparison
  Critic/Analyst Review'de +95, diğerlerinde +45; ilgili başarısız yöntem Planner'da
  +90, diğerlerinde +65; refuted/contradicted/failed bulgu +100 alır. İlgisiz
  validation/failure daha düşük puanlıdır. Eşitlikte yeni ID önce gelir.
- Seçim aynı run ve aynı target'ın mevcut EvidenceStore.read sorgusundan yapılır.
  Payload digest kontrolü mevcut reader'da korunur. Opt-in provenance=True ve
  through=high_water görünümü yeni mağaza veya tablo değildir.
- Uzak worker'ın nested RUN_ID'si yerel scope kimliği sayılmaz. Mevcut LabTools._import
  tarafından aynı yerel run/target'a atomik alınan kayıtlar dışlanmaz. Local import
  receipt ve parent zinciri korunur. Import testi gerçek import writer'ını, önceden
  authenticated kabul edilen scripted packet ile kullanır; yeni ağ/auth kabulü değildir.

İlk sürüm typed ilişki skorlamasıdır; bütün binary semantiğini anlayan arama,
CFG/data-flow indeksi veya genel contradiction solver değildir. İlgili karşı
gözlemler ve refutation/comparison kayıtları kaybolmasın diye önceliklendirilir;
seçici yeni bir doğruluk verdict'i üretmez. Seçilmemiş kayıtlar silinmez.

## Manifest ve immutable karar girdisi

Mevcut `decision-response/decision/<role>/<position>/input` checkpoint'i inputs,
schema, context_manifest ve context_manifest_sha256 taşır. Yeni manifest:

- Algoritma/policy sürümü; rol, RUN_ID, target ve TaskContract hash'i; logical task.
- Seçim anındaki evidence high-water mark.
- Sıralı kaynak ID/payload SHA256'ları, parent'lar, skorlar ve seçim gerekçeleri.
- Mevcut LlmAnalysis.snapshot projeksiyonundaki kesit sınırı/truncated bilgisi ve
  projekte edilen excerpt hash'i. Kesit sınırı raw JSON dosyasının byte offset'i
  değildir; projector kimliği ve tam kaynak hash'i birlikte saklanır.
- Model adapter hash'i, istemci/yüklü/ilan edilmiş context ayrımı, çıkış rezervasyonu,
  güvenlik payı, kullanılan serialized input boyutu ve gerçek mesaj/schema hash'i.
- Mevcut issue checkpoint'inin beklenen rezervasyonu; ayrıca rezervasyon yapılmaz.
- Kaynaklara bağlı yapılandırılmış yerel çalışma özeti.

Mevcut once transaction'ı input ve manifesti atomik commit eder. Kaynak/manifest,
TaskContract, adapter/bütçe ve gerçek serialization doğrulanmadan model issuance'a
geçilmez. Kalıcılaştırma hatası testinde model çağrısı 0 ve model rezervasyonu 0'dır.

Aynı logical kararın resume'u önce bu checkpoint'i okur. Retrieval/skorlama tekrar
çalışmaz; yalnız pinned kaynaklar aynı high-water sınırında doğrulanıp mevcut
projector ile kesitleri karşılaştırılır. Sonradan eklenen kayıtlar aynı girdiye
girmez. Yeni karar yeni watermark ile seçim yapabilir.

Opt-in mesajları canonical key ordering kullanır. İlk SIGKILL testinde SQLite
checkpoint JSON sıralaması yüzünden aynı sözlük farklı message string'i üretmişti;
bu gerçek yeni-lane kusuru canonical serialization ile giderildi. Legacy mesaj
biçimi değiştirilmedi. İlk hata logları korunur.

Varsa mevcut tek repair'in promptu, temel context manifestini değiştirmeden ayrı
`context-request-<attempt>` checkpoint'inde gerçek mesaj/schema hash'i ve bütçe
kontrolüyle bağlanır. Retry/repair/fallback sayıları genişletilmez. Yanlış girdi,
fonksiyon, motor, citation ve authoritative schema kontrolleri aynıdır.

## Bütçe ve aktarım

RoleModels'ta ortak minimum yerine gerçek seçili role ait adapter context/output
sınırı kullanılır. Pinned role-policy metadata'sı varsa validate_profile üzerinden
yüklü ve ilan edilmiş context ayrı kaydedilir; yoksa loaded/max alanları unknown
(null) kalır. Client sınırı, modelin advertised maksimumuna büyütülmez.

İlk muhasebe ihtiyatlı serialized UTF-8 byte ölçümüdür, kesin tokenizer değildir.
Talimatlar, tam şema, TaskContract ve seçilen kanıtlar ölçülür; output reservation ve
512 byte güvenlik payı ayrılır. Thinking/hard-cap'ten varsayımsal boşluk kazanımı
**0**'dır. Adapter'in kendi wire/transport guard'ları ayrıca geçerlidir.

Input manifestindeki reservation, mevcut decision issue/RunCoordinator bütçesinin
beklenen tüketimini gösterir; ikinci ledger yoktur. Repair'e de aynı bütçe uygulanır.
Zorunlu içerik sığmıyorsa sessizce referans veya TaskContract silinmez.

CloudConsent değiştirilmedi. Retrieval sonucu evidence aynı mevcut project/check
akışından geçer. Scope izni olmadan TaskContract/şema aktarımı reddedilir; excerpt
izni yoksa içerik withheld kalır. Manifest ve yerel çalışma özeti otomatik olarak
buluta aktarılmaz ve yeni aktarım yetkisi oluşturmaz.

## Yapılandırılmış çalışma özeti

Manifestteki working_state; tamamlanan task/receipt'leri, modelin bildirdiği açık
soruları, failure/refutation/comparison kayıtlarını, bekleyen task state'lerini ve
kalan mevcut bütçeyi tutar. Her bulgu evidence_refs; journal task bilgileri task ID
ve spec hash'i taşır. Working_sources ilgili kaynak hash/parent'larını pin'ler.

Özet independent_evidence=false'dur. Modelin insufficient bildirimi doğrulanmış
bir eksiklik diye sunulmaz. Tamamlanmış task, yeterli kanıt veya goal_verified
anlamına gelmez. Uzun listeler 16 satırla sınırlanıp truncated olarak işaretlenir;
asıl kaynağa dönüleceği ID'lerle korunur. İlk sürüm bu özeti yerel manifestte tutar;
LLM özeti veya yeni bulut projection alanı açılmaz.

## Kalıcı retrieval ve replay örneği

`selection/`, RUN_ID **e27d59597cf84612851062e80f8549cb**:

- TaskContract #1, inert ELF header fixture #2.
- Eski transform(4) gözlemi #3; çelişen #4; refutation #5; başarısız yöntem #6.
- Ardından 1000 ilgisiz gözlem, son kaynak ID #1006.
- Üç rol de #3/#4/#5/#6 kayıtlarını geri çağırdı; source hash/gerekçeler manifestte.

| Rol | Watermark | Seçilen kayıt | Kullanılan byte / limit | Manifest SHA256 |
| --- | ---: | ---: | ---: | --- |
| Planner | 1006 | 21 | 15006 / 15104 | 1e102e7640b02df6612d1bac624a2316edecca73be7ed497324da1efaf485aaa |
| Analysis | 1009 | 19 | 15005 / 15104 | a9663c1b792401e2b41e71284166a43c880109f1d1dd85f1996302bfdbe44b63 |
| Critic | 1012 | 15 | 14931 / 15104 | fa2a22a5fbd9e1d18f2bacadd7b7585a262f1fb5bad1a819547f5abd4d097052 |

Son evidence sayısı 1015. Üç scripted karar çağrısı vardır; gerçek inference 0.
Aynı run üzerinde üç rol iki kez completed replay edildi. Snapshot, task/attempt,
evidence/import/checkpoint hash/sayıları ve rezervasyonlar değişmedi. Yeni seçim,
model, HTTP veya native dispatch oluşmadı.

## Gerçek süreç kesintisi, scripted inference

| Sınır | RUN_ID | Sonuç |
| --- | --- | --- |
| Input manifest commit sonrası, issuance öncesi | 032b09f2883847b989bce24fa5127611 | Aynı manifestten bir kez scripted dispatch |
| Scripted provider in-flight | bcd7ee51aca149c889752c65d1663ffe | Unknown korunur; kayıp yanıt üretilmez; ikinci dispatch yok |
| Outcome commit sonrası, parent receipt öncesi | d9814430a12346648dc312521eba2dd2 | Kayıtlı karar kullanılır; ikinci dispatch yok |

Her testte yalnız kendisine ait worker SIGKILL ile öldürüldü. Araya yeni evidence
konduğunda eski manifest aynı kaldı. Toplam scripted dispatch her senaryoda 1;
model rezervasyonu 1, token rezervasyonu 34304. Yeni coordinator penceresi ve
parent compute recovery mevcut active_ms/attempt bütçelerini tüketir; bunlar
model inference'ın yeniden gönderilmesi değildir.

Kalıcı kabul sürücüsünün strace connect izinde **0 connect** bulunur. Bu sınırlar
LM Studio'da gerçek inference sırasında kesinti kabulü olarak sunulmaz.

## Testler ve koruma

Yeni paket **30/30**: bin kayıtta relevance, deterministik hash/sıralama, role
öncelikleri, adres/modül/girdi, olumsuz/çelişkili bulgular, hedef/run ve bozuk
kanıt, resmi import writer, checkpoint failure, üç SIGKILL sınırı, yeni kanıt/eski
karar ayrımı, completed replay, scope/citation/CloudConsent, repair hash'i,
loaded/client/max context ve legacy checkpoint biçimi.

İlk 25 testlik koşumda canonical serialization kusurunun yanı sıra bir fixture
30 required_refs ile mevcut 16 referans admission sınırını aşmıştı. Test, kabul
sınırını değiştirmeden 16 büyük zorunlu kaynakla bütçe reddini doğrulayacak şekilde
düzeltildi. İlk başarısız log korunur. Testler başarı sayısı için validator veya
admission gevşetilerek geçirilmedi.

Sabit son kaynakla tam Linux/offscreen paket: **90 suite, 1465 test; 1463 başarılı,
0 hata, 2 mevcut skip**. Skip'ler Codex native probe block'larıdır. Windows/Procmon
isimli paketler fixture regresyonudur; VM/gerçek Procmon kullanılmadı.

Kaynak değişiklikleri:

- app/rea_context.py: yeni saf retrieval/manifest/özet helper'ı; kalıcı sistem değil.
- app/rea_llm_orchestration.py: explicit policy/CLI, seçiciye snapshot projeksiyonu,
  input checkpoint entegrasyonu, frozen-first resume ve role bütçesi.
- app/rea_orchestrator.py: aynı read API'sine opt-in watermark/provenance görünümü;
  varsayılan dönüş şekli ve payload doğrulaması aynı.
- tests/test_dynamic_context.py; bu rapor ve manifest.

Eski evidence/receipt/config belgeleri migrate edilmedi. Code/config pin aynı
katılıkla çalışır: eski run yeni kaynak sürümüne otomatik taşınmaz. Eski kayıtların
salt okunur incelenmesi ve aynı kod/config ile completed replay sözleşmeleri
korunur. Koruma karşılaştırmasının hash/sayıları manifesttedir.

## Teknik sınırlar ve tercih

1. Read/validate hâlâ aynı run'ın bounded evidence'ını tarar; yeni retrieval indeksi
   yoktur. Mevcut 4096 kayıt/64 MiB run sınırları kaldırılmadı. Milyon kayıt veya
   saatlerce soak kanıtı değildir.
2. Skorlar deterministik ilk sürüm kurallarıdır; en iyi context'i her program için
   bulduğu iddia edilmez. Yalnız ilgili typed yapı ve kayıtlı verdict'lerle çalışır.
3. Kesitler mevcut projector'dan gelir ve açıkça truncated'dır; büyük artefaktları
   doğrudan modele sınırsız açma veya adaptive multi-pass retrieval yoktur.
4. Context-policy /1 frozen-input içindir. Child-model routing/mirroring ve daha
   geniş hybrid/holdout context'leri bu opt-in yol için ayrıca tasarlanmalıdır;
   mevcut holdout gizleme/authority kuralları atlanmaz.
5. Gerçek karma/model zincirinde yeni context canlı kabulü yapılmadı. SDK production
   admission, GUI Thinking ve provider enforcement sınırları aynen durur.
6. Code-version migration, görevler arası otomatik öğrenme ve yeni bütçe onayı
   bu paket kapsamında değildir.

Tercih, seçimi yeniden hesaplamak yerine karar anını replay etmektir. Özetin
kaynak ID'lerinden bağımsız otoriteye dönüşmemesi ve failed/unknown kayıtların
silinmemesi daha önemlidir. Sonraki adım gerekirse mevcut kesit/artefakt erişimi
üzerinde dar iyileştirme olmalıdır; bu tur yeni araştırma, inference deneyi veya
altyapı başlatılmadı.

LM Studio/model ayarları, OAuth, turnuva, kurulu REHKC 0.4.0, VM'ler, snapshot/ağ
ve Procmon korundu. Commit/push yapılmadı.
