# AnkaRe — SQLite hazır-olma düzeltmesi ve yalnız Gemma işlev kontrolü

17 Kasım 2026. Başlangıç HEAD `4a328ed`, dal `feat/local-orchestration-core`.
Commit/push/deployment yapılmadı. Önceki geliştirme değişiklikleri ve 919/922
kayıtları silinmedi. Bu kontrol bir model turnuvası veya performans karşılaştırması değildir.

## SQLite kök neden ve kalıcı düzeltme

`EvidenceStore` önce dosyayı ve `evidence` tablosunu oluşturup commit ediyordu.
Ardından `TaskStore` durable tablolarını ve ek migration'ı oluşturuyordu. Önceki
DDL scriptinde açık transaction yoktu; tablolar parça parça görünür olabiliyordu.
Değerlendirme ekranı dosya mevcut olduğunda doğrudan `durable_runs` sorguluyor,
üstelik yalnız ValueError/OSError yakaladığı için ham SQLite OperationalError
Qt timer callback'inden dışarı çıkıyordu.

TaskStore şema oluşturma, indeksler ve mevcut additive `document_sha` migration'ı
artık tek **BEGIN IMMEDIATE → COMMIT** içindedir. Hata bütün yeni DDL'yi rollback
eder. Mevcut evidence/import/task verileri silinmez. Okuyucu aynı readonly SQLite
snapshot'ında önce journal tablo türlerini ve migration sütununu kontrol eder;
hazır olmadan durable tablo sorgusu çalıştırmaz. Tam şema yayımlandıktan sonra
run satırının oluşturulmasını da bekler.

`read_report(initializing=True)` yalnız aktif istemci başlatılırken tanınan boş/
evidence-only/eksik şema için pending döndürür. İşlem bittiğinde veya mevcut kayıt
elle açıldığında varsayılan strict okuma kullanılır: eksik migration, yabancı DB,
bozuk dosya ve geçersiz provenance hata olarak raporlanır. Okuyucu migration
çalıştırmaz. Keyfî sleep, hata yutma veya eski kayıtları yeniden oluşturma yoktur.
Karşılaştırma ekranı da henüz tamamlanmamış kayıtları kabul etmez.

Model çağrısı olmadan: **931/931** tam otomatik regresyon ve ayrıca **4/4**
işlev/turnuva ayrımı testi geçti. Dokuz yeni SQLite testi gerçek SQLite ile
boş dosya, evidence-only, şema hazır/run henüz yok, DDL görünürlüğü, rollback,
legacy import migration'ında satır koruma, eşzamanlı initializer, bozuk/yabancı
DB ve GUI timer yarışını sınar. Önceki test dosyalarının beklentileri gevşetilmedi.

## Model ve kaynak sınırları

LM Studio gerçek API anahtarı/instance kimliği **gemma4-12b**; katalogda
`gemma4:12b` yoktur. Sağlayıcı `lmstudio`, transport `/v1/chat/completions`,
origin `http://127.0.0.1:1234`. Kullanıcının yeniden hazırladığı Gemma oturumu
**47104 context / parallel 1** ile kullanıldı; bu ayarlar değiştirilmedi.
İstemci güvenli giriş bütçesi ayrı olarak 8192, ikinci normal koşuda 16384'tür;
47104 sınırının tamamının test edildiği iddia edilmez. Başka modele inference,
model değişimi, bulut, download veya unload çağrısı yapılmadı.

Başta model yüklü değildi; salt okunur bellek tahmini 8K/full-GPU için 8.33 GiB
verdi. 16 GiB VRAM'de yeterli boş yer görüldü. Gemma yükleme denemesinden sonra
kullanıcı Dolphin'i kendisi kaldırdığını ve Gemma'yı yeni ayarlarla hazırladığını
bildirdi. Dolphin tekrar yüklenmedi; mevcut kullanıcı Gemma oturumu kullanıldı.
Canlı kaynak örnekleri `resources.jsonl` dosyalarında saklanır. Diğer uygulamalar,
LM Studio/SSH/IDA servisleri, VM/snapshot/ağ veya Procmon değiştirilmedi.

## Turnuvadan fiziksel ve mantıksal ayrım

Yeni `--functional-only` bayrağı değerlendirme yolunda tek yerel profil zorunlu
kılar. Sonuç türleri `model_function_check` / `model_function_finished`, origin
`functional_validation` olur. Bu veriler öneri/sıralama üretmez ve comparison
birleştirmesine kabul edilmez. Normal görev CLI'sinde aynı bayrak model-switch,
quality-policy ve cloud fallback seçeneklerini reddeder. Planner/Analysis/Critic
aynı Gemma adapter'ını kullanır.

Kontrollerin bütün state/log/kanıtları ayrı
`work/ankare-gemma-function-20261117/` kökündedir. Normal görevlerdeki pasif
`model_outcome` satırları da bu koşulda functional_validation olarak etiketlenir;
gerçek-görev öğrenme verisi veya turnuva puanı olarak kaydedilmez. Önceki turnuva
çalıştırıcıları başlatılmadı. Çalışan görevlere yeni model testleri eklenmedi.

## Canlı KDE ve kontrol sonuçları

Tek-model işlev kaydı RUN_ID **64e4fd5d7d354388b7ed962c4d5b3929**.
Gerçek exposed KDE/Wayland Qt pencereleri, QTest tıklamaları ve Qt dosya seçici
kullanıldı; offscreen veya insan tıklaması/portal testi olarak karıştırılmamalıdır.
Ghidra gerçek ELF'te üç fonksiyonu okudu, bağımsız objdump oracle'ı çalıştı;
hedef executable host üzerinde çalıştırılmadı. Test-owned Ghidra pool temizliği
doğrulandıktan sonra yalnız işlev-test worker'ına iki gerçek SIGKILL uygulandı:
inference receipt'i ve ilk tamamlanmış Analysis kontrolü sonrasında.
Aynı RUN_ID ile resume, iki tamamlanmış-run resume ve test kancası olmadan normal
GUI resume başarılı. SQLite evidence, task, receipt, checkpoint ve tüketim
snapshot'ları korunuyor. Gerçek Gemma yanıtı/araç çıktısı değiştirilmedi.

7 gerçek model cevabı, 3 Ghidra native dispatch'i, 5 bağımsız claim disassembly
kaydı var; resume bu sayıları artırmadı. İşlev ekranı ve aday önerisi ayrımı
kontrol edildi: işlev verisinden model adayı/sıralama üretilmedi.

Yedi koşuldan **4 geçti, 3 başarısız**; bu bayraklar sonradan değiştirilmedi:

- Planning 1/1: izinli checksum decompilation görevini seçti.
- Analysis 1/3: transform(4) doğru. classify(2) yerine classify(4), checksum(3)
  yerine checksum(1) için doğru sayısal sonuçlar verdi; istenen girdileri
  yanıtlamadığından iki kontrol başarısızdır. Başka girdinin doğruluğu hedefin
  doğrulanması sayılmadı.
- Critic 2/3: doğru iddiayı kabul ve kanıtsız kaynak yorumu iddiasını reddetme
  koşulları geçti. 15/18 durumunda Gemma `insufficient` diyerek 18'i doğru buldu;
  fakat mevcut bounded anlatı denetleyicisi “The claim asserts checksum(3)
  returns 15” alıntısını yeni bir 15 iddiası saydı. Bu **AnkaRe audit false
  positive** sorunu çözülmüş sayılmıyor. Raporlanan başarısızlık modelin doğru
  reddini yanlış bir model başarısızlığı olarak genellemek için kullanılmamalı.

## Normal görev yolu ve kalan sınırlamalar

İlk normal 8K istemci koşusu RUN_ID **e18523fc868a43a2aa7b1360209631bc**:
Planner/Analysis/Critic gerçek Gemma ile çalıştı; model ilk turda istenen Ghidra
yerine radare2 pdc seçti. Radare2 gerçek çıktı ve independent claim verdict'leri
kaydedildi. Sonraki Critic/Analysis istekleri konservatif istemci byte bütçesine
takıldı. Run partial olarak kapanıp `analyst_failed` kaydetti; Ghidra kabulü
başarısız sayıldı. İlk başarısız sonuç korundu. 47K model oturumu değiştirilmeden
ayrı 16K istemci koşusu başlatıldı; son sonuç companion manifestte saklanır.

Aynı Gemma'nın üç rolü oynaması bağımsız model doğrulaması değildir. Bağımsızlık
yalnız ayrı deterministik objdump/instruction evaluator kontrollerinin sınırlı
tek-girdi/ABI kapsamındadır; genel işlev eşdeğerliği veya orijinal kaynak geri
kazanımı kanıtlanmaz. IDA/x64dbg/Frida/VM/Procmon bu tur çalıştırılmadı. Ghidra,
radare2 ve objdump için yalnız gerçekten oluşan kanıtlar raporlanır.

### Son normal görev ve resume sonucu

16K istemci RUN_ID **ea2c43a74e774260bbd2a7f23a67ab31** completed/partial kapandı.
Üç rol gerçek Gemma cevapları üretti. İlk yanlış 0 iddiaları bağımsız decoder
ile reddedildi; Critic 19'u buldu. Doğal `missing_required_causal_refs` cevabı
mantıksal kararın tek repair hakkıyla düzeltildi. Model değişimi yapılmadı.
Model yine radare2 pdc seçti; açık Ghidra isteğini yerine getirmediği için ikinci
Ghidra-seçimi kabulü de **başarısız** bırakıldı. 8K ilk başarısız koşu veya bu
16K koşu silinmedi, kararları yeniden yazılmadı. Ghidra entegrasyonu ayrı gerçek
tek-model işlev akışında, radare2 entegrasyonu iki normal görevde doğrulandı.

Her iki tamamlanmış partial normal kayıt aynı RUN_ID ile ayrıca ikişer kez
resume edildi: model/araç/decoder çağrıları ve kanıt/tüketim snapshot'ları sabit.
8K sayaçları 5 inference / 1 radare2 / 5 decoder; 16K sayaçları 6 / 1 / 5.
Normal görev yolunda değerlendirme/capability endpoint çağrısı **0**;
`model_evaluation_result`, `model_evaluation_finished` ve `model_function_check`
kaydı **0**. Sadece amaçlı işlev testine ait pasif `model_outcome` metadata'sı var.

### Sayılar ve korunmuş kayıtlar

- Model kullanmayan regresyon: 931 tam paket testi + 4 ayrı isolation testi =
  **935 başarılı, 0 başarısız, 0 skipped**.
- Canlı sınırlı rol koşulları: **4 başarılı, 3 başarısız, 0 skipped**. Bu koşullar
  turnuva puanı değildir; yukarıda model kapsam hatası ve audit false positive
  ayrı açıklanmıştır.
- Canlı altyapı: tek-model KDE/iki SIGKILL/resume senaryosu ve iki partial normal
  kaydın tekrarsız resume senaryoları başarılı. Normal Ghidra motor-seçimi için
  iki deneme de başarısızdır; beklentiler değiştirilmedi.
- IDA/x64dbg/Frida/VM/Procmon bu görevin kesin sınırları nedeniyle kapsam dışıdır;
  çalıştırılmış veya başarılı test sayısına eklenmez.
- Önceki 919/922 kayıtlarından hash'lenen **124 dosya değişmedi**.
- Kurulu 0.4.0'ın **104562** içerik/izin/symlink girdisi değişmedi.
- Kullanıcının hazırladığı Gemma instance/config metadata'sı test sonrasında aynı.
  Canlı ekran kontrolünde en düşük MemAvailable yaklaşık **7.29 GiB**, boş VRAM
  **6.22 GiB**. Normal kontrolün ek nokta ölçümünde yaklaşık **4.47 GiB**
  MemAvailable vardı. OOM deneyi yapılmadı, uygulama kapatılmadı.

Bu tur doğrudan değişen temel dosyalar: `rea_task_store.py` (atomik schema/migration),
`rea_model_evaluation.py` (readiness + functional-only ayrımı),
`rehkc_model_evaluation_ui.py` (hazır olmayan DB'yi sorgulamama, strict hata ve
ayrı işlev etiketi), `rea_llm_orchestration.py` ve `rea_model_outcomes.py`
(tek-model işlev modunda fallback yasağı ve eğitim verisinden ayıran origin).
Yeni SQLite/isolation regresyonları ve Gemma-only opt-in işlev yardımcıları ayrı
test dosyalarındadır. Önceki rol değerlendirmesi çalışma ağacı korunmuştur.

Açık kalanlar: Gemma'nın istenen girdiyi/motoru izlememesi, mevcut anlatı
denetleyicisinde alıntılanarak reddedilen sayısal iddianın yanlış pozitif olması,
47K context'in tamamının stres testi ve genel program eşdeğerliği. Hiçbiri
SQLite düzeltmesinin başarısı veya bütün analizin doğrulanması diye sunulmadı.
Çalışma ağacında tutuldu; **commit, push veya kurulu sürüm güncellemesi yapılmadı**.
