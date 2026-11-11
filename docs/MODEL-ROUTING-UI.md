# Geliştirme ekranında kontrollü model geçişi

Başlangıç: `3a15ca8`, `feat/local-orchestration-core`, 11 Kasım 2026.
Kurulu 0.4.0'a deployment veya GitHub push yoktur.

## Kullanım ve sözleşme

Otonom analiz → Amaç odaklı statik analiz ekranında **Geçiş politikası seç…**
ile mevcut `rea.decision-routing/1` JSON'u seçilir. Ana model mevcut alanlarda
kalır. Alternatiflerin sağlayıcı/model kimliği, Planning/Analysis/Critic rolleri,
operatör önceliği ve ortak bütçeler gösterilir. Tam politika editörü veya otomatik
model kalite sıralaması eklenmedi. Politikayı kaldırmak eski tek-model yolunu korur.

`decision_policy()` aynı CLI doğrulayıcısıdır. Yeni router/store/scheduler yok.
Göreve özel private `decision-policy.json`, run.json içindeki normalize politika
ve fingerprint ile sabitlenir. CLI `--decision-policy` ile çağrılır. Politika
sonradan değiştirilirse devam reddedilir; code/config/target/model pin'leri aynıdır.
Eski run.json kayıtları desteklenir. Politika ve eski cloud_model alanı birlikte
kullanılamaz. Hedefe özel cloud consent hash'i kontrol edilir; OAuth secret'ları
kopyalanmaz veya gösterilmez. Bu geliştirmede yeni login/credential editörü yoktur.

Model geçişleri sekmesi kalıcı model-router olaylarını, model hatalarını, Critic
kalite/audit kanıtlarını, tüketilen ortak bütçeyi ve ilişkili child run kimliklerini
salt okunur gösterir. Ham model cevabı doğrulanmış program gerçeği sayılmaz.
İlgili kanıt satırının ayrıntısı mevcut Kanıtlar ve provenance sekmesindedir.

`rehkc_goal_state` tek goal root ve yalnız aynı hedef/path'e bağlı, config hash'i
geçerli decision-routing child'larını kabul eder. Child, parent'ın hash'i kontrol
edilen accepted assignment checkpoint'i, model kimliği ve logical karar/profile
anahtarıyla eşleşmelidir. Evidence hash'leri ve her run'ın causal parent bağlantıları
kontrol edilir. Başka run, orphan child veya değiştirilmiş assignment reddedilir.
Çocuk task adları child RUN_ID ile ayrılır; yeni yürütme yetkisi verilmez.

## Otomatik testler

İlk sandbox baseline'ında 888 testin socket gerektiren yedi paketi EPERM aldı.
Aynı 888 eski test uygun yerel socket erişimiyle geçti. Son kaynakta 58 paket,
**897/897** test geçti: dokuz yeni GUI/policy/linked-store regresyonu dahil.
Bu testler offscreen Qt ve scripted model fixture kullanır; canlı LLM değildir.
Yeni kontroller: private snapshot/argv, policy değişince launch reddi, eski bulut
alanı çakışması, normalize kayıt roundtrip, linked children, orphan/foreign child
reddi ve salt okunur inceleme. Önceki gerçek crash/model testleri de tam pakette
korunur. Güncel kaynak ve kanıt hash'leri evidence manifestindedir.

## Canlı KDE kabulü ve ortam teşhisi

`tests/routing_ui_live.py` görünür/exposed Wayland GoalDialog, QTest düğme
olayları ve gerçek Qt dosya seçici kullanır. KDE portal/human click testi değildir.
İlk iki deneme test yardımcısındaki protected QFileDialog.accept ve eksik import
hatalarıyla, analiz başlamadan durdu; düzeltildi. Üçüncü deneme model erişim
hatası kaydetti. Bunlar başarılı canlı analiz sayılmaz.

LM Studio mevcut HTTP sunucusu çalışıyor fakat katalogda yalnız embedding modeli
var. Yapılandırılmış model klasörü `/mnt/Ventoy` üzerinde EIO veriyor. Hiçbir model
indirilmedi. Okunabilir X9-Pro yedeğiyle indirmesiz import/yükleme denemeleri
başarısız oldu; test amaçlı symlink kaldırıldı ve downloadsFolder özgün değerine
geri alındı. Sunucu/oturum kapatılmadı; disk onarımı veya mount işlemi yapılmadı.

Ollama'da zaten mevcut `gemma4:12b` bulundu ve 16384 context ile hazırlandı.
`REA_GUI_TRANSPORT_TEST=1` kabul yolu gerçek LM Studio 400/receipted erişim hatasından
izinli Ollama adayına geçişi sınar. LM Studio ana modeli bu koşuda yanıt üretemez;
iki başarılı modelin kalite karşılaştırması olarak sunulmaz. Model/araç cevapları
bu modda değiştirilmez. Tek Ghidra procedure admission'ı entegrasyon kapsamıdır,
serbest strateji benchmark'ı değildir. Native executable çalıştırılmaz.

Alternatifin gerçek inference receipt'inden sonra yalnız GUI'nin test worker'ı
SIGKILL edilir. Aynı kayıt/RUN_ID ile resume, iki tamamlanmış-run resume ve offline
GUI okuması uygulanır. Model/decoder/native sayaçları ve SQLite snapshot'ları
karşılaştırılır; test-owned Ghidra pool cleanup ayrıca doğrulanır. Son gerçek
sonuçlar evidence manifestine kaydedilir; eksik/başarısız koşu gizlenmez.

Canlı cloud kabulü, yeni politika editörü, model indirme ve eski code/config'li
görevleri yeni sürüme migrate etme bu kapsamda yoktur. Genel hedef partial ve
`goal_verified=false` ise arayüz bunu sufficient/verified olarak yükseltmez.

## Son gerçek kabul sonucu

Dar statik açıklama amacıyla üç örnek **passed**. Model yanıtlarına hata
enjeksiyonu yapılmadı; başlangıç modeli gerçek LM Studio HTTP 400/erişim hatası
verdi, alternatif gerçek Ollama `gemma4:12b` yanıtları kullandı. İki başarılı LLM
arasında kalite geçişinin KDE kabulü bu ortamda **blocked** kalır. İlk geniş
sayısal amaçlı run `df695e40dda34484b3dab29476984983` sonradan geçersiz model
kanıt referansları ve kesilen model çağrısıyla `approval_required` kaldı; bütçe
ve güvenlik kuralları değiştirilerek tamamlanmış gösterilmedi. Daha dar amaçlar
ayrı run'larda çalıştırıldı; önceki başarısız kayıt korundu.

| Örnek | RUN_ID | İzlenen inference HTTP / decoder / Ghidra | Ghidra kanıtı |
|---|---|---|---|
| arithmetic | `030955e34bab4e3b97afd0b6799a4e7e` | 7 / 1 / 1 | #64 |
| branch | `b20a5ec4ddab43f3a2123e09685fb31c` | 7 / 2 / 1 | #64 |
| loop | `2e186626f9f44ac5b7dd453e78ae97f9` | 7 / 1 / 1 | #64 |

Tablodaki HTTP sayısı test hook'unda izlenen inference istekleridir; readiness,
katalog ve tüm bütçe rezervasyonlarının sayısı olduğu iddia edilmez. Gerçek
tüketim ve task/receipt kimlikleri manifestte ayrıca yer alır. Her run'da
Planning/Analysis/Critic için üç linked child vardır; native analiz ana run'dadır.
Alternatif response receipt'i sonrasında GUI test worker'ına gerçek SIGKILL,
aynı RUN_ID ile devam, iki ek tamamlanmış-run resume ve offline açılış başarılı.
Tamamlanmış native, inference ve claim decoder işlemleri tekrarlanmadı.
Tüketim, analiz tabloları ve mevcut kanıtlar korundu. Coordinator fence/acquisition
audit geçmişinin artması normaldir. Bütün sonuçlar `partial`, `goal_verified=false`.
Her test-owned Ghidra pool cleanup pozitif; mevcut servisler durdurulmadı.

Üç tamamlanmış kayıt ayrıca görünür KDE/Wayland pencerelerinde açıldı. Child
karar satırı QTest ile seçildi ve ayrıntı JSON'u gerçek evidence satırıyla aynı
çıktı. Bu aşamada model complete ve CLI launch işlevleri hata verecek şekilde
engellendi; worker açılmadı, SQLite snapshot değişmedi. Ekran görüntüleri ve
provenance kimlikleri manifestteki offline-kde-proof artefaktındadır.

Kullanıcının sağladığı `/run/media/poyrazhkc/Ventoy/AImodels/` yolu okunabiliyor;
çalışan LM Studio kataloğu bu modelleri göstermiyor. Bu dizinde indirmesiz import
sembolik bağlantı EPERM hatası verdi. Boş test dizinleri kaldırıldı, özgün LM Studio
klasör ayarı geri yüklendi. Model dosyaları taşınmadı/kopyalanmadı/indirilmedi.
LM Studio/SSH/IDA veya VM servisleri yeniden başlatılmadı.
0.4.0'ın 104562 girdilik içerik/izin/symlink karşılaştırması değişiklik göstermedi.

### Sonraki doğrulama eki

Aynı uygulama kaynağıyla [iki gerçek LM Studio modelinin KDE kabulü](LMSTUDIO-KDE-HANDOFF.md)
tamamlandı. Yukarıdaki geçmiş koşuya ait "iki başarılı LLM arasında KDE kabulü
blocked" sınırlaması bu yeni koşular için kapanmıştır; ilk başarısız kayıtlar
korunur. Yeni üç ELF, ayrı RUN_ID/receipt ve doğal Analysis hatalarıyla kontrollü
Critic deneylerinin ayrımı yeni rapor/manifestte yer alır.
