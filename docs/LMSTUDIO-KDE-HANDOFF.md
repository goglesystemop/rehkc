# LM Studio: model klasörü ve iki-model KDE geçiş kabulü

Başlangıç `ed2ea22`, dal `feat/local-orchestration-core`, 11 Kasım 2026.
Bu tur REHKC/REA çalışma kodu değiştirilmedi. Önceki GUI ve routing sözleşmeleri
aynı kaynakla doğrulandı; yeni router, model sabiti veya scheduler eklenmedi.

## Klasör durumu ve yapılan işlem

Kullanıcının doğruladığı klasör:
`/mnt/Ventoy/AI/LMStudio/.lmstudio/models/`.
Bu oturumun ilk kontrolünde klasör okunabiliyordu. Mevcut LM Studio settings.json
zaten bu yolu gösteriyor; model indeksindeki somut dosya yolları da aynı köke
bağlı. CLI ve gerçek `/api/v1/models` kataloğu **55 model** gösterdi. Önceki turda
bu kökte gözlenen EIO ve yalnız embedding modeli bulunan katalog bu oturumda
tekrarlanmadı. Disk erişimini bizim bir kod değişikliğimizin onardığı iddia edilmez.
Gereksiz ayar değişikliği, symlink/import, kopyalama, mount/disk onarımı veya
sunucu yeniden başlatması yapılmadı. Klasörün tüm gelecek disk arızalarına karşı
kalıcı garanti verdiği de iddia edilmez.

Başlangıçta yüklü model yoktu. Mevcut **dolphin3.0-llama3.1-8b** (4.69 GB) ve
**gemma4-12b** (7.38 GB) dosyaları CLI ile 16384 context ve GPU oranı 0.4 ile
RAM'e yüklendi. Runtime veya model indirilmedi. Başka model unload edilmedi.
Her iki model ayrı gerçek structured-output readiness çağrısına `ready=true`
yanıtı verdi. Loaded-instance kimlikleri ve 16K context gerçek katalogdan okundu;
ağırlık dosyalarının tam SHA256'sı bu tur doğrulanmış sayılmaz.

## KDE kabul yöntemi

Mevcut `tests/routing_ui_live.py` normal modu kullanılır. `REA_GUI_TRANSPORT_TEST`
modu kullanılmadı: kabul bu kez eksik modelden Ollama'ya geçiş değildir. Primary ve
alternate LM Studio modellerinin ikisi de gerçekten yanıt üretir. Politika
Planning/Analysis/Critic rollerini mevcut ortak bütçelerle tanımlar; bulut kapalı,
yeni model yükleme izni kapalıdır. Modeller test öncesinde zaten yüklenmiştir.

Görünür/exposed KDE Wayland GoalDialog, QTest tıklamaları ve gerçek Qt politika
dosya seçicisi kullanılır; insan tıklaması veya KDE portal testi değildir.
Her kaynak kodu bilinen ELF için bir Ghidra procedure admission'ı kullanılır.
Bu sınırlama genel otonom strateji benchmark'ı değildir; target executable
çalıştırılmaz. Ghidra yalnız statik analiz yapar.

Model geçişi kontrollü test hatalarıyla sınanır: arithmetic primary Critic
cevabında citations transport sonrasında bozulur; branch'te yanlış typed sonuç
ve Ghidra kusuru atfı; loop'ta typed 18/prose 15 ve Ghidra atfı transkripsiyonu
uygulanır. **Özgün gerçek yanıtlar `real-responses.jsonl` içinde korunur.**
Kontrollü değişiklikler `controlled-faults.jsonl` içinde açıkça etiketlidir;
kendiliğinden model başarısızlığı olarak sunulmaz. Alternatif model yanıtları,
Ghidra çıktıları ve bağımsız validator sonuçları değiştirilmez.

Test sırasıyla alternatif yanıt receipt'i, primary bağımsız kalite kontrolü ve
alternatif Critic kabul checkpoint'inde yalnız kendi GUI test worker'ını SIGKILL
eder. Önce paralel analyst-review tamamlanır; shared LM Studio/IDA/SSH veya başka
servisler durdurulmaz. Aynı kayıt/RUN_ID ile resume ve tamamlanmış kayda iki ek
resume uygulanır. Model/decoder/native dispatch sayaçları ve kalıcı analiz
snapshot'ları karşılaştırılır. Offline kayıt açılışı ayrıca gösterilir.

## Regresyon kapsamı

Bu tur kaynak değişmediğinden önceki 897/897 tam regresyon yeniden çalıştırılmış
gibi sunulmaz. İlgili iki GUI paketi yeniden çalıştırıldı: **8 + 9 = 17/17**.
Offscreen Qt ve scripted model fixture testleri gerçek KDE kabulünden ayrıdır.
Gerçek koşu kimlikleri, karar/kanıt referansları, çağrı sayıları, tüketimler,
model yanıtları ve artefakt hash'leri companion evidence manifestinde kaydedilir.

## Sonuç ve gerçek kanıtlar

Üç koşu da **passed**. Hepsinde gerçek Dolphin ve Gemma inference yanıtları mevcut;
seçilen alternatif Critic cevabı gerçek child kararına bağlandı ve bağımsız
kontrolden geçti. Kalıcı `stage/decision/critic/0/final` checkpoint'i, seçilen
parent kararı, child karar/model kimliği ve blocking olmayan quality kaydı ayrı
ayrı kontrol edildi. Yalnız provisional bir adayın görünmesi başarı sayılmadı.

| ELF | RUN_ID | Inference HTTP / decoder / Ghidra | Seçilen Critic / quality / bağımsız verdict |
|---|---|---|---|
| arithmetic | `6274cc0f11ef45fb8445c95d792714c0` | 7 / 1 / 1 | #82 / #86 / #83 |
| branch | `19041eca8bc94c528870d1192187a132` | 10 / 2 / 1 | #104 / #108 / #105 |
| loop | `02b7891c29fd40dc8e3b4201ec5422a6` | 10 / 2 / 1 | #101 / #105 / #102 |

ID'ler her satırın kendi SQLite dosyası/RUN_ID kapsamında yorumlanmalıdır.
Her üç seçilen quality `scoped_claims_verified`; modelin `sufficient` demesine
rağmen genel sonuç **partial / goal_verified=false** kaldı. Serbest açıklamanın
veya bütün programın matematiksel eşdeğerliğinin kanıtlandığı iddia edilmez.

Branch ve loop'ta primary Analysis'in gerçek `missing_required_causal_refs`
hataları da tek repair hakkından sonra alternatif Gemma kararına geçiş doğurdu.
Analysis yanıtlarına test değişikliği yapılmadı. Critic deneyleri yukarıdaki
kontrollü transkripsiyonlarla ayrıca etiketlidir. Manifestte reddedilen yanıtın
test transkripsiyonuna birebir eşleşmemesi, tek başına o hatanın kendiliğinden
model hatası olduğunu kanıtlamaz; schema normalizasyonu bu temsili değiştirebilir.
Özgün yanıt, kontrollü transkripsiyon ve kalıcı ret kanıtı ayrı saklanır.

Gerçek SIGKILL noktaları arithmetic'te Gemma response receipt'i, branch'te primary
bağımsız kalite kontrolü, loop'ta kabul edilen alternatif Critic checkpoint'idir.
Aynı RUN_ID ile devam ve iki ek tamamlanmış-run resume başarılıdır. Her tamamlanmış
routing inference task'ı ve native Ghidra task'ının dispatch/attempt sayısı 1;
model/decoder/native sayaçları ek resume'larda değişmedi. Yarım kalmış outer karar
attempt'ının kurtarılması, tamamlanmış inference'ın tekrar gönderildiği anlamına
gelmez. Eski evidence satırları değişmedi; test-owned Ghidra pool cleanup pozitif.

Üç kayıt ayrıca gerçek Wayland'da offline açılıp child karar ayrıntısı seçildi.
Model çağrısı ve CLI launch işlevleri bu offline bölümde engellendi. Ardından
**test kancaları olmadan normal GoalDialog CLI resume'u** her üç kayıt üzerinde
bir kez daha çalıştırıldı. Ana ve tüm child run'ların kanıt/task/attempt/checkpoint/
import snapshot'ları ve tüketimleri tamamen aynı kaldı. Böylece yalnız özel live
harness üzerinden completed-run resume yapılmış olmasıyla yetinilmedi.

Son kaynak identity önceki kabul ile aynı:
`c7e91bcc5f785f6717f204cafea60136e372f0621f91afb01d742e49eb61461a`.
0.4.0'ın **104562** girdilik içerik/izin/symlink karşılaştırması değişiklik göstermedi.
Mevcut iki LM Studio instance'ı yüklü ve 16K bağlamda bırakıldı. Katalog hâlâ 55
model; model indirme, VM/Procmon işlemi, deployment veya GitHub push yoktur.
Kalan sınırlar: genel model başarı benchmark'ı, live cloud ve doğal her tür model
hatasının kapsamlı dağılımı bu kabulde ölçülmedi. Önceki GUI raporundaki iki başarılı
LM Studio modeli arasındaki KDE handoff boşluğu bu ekle kapatılmıştır.
