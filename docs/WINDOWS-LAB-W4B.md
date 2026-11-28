# W4-B — Sabit kataloglu Windows servis broker'ı

W4-B, `e8fdcf6` üzerine `service-broker-test-v1` yönetim profilini
ekler. Bir enrollment bir `REA-Test-<uuid>-Fixture` nesnesi tanımlar.
İstemci yalnız generation ve grant hash'i gönderir. Servis adı, ImagePath,
virtual account, demand start, bağımlılıklar ve privilege listesi katalogdan
gelir. Request hash'i mevcut Lab Worker target alanında, dosya hash'leri
katalogda tutulur. Analiz, W4-A ve W4-B ayrı işlem/yetki aileleridir.

## Kimlik ve yetki sınırı

Operatör mevcut yönetim token'ı ve pinned SSH ile yeni manuel test
profilini provision eder. Ayrı `REA-Test-…-Broker` süreci LocalSystem
token'ı ve doğrulanmış, bu kayda ait service SID ile Session 0'da çalışır.
Mevcut LabStore motorunun `executor` rolü broker içinde yalnız
`lab.service.*` işlem setini sunar. Buna ayrı bir unprivileged
`REA-Test-…-Control` virtual hesabı aracılık eder. Control'ün pipe
ACL'si ve peer SID pin'i enrollment operatörüne, broker pipe ACL'si ve
peer SID pin'i bu Control hesabına bağlıdır. HMAC, kalıcı nonce, lease,
fence, immutable target, Worker identity ve receipt doğrulaması mevcut
Lab altyapısından gelir. Yeni bir ağ listener'ı yoktur.

SCM `CREATE_SERVICE` hakkı isimle sınırlandırılamaz. Broker token'ı
`SeChangeNotifyPrivilege` ile çalışsa da LocalSystem'in erişim maskeleri
yüksek kalır. Broker, değişiklik yapmadan global SCM write-DACL ve mevcut
REA Executor üzerinde change-config/delete handle açabildi. Bu yetkiler
katalog dışı servislere erişen bir API olarak sunulmaz. Hash-pinned
runtime, operatöre ve SYSTEM'e ait korumalı DACL, ayrı role config,
pinned Control peer ve sabit handler'lar temel güvenlik sınırıdır.
SYSTEM kod yürütmesi, ayrıcalıklı operatör veya boot zinciri ele
geçirilmesi bu sınırı aşabilir. SCM global DACL'sine yetki eklenmedi.
Normal REA servis hesapları veya privilege listeleri değiştirilmedi.

## Paket, hizmet ve recovery

W4-A'nın handle/DACL/hash doğrulaması burada reviewed fixture paketine
uygulanır. W4-A'nın veri paketi executable içermiyordu. W4-B enrollment,
mevcut Python runtime'ının ayrı fixture executable kopyasını ve sabit
fixture kaynak dosyasını hash'ler. Tüm runtime SCM manifestinde pinlidir.
Create ve start, fixture executable ve kaynak hash'lerini özel alandan
yeniden doğrular. Fixture servis hesabı kendisi için ayrılmış private
state'e hazır bilgisi yazar, STOP kabul eder ve test süresiyle sınırlıdır.

Create, SCM'de yokluğu sorgular. Başka bir kayıt veya silinme bekleyen
nesne varsa takeover yapılmaz. Kayıt oluşturulunca sabit config, service
SID ve SCM nesne DACL'si doğrulanıp sahiplik tanığı journal'a yazılır.
Sahiplik tanığı yazılmadan kesilen bir create otomatik sahiplenilmez.
Tanık mevcutsa inspect SCM fingerprint'i yeniden karşılaştırabilir.
İkinci create çağrısı gönderilmez.

Start receipt'i SCM RUNNING, hazır dosyası, fixture SID ve gerçek
süreç kimliğiyle bağlıdır. Stop receipt'i SCM STOPPED, aynı süreçten
stop bildirimi ve süreç çıkışı gerektirir. Delete yalnız durdurulmuş ve
sahipliği kanıtlanmış fixture içindir. Private state silinmeden karantinaya
taşınır. DeleteService dönüşü tek başına başarı sayılmaz.
`marked_for_delete` ayrı gözlemdir. `deleted` ancak SCM yokluğu ve
karantina son koşulu doğrulandığında kaydedilir.

SCM yetkisi, ayrı virtual account ile çalışan fixture sürecini sorgulama
hakkını sağlamadı. Fixture yalnız kendi process DACL'sine, enrolled
broker'ın service SID'si için `0x101000` (query limited ve synchronize)
ACE'si ekler. Bu ACE terminate veya process memory erişimi vermez.
Broker, SCM PID'si ile kernel birth identity ve protected hazır dosyasını
eşleştirir. Token query ayrı erişim reddi verirse SID kaynağını SCM hesap
pin'i ve fixture self-check olarak kaydeder. Başarılı canlı CLI
koşusunda token SID sorgusu da çalıştı.

Windows, açık SCM handle varken silinmeyi bekleyen kaydı
`OpenService` ile görülebilir ve disabled olarak raporlayabiliyor.
Başarılı DeleteService sonrası bu durum yalnız önceki config pin'i
ile eşleşiyorsa `marked_for_delete` olarak ayrılır. SCM `1060`
olmadan `deleted` sonucu üretilmez.

Broker veya Control kesintisi mevcut LabStore'da takip edilir. SCM
yan etkisi oluşmuşken receipt yoksa native operation `unknown` kalır.
Inspect ve açık rollback yeni typed işlemlerdir. Aynı operation ID
otomatik yeniden dispatch edilmez. Disk/power-loss garantisi bu
çalışmada doğrulanmadı.

## Kullanım

`tests/windows_broker_service_driver.py` ile yalnız izole test
enrollment'ı oluşturulduktan sonra operatör CLI'sı:

```bash
python3 app/rea_lab_manage.py service --profile "$client" --state "$evidence_db"
```

CLI create, inspect, start, stop ve delete akışını yürütür.
`--resume RUN_ID` aynı hedef ve pinlerle receipt'i alır.
`--resume RUN_ID --reconcile` eski mutasyonu tekrar yollamadan
inspect ve doğrulanmış rollback kullanır. Ajan varsayılan araç
kataloğuna bu operasyonlar eklenmez. Lab Manager katalog, izin ve paket
doğrulamasını hazırlama kararı için ayrı tutar. Hazırlama sonucu gerçek
araç runtime sağlığı olarak kullanılmaz.

## Gerçek Windows doğrulaması

Windows VM 116 üzerinde normal son kaynak koşusu
`7926d13ba3ac44389586771a58136fed` create, inspect, start, stop ve
delete işlemlerini tamamladı. Create öncesi SCM `1060` döndü. Aynı
operation ID iki kez gönderildi ve tek native dispatch, aynı receipt
görüldü. Start sürerken yalnız test Control kesildi. Aynı broker,
Control çıkışı sonrasında ready receipt'ini yazdı. Fixture Session 0,
beklenen virtual account ve süreç birth identity ile eşleşti. Stop,
aynı süreçten drain bildirimi ve gerçek process exit ile doğrulandı.
Delete açık query handle varken `marked_for_delete`, handle bırakıldıktan
sonra inspect `1060` ve `deleted` verdi. Private state karantinada kaldı.

Broker kesintisi koşusu `a6bd6a58f77a49cbb8ee448fa1f651af`. CreateService
ve sahiplik tanığından sonra, completion receipt öncesinde test broker'ı
kesildi. Yeni broker aynı operation'ı `unknown` olarak buldu. Fetch
receipt vermedi, duplicate ikinci create üretmedi. Inspect SCM config
ve DACL fingerprint'ini sahiplik tanığıyla eşleştirdi. Rollback yalnız
bu fixture kaydını kaldırdı ve private state'i karantinada tuttu.

Operatör CLI'sı, pending-delete sınıflandırması eklenmeden hemen önceki
kaynakta pinned SSH üzerinden ayrı koşu `d8b234c441e04e10941b885584f6e923`
ile beş işlemi tamamladı. Aynı RUN_ID resume, beş receipt ve SQLite
kanıtlarını değiştirmedi.

Son native provada **17 ret** doğrulandı. Yanlış makine, generation,
grant/fence, broker endpoint SID ve doğrudan peer, nonce replay,
serbest komut, ImagePath ve hesap, kapsam dışı servis adları,
yetkisiz config handle ve değiştirilmiş receipt reddedildi. Ayrı bir
kanıtta fixture executable'ın tek bayt değişikliği, hash kontrolünde
reddedildi. Broker ve Control role token ölçümleri, fixture hesabı,
source ve binary SHA256 değerleri, SCM config/DACL, process kimliği,
operation ID, sonuç ve receipt SHA256'ları manifestte yer alıyor.

İlk provisioning, ACL doğrulayıcısının SYSTEM okuyucu kaydını yanlış
yorumlaması nedeniyle durdu. Daha sonraki ilk start denemelerinde
fixture SCM RUNNING ve hazır dosyasına ulaştı, broker süreç handle'ını
açamadı. O geçici kayıtlar kimlikleri doğrulanıp temizlendi. Son koşuda
fixture process DACL düzeltmesiyle normal stop tamamlandı. Kapanışta
görevde izlenen **55 test SCM nesnesi** yoktu. Global SCM ve kalıcı REA
servis ACL'leri önceki kayıtla birebir eşleşti.

[Canlı kanıt ve receipt manifesti](WINDOWS-LAB-W4B-EVIDENCE.json).

## Regresyon kapsamı

Başlangıç Linux paketi **561/561**, son kaynak **566/566** geçti.
Bir ara geniş koşuda mevcut IDA mock testi, paralel evidence sırası
değişince son iki kayıttan tool result seçemedi. Fixture artık gördüğü
tool result kaydını türüne göre seçiyor. Üretim IDA kodu değişmedi.

Windows IDA, TShark ve Frida canlı testleri ayrı izole profillerde
geçti. İlk POSIX IDA/Ghidra koşusunda iki native receipt birer dispatch
ile tamamlandı. O sırada broker kaynakları değiştiği için Executor
kapanışındaki kod pini reddetti. Yalnız test Executor'ı özgün
hash-doğrulanmış kod kopyasıyla temiz kapatıldı. Son POSIX tekrarında
yeni test veritabanı açılırken IDA timeout aldı. Bu tekrar başarılı
sayılmadı. Sonraki salt okunur MCP initialize ve tools/list yanıt verdi.

## Sonraki ayrıcalıklı işlemler

Daha genel paketler için imzalı veya bağımsız hash-pinned yayın,
bounded offline staging, sabit ve dar kurulum parametreleri,
güvenilir side-effect envanteri ve rollback gereklidir. MSI 3010,
reboot ve reboot sonrası doğrulama ayrı lifecycle ister. Registry
işlemleri hive/key/value allowlist, önceki değer tanığı ve
değişiklik yarışlarını saptayan geri alma ister. Driver yükleme
imza/güven zinciri, ayrı donanım ve kernel izinleri, crash/boot rollback
ve daha dar işletim sınırı ister. Uygun olduğu yerde offline
provisioning ve per-object ACL kullanımı, sürekli çalışan SYSTEM broker
yüzeyini azaltır.
