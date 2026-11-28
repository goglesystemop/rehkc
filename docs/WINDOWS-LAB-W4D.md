# W4-D — Uzaktan hazırlama ve gerçek PE aracı

W4-D, W4-C'nin iki yetki yolunu korur. Önceden yetkilendirilmiş Windows
operatörü demand-start provisioner'ı sabitlenmiş SSH üzerinden açabilir.
Portable araç kurulumu ayrı bir Worker'ın düşük yetkili hesabıyla
özel NTFS dizininde yürür.

## Uzak aktivasyon

`remote-service`, Lab Registry kimliğini, SSH host key pin'ini ve
enrolled Worker manifestini kullanır. Operatörün özel Windows profili,
yeni provisioner için Worker, makine, immutable request ve Worker
manifest hash'ini kaydeder. Aktivasyon belgesi RUN_ID, task ID,
OPERATION_ID, hedef, parametreler ve grant pin'ini bağlar. Windows
operator relay yalnız `inspect`, `activate` ve `deactivate`
isteklerini ilgili W4-C profiline iletir. SCM demand-start, ImagePath
ve hesap kontrolünden sonra aynı roller açılır. Normal HMAC relay
bu aktivasyonda yalnız eşleşen native operasyonu kabul eder.

Windows journal önce intent'i kalıcılaştırır. Kapanış, her iki SCM
rolünde STOPPED ve PID 0 görülünce doğrulanır. SSH kopması uzaktaki
işlemin tamamlandığını veya ayrıcalıklı sürecin kapandığını kanıtlamaz.
Aynı aktivasyon belgesiyle inspect ve explicit reconciliation
kullanılır. Receipt recovery kapsamı, eski mutasyonun yeniden submit
edilmesini engeller. Normal Windows Executor sanal hesabıyla çalışır.

```bash
python3 app/rea_lab_manage.py remote-service \
  --delegate private-delegate.json --provisioner private-provisioner.json \
  --configuration-sha256 "$PROVISIONER_CONFIG_SHA" \
  --tool w4d-isolated-service --state private-management.sqlite --cleanup
```

Bilinen aktivasyon belgesiyle kapanış kontrolü
`remote-service --provisioner PROFILE --activation-document DOC`
üzerinden yapılır. Uzak operatörün SCM yetkileri Windows'ta önceden
verilmiş olmalıdır. Aktivasyon arayüzü shell, executable yolu veya
model kodu kabul etmez.

## İlk portable PE aracı

W1, VM 116'da DiE'yi buldu ve mevcut `diec --version` komutu
`die 3.10` döndürdü. YARA-X de mevcut envanterde bulundu. Manalyze,
onaylı W1 adaylarında ve ayrıca C:\Tools, Program Files ve paket
yöneticisi dizinlerinin kapsamlı aramasında bulunmadı. Bu araç PE
başlığı ve bölüm yapısını tek statik CLI çağrısıyla sunuyor.

Resmî Windows x64 ZIP yayını `v1.0.0`, executable'ın kendi
`--version` çıktısı `Manalyze 0.9`. Katalog ikisini ayrı bağlar.
ZIP SHA256 `f3ec3b927b3f02c78c16e67176ceb12c3f65e1ef0867b7b5221cd6ae22ef79e6`.
ZIP digest'i resmî release asset metadata'sıyla eşleşti. Windows
executable'ında Authenticode sertifika tablosu boştu. Bu akış,
katalogda pin'lenmiş release digest'ini kaynak bütünlüğü kanıtı olarak
kullanır. Windows 10 x64 build 19045 bu profilin doğrulama tabanıdır.
[Resmî yayın](https://github.com/JusticeRage/Manalyze/releases/tag/v1.0.0).

W4-A'nın private NTFS atomik blob yazımı ve journal/receipt zinciri
tekrar kullanılır. Üç sınırlı parçanın her biri kendi SHA256'sıyla,
tam ZIP de yayın SHA256'sıyla doğrulanır. ZIP yolları, case çakışmaları,
reparse noktaları, dosya sayısı ve açılmış boyut denetlenir. Paket
closure'ında executable, DLL'ler, yapılandırma ve YARA kural
verileri birlikte hash'lenir. Preflight, boş özel plugin dizini ve
sabit `--output=json --dump=summary,pe,sections` argümanlarıyla
çalışır. Hedef yalnızca veri olarak okunur. Çıktıdaki makine ve bölüm
sayısı bağımsız PE başlığıyla eşleşmeden başarı verilmez.
[Sürüme ait CLI belgeleri](https://github.com/JusticeRage/Manalyze/tree/v1.0.0#usage).

```bash
python3 app/rea_lab_manage.py prepare-portable \
  --profile private-portable.json --target approved.exe \
  --inventory private-w1-tools.json --state private-portable.sqlite
```

Aktif grant ve taze W1 eksiklik gözlemi, deterministik planın iki
önkoşuludur. Resmî archive katalogdan indirilir veya `--archive`
ile aynı SHA256'ya sahip offline kopya verilir. Worker yalnız onaylı
PE hash'ine bağlıdır. `installation_verified` dosya bütünlüğü,
`operation_verified` gerçek process sağlık veya analiz kanıtıdır.
Model yalnız parametresiz `manalyze_pe` analiz eylemini görür.
Hazırlama ve ayrıcalıklı operasyonlar model şemasında yer almaz.

`--resume RUN_ID` aynı hedef, Worker ve inventory ile önceki
receipt'leri korur. `--rollback` ayrı bir işlem olarak yalnız
journal ile sahipliği ve mevcut hash'leri doğrulanan private dizini
karantinaya taşır. Beklenmedik içerik uzlaştırma gerektirir.

## Canlı doğrulama

SQLite kanıt kimlikleri, RUN_ID, OPERATION_ID, receipt ve ham rapor
hash'leri [kanıt dizininde](WINDOWS-LAB-W4D-EVIDENCE.json) kayıtlı.
Canlı koşular Windows 10 VM 116, Kubuntu ve mevcut sabitlenmiş SSH
yolu üzerinde gerçekleştirildi. Linux başlangıç paketi 575/575,
son kaynakla tam paket 584/584 geçti. Son paketten önceki sandbox
koşusu, yerel HTTP ve Unix socket açamayan yedi test grubunda
`EPERM` verdi. Tam paket yerel socket erişimiyle tekrar çalıştırıldı.

| Koşu | Gözlenen sonuç |
| --- | --- |
| Uzak servis yönetimi | `bad9ed66cb514d378d5fac88fee10df7` tamamlandı. LocalSystem, onaylı fixture için CreateServiceW ve DeleteService işlemlerini yürüttü. Sanal servis hesabıyla inspect/start/stop çalıştı. Evidence #15 ve #39 her aktivasyonun kapanışını kaydetti. |
| Receipt öncesi provisioner kesintisi | `456136361ad74a05b7ec27ed177617a5` sırasında CreateServiceW ve sahiplik kaydı tamamlandı, yalnız test Broker'ı sonlandırıldı. SCM'de fixture vardı, mutasyonun receipt'i yoktu. Tek native dispatch, `unknown` durumu ve reddedilen tekrar kaydedildi. Ayrı inspect ve delete işlemleriyle uzlaştırma ve rollback doğrulandı. |
| Watchdog ve kapanış | `ee7a88a4f3d04f8aaa381dfd8fbe6d54` sırasında native submit yapılmadı. Watchdog Broker'ı durdurdu ve Control hâlâ çalıştığı için kapanış açık kaldı. İkinci aktivasyon reddedildi. Uzlaştırma iki rolü de STOPPED ve PID 0 olarak doğruladı. |
| Paket aktarımı | `9a6f63199a624e098687165768ec011a` sırasında konuk 65.536 bayt aldığını bildirdikten sonra test SSH istemcisi kesildi. Eksik istek native çağrı üretmedi. Sonraki geçerli parçanın yinelenen gönderimi aynı receipt'i döndürdü. Eksik ZIP, hatalı SHA256, yanlış makine, yanlış grant pin'i ve eski fence reddedildi. |
| Deterministik kurulum ve analiz | `a14cbbd5e7bf4ade8e52f369a2444488` resmî ZIP'i indirdi, 20 dosyayı doğruladı ve özel NTFS dizinine kurdu. Zararsız PE statik olarak PE32+, AMD64, beş bölüm olarak doğrulandı. Manalyze receipt'i Evidence #29. |
| Control kaybı ve resume | Aynı portable koşuda kurulum sonrası yalnız test Control'ü kesildi. Aynı Executor ve önceki receipt korundu. Native dispatch toplamı yedi kaldı. Aynı RUN_ID ile resume, aynı kanıt kayıtlarını ve receipt'leri döndürdü. |
| Sağlık hatası ve rollback | İlk Windows koşusunda yayın etiketi ile CLI banner'ı farklı olduğu için sağlık doğrulaması engellendi. Analiz adımı başlamadı. Ayrı `e4e61fd701904340a77f1eef93a1c6ce` koşusunda sahipliği doğrulanan kurulum karantinaya taşındı. Son koşu iki sürüm değerini ayrı pin'leyerek geçti. |
| Kurulu dosya bütünlüğü | `880b6a2fd83a4600a14f689c5c555067` sırasında test executable'ında tek bayt değiştirildi. Worker analizi SHA256 postcondition'da reddetti ve orijinal bayt geri yazılıp doğrulandı. |
| LM Studio ve Gemma4 | `0690991abba143b28e58c693241f8fc5` içinde yerel `gemma4-12b` Planlayıcı ve Analist olarak `manalyze_pe` seçti (#24, #27). Bir native çağrı #34'ü üretti. Eleştirmen #51 ile bu kanıtı statik preflight için yeterli buldu. Genel rapor `partial`, `goal_verified=false`. |
| Windows IDA/TShark/Frida | IDA, sabitlenmiş test veritabanında fonksiyon listesi, disassembly, pseudocode ve xref'i birer native dispatch ile döndürdü. TShark gerçek paket okuması ve Frida gerçek attach/trace ayrı SCM koşularında geçti. |
| POSIX IDA/Ghidra recovery | `d8b839ffa2be4826a2d4dab534822403` sırasında mevcut MCP tüneli üzerinden IDA pseudocode okundu. Control kesintisi sonrası aynı Executor, IDA ve Ghidra için birer dispatch ve geçerli receipt ile tamamladı. Yalnız test için açılan IDA veritabanı kapatıldı. |

Kapanış istemcisi, SCM'deki iki rolün durumunu ve PID'lerini
doğrular. Bozuk veya çelişkili relay yanıtı `unknown` olarak
kalır. Bu ek hata yolu otomatik regresyonla doğrulandı. Canlı
watchdog koşusu geçerli SCM yanıtını kullandı. Kapanış kontrolü
ayrıca dokuz kayıtlı gerçek SCM yanıtıyla yerelde çalıştırıldı.
Gerçek SSH kesintisi paket aktarımında, Broker kaybı ayrı SCM
koşusunda doğrulandı. Yükseltilmiş operasyon sırasında SSH
istemcisinin kesilmesi ayrı bir canlı deney olarak kaldı.
Bu deneyin sonucu [W4-D kapanış doğrulamasında](WINDOWS-LAB-W4D-STABILIZATION.md)
kayıtlı.

Son sorguda W4-D ve regresyonlara ait 25 servis ve fixture adı
için SCM 1060 döndürdü. Kalıcı Control ve Executor çalışıyordu,
yapılandırmaları ile servis ve SCM ACL'leri önceki kayıtlarla
eşleşti. VM'nin canlı deneylerden sonraki açılış zamanı
`2026-11-04T01:39:54Z` olarak gözlendi. Bu nedenle kalıcı
süreçlerin PID'leri önceki güne ait kayıtlardan farklıydı. Kanıtlar
ve başarılı portable kurulumun özel dizini muhafaza edildi.

IDA canlı regresyonları bu yeniden açılıştan önce geçti. Açılış
sonrası tünel dinliyordu, ancak initialize yanıtsız kapandı.
Windows'ta 8737 dinleyicisi ve etkileşimli `rea-lab` oturumu yoktu.
Mevcut `REA-IDA-MCP` görevi Interactive logon kullanıyor ve son
başlangıcı VM'nin yeniden açılmasından önceydi. Bu son erişim
kontrolü `blocked` kaydedildi. Başlangıç görevi olduğu gibi bırakıldı.

## W5 öncesi kapsam

Portable ZIP ve W4-C service-backed fixture yolu uygulandı.
User-scoped installer, MSI, registry, driver ve yeni native GUI/debug
adapterleri için aynı grant/katalog sözleşmesine typed backend
eklenmesi gerekiyor. Özellikle x64dbg için sabit launcher ve debugger
health sözleşmesi, Procmon için ayrı sürücü yetkisi, imza doğrulaması ve
lifecycle/rollback gerekiyor. Yönetim grant'i çoklu makine
tanımlayabilir. Bu turdaki canlı Windows kanıtları VM 116 ile sınırlı.
