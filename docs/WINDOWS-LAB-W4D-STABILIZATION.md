# W4-D kapanış doğrulaması

Başlangıç `5b071c956b02372099613142c36c22bf117d6e04`, dal
`feat/local-orchestration-core`. Başlangıçtaki çalışma ağacı temizdi.
[W4-D kanıt manifesti](WINDOWS-LAB-W4D-EVIDENCE.json) korundu.
[Bu koşunun kanıt manifesti](WINDOWS-LAB-W4D-STABILIZATION-EVIDENCE.json)
kimlikleri, SCM gözlemlerini, SQLite durumlarını ve ham rapor hash'lerini
içerir. Uygulama koduna değişiklik gerekmedi.
Tam Linux paketi başlangıçta 584/584, yerel SSH kesinti testinin
eklenmesinden sonra 585/585 geçti.

## Gerçek SSH kaybı ve recovery

Opt-in test, VM 116'da ayrı demand-start provisioner ve onunla eşleşen
fixture kullandı. Mevcut operator relay, pin'li SSH ve immutable native
create dokümanı üzerinden normal yetki kontrollerini uyguladı. Test
profilindeki mevcut yedi saniyelik bekleme, SCM sahipliği kaydedildikten
sonra native işlemin hâlâ `running` olduğunu gözlemlemeyi sağladı.
Test aracı gerçek SSH yanıtını konukta bekletti ve yalnız canlı SCM
tanığını aktardı. Tanık, fixture'ın SCM'de mevcut olduğunu ve Broker'ın
çalıştığını doğruladı. Kubuntu'da yalnız bu isteğin SSH istemcisi SIGKILL
aldı. Yeni SSH bağlantısıyla ilk native durum yine `running` görüldü.

Controller kesintiden hemen sonra create görevini tek deneme,
`unknown`, receipt ve import yok olarak kaydetti. Aynı RUN_ID,
OPERATION_ID ve activation document ile sorgu yapıldı. Tekrarlanan
aktivasyon mevcut Broker ve Control PID'lerini döndürdü. Resume, aynı
Executor oturumunun tamamladığı receipt'i doğrulayıp SQLite'a bir kez
aktardı. Aynı immutable submit ve fetch aynı kaydı döndürdü, tamamlanmış
görev yerel cache'den okundu. Native dispatch ve durable attempt
sayıları bir kaldı. Bu koşuda gözlenen sonuç **SSH kesilmesine rağmen
native tamamlanma ve receipt recovery** oldu. İlk `unknown` controller
durumuydu. Native `unknown` dalı bu koşuda gözlenmedi. Önceki W4-D
Broker kesintisinin bu dala ait kanıtı korunuyor.

RUN_ID `f52944e776cc4cefa845126102b2436a`. Create OPERATION_ID
`888633cdb800dfe554bd350abb0491201f9af30dab59a888077a476b9bcb21b4`.
SQLite #1 doğrulanan native receipt, #7 ise aynı create işleminin
durable receipt'i. Native receipt SHA256
`f351441ddae4aae0d7925ccbea1d18f78c849a1796498abfbaa0179d1454e962`.

Orijinal aktivasyon kapatıldıktan sonra ayrı, yetki kapsamındaki inspect
ve delete ile aynı sahipli fixture geri alındı. Her kapanışta iki rol
SCM'de STOPPED/PID 0 olarak sorgulandı. Kapanmış create aktivasyonunu
yeniden açma reddedildi ve tekrar kapatma aynı sonucu verdi.
Son SCM sorgusunda dört test rolü ve fixture için 1060 döndü.
Kalıcı Control ve Executor servislerinin yapılandırması ve süreç
durumu başlangıçla eşleşti. Mevcut private Manalyze executable'ının
SHA256'sı katalogla eşleşti.

## IDA MCP reboot kontrolü

Bu tur **blocked**. Windows boot zamanı `2026-11-04T01:39:54Z`.
Kubuntu `127.0.0.1:18737` dinliyordu ve MCP initialize yanıtsız
kapandı. VM'de `127.0.0.1:8737` dinlemiyordu ve `rea-lab` etkileşimli
oturumu bulunmadı. `REA-IDA-MCP` görevi `Ready`, `Interactive`
logon tipinde ve son başarılı çalışması bu boot'tan önceydi.
Onaylı database instance'ı bu tur sorgulanamadı. Bu yüzden POSIX
IDA/Ghidra recovery yeniden başlatılmadı. Önceki gerçek `passed`
sonucu W4-D manifestinde kayıtlı.

### Desteklenen tasarım seçenekleri

| Seçenek | REA için değerlendirme |
| --- | --- |
| Mevcut oturuma bağlı MCP | Bugünkü Windows görevi için uygun. Oturum veya onaylı instance yoksa readiness `blocked` olarak kalmalı. Bir GUI veritabanı kullanılıyorsa salt okunur kapsam ve instance pin'i korunmalı. [Task Scheduler logon türleri](https://learn.microsoft.com/en-us/windows/win32/api/taskschd/ne-taskschd-task_logon_type) |
| Headless resmî MCP ve `idalib` | Hex-Rays, resmî MCP'nin GUI açmadan headless IDB oluşturmasını ve yeniden kullanmasını destekliyor. Önce izole bir düşük yetkili profil altında IDA 9.5, Python/MCP sürüm eşleşmesi, kullanılabilir lisans, decompiler hakkı ve private IDB ile reboot sonrası startup/receipt doğrulanmalı. Ortak IDB veya lisans kapsamını genişletmeden önce gerçek kullanım modeliyle lisans şartları kontrol edilmeli. Üretici, ticari gömme, SaaS ve birden çok faydalanıcılı özel sunucu kullanımı için OEM koşulunu ayrıca belirtiyor. [Resmî MCP](https://hex-rays.com/blog/hex-rays-ida-mcp-server), [IDA 9.5 lisans API'si](https://hex-rays.com/blog/ida-9.5-managing-ida-licenses-through-the-api), [idalib kullanım ve lisans kapsamı](https://hex-rays.com/blog/4-powerful-applications-of-idalib-headless-ida-in-action) |
| Doğrudan headless `idat` veya `idalib` | MCP'nin uygun olmadığı yerde incelenmiş, sabit analiz şablonları ve ayrı Job/receipt zinciriyle değerlendirilebilir. Aynı read-only çıktı şeması ve artefakt provenance'ı korunmalı. VM 116 için bu tur deney yapılmadı. [IDA 9.5 headless arayüzleri ve lisans API'si](https://hex-rays.com/blog/ida-9.5-managing-ida-licenses-through-the-api) |
| Oturuma bağlı GUI Worker | GUI gereken işlerde oturum kullanıcısının yetkileriyle ayrı Worker, oturum kimliğine bağlanan ACL'li yerel IPC ve oturum kaybında `blocked` veya `unknown` sonucu kullanılabilir. Session 0 servisinde GUI açılması veya otomatik oturum açma gerekmez. [Microsoft Interactive Services](https://learn.microsoft.com/en-us/windows/win32/services/interactive-services) |

## W5-A başlangıcı

İlk hedef, hash'i ve kaynak kodu bilinen bir x64 fixture için gerçek
x64dbg breakpoint, register, sınırlandırılmış memory read ve kısa
kontrol akışı kaydı. Önce W1 envanterinden onaylı sürüm ve SDK
eşleşmesi belirlenmeli. Debugger entegrasyonu için incelenmiş
SDK/plugin çağrıları ve typed operasyonlar kullanılmalı. Worker,
yalnız kendisinin başlattığı fixture'a süreç doğum kimliği ve PE
hash'iyle bağlanmalı. Debugger oturumu, süre, adım ve bellek sınırları
mevcut Operation/Authority, lease/fence ve receipt zincirine bağlanmalı.
[Resmî x64dbg plugin şablonu](https://github.com/x64dbg/plugintemplate),
[bellek API'si](https://github.com/x64dbg/x64dbg/blob/79d57163d07432d24f0bff00298bfd2acd98f341/docs/developers/functions/debug/DbgMemRead.md),
[trace biçimi](https://github.com/x64dbg/x64dbg/blob/79d57163d07432d24f0bff00298bfd2acd98f341/docs/developers/tracefile.md).

Aynı PE hash'i ve bilinen girdilerle ayrı yürütmelerde x64dbg ve
Frida gözlemleri toplanmalı. Her dinamik adres ilgili yüklenen modülün
tabanı çıkarılarak RVA'ya çevrilmeli. Korelasyon anahtarı modül SHA256
ve RVA olmalı. x64dbg'nin breakpoint IP'si, register'ları ve dallanması
Frida'nın hook RVA'sı ile giriş/çıkış gözlemlerine, Ghidra/IDA'nın
fonksiyon sınırları ve statik hedeflerine bağlanmalı. SQLite kanıtları
kaynak receipt ve karşı örnekleri referans almalı. İlk kabul testi
en az bir gerçek breakpoint, beklenen register/bellek okuması,
doğrulanabilir dal, bağımsız fixture sonucu ve Control kesintisinde
tekrarsız recovery içermeli. Belirsiz debug oturumu otomatik
attach veya mutasyon tekrarı yapmadan uzlaştırılmalı.
