# W4-C — Windows servis provisioning’i ve nesne bazlı yetki devri

W4-C, W4-B'nin ayrıcalıklı SCM yaşam döngüsünü iki profille genişletir.
Aynı yetki belgesi birden çok makine ve paket için onay taşıyabilir.
Her dağıtım benzersiz bir SCM nesli, sabit bir paket ve birbirinden ayrı
iki Worker kimliği kullanır. W4-A veri paketi ve W4-B izole profili kendi
işlem sözleşmeleriyle kullanılabilir.

## Yetki ve sahiplik

| Profil | Windows kimliği | İşlemler |
| --- | --- | --- |
| `service-provisioner-v1` | Demand-start LocalSystem ve ayrı service SID | Yeni kayıt, sahiplik uzlaştırması ve yalnız durmuş kendi neslinde rollback |
| `service-delegation-v1` | Ayrı SCM virtual account | Kendi neslinde yapılandırma, durum, başlatma, sağlık ve durdurma |

Düşük yetkili SID'ye hedef nesnenin DACL'inde `0x20035` verilir.
Bu maske `READ_CONTROL`, `SERVICE_QUERY_CONFIG`, `SERVICE_QUERY_STATUS`,
`SERVICE_START` ve `SERVICE_STOP` içerir. Config, DACL, owner ve delete
hakları provisioner sınırında kalır. ImagePath değiştirebilen bir hesap,
Windows servisini daha yüksek yetkili kod yürütmeye çevirebilir.
`SC_MANAGER_CREATE_SERVICE` erişimi servis adına göre sınırlandırılamaz.
Provisioner LocalSystem olarak çalıştığı sürede geniş işletim sistemi
erişimine sahiptir. Yalnız sabit handler'lar, operatörce onaylı runtime
manifesti, özel IPC ve kısa aktivasyon aralığı sunulur. Normal Worker
hesabı değiştirilmez.

Operatörün `rea.lab-management-grant/1` belgesi sürüm ve süre, makine
kimlikleri, kategori listeleri, SHA256 ile onaylı paket kataloğu, servis
ad alanı, disk/zaman bütçesi, `research_lab` profili ve geri alınabilirlik
sınıfını taşır. Grant kapsamındaki işlemler için tekrar onay gerekmez.
Grant'e yeni paket eklemek operatörün yeni sürümü onaylamasını gerektirir.
Etkin grant ve sahadaki paket pin'i her native mutasyonda ilgili handler
tarafından denetlenir. Mevcut paket closure'ı offline enrollment'ta
kopyalanır, provisioning ve start sırasında tekrar hash'lenir.
Grant sürümü mevcut enrollment'ın hash'ine bağlıdır. Merkezi iptal
dağıtımı bu sürümde uygulanmadı.

Provisioner oluşturduğu SCM kaydını config, SID, DACL ve STOPPED son
koşuluyla kendi journal'ına bağlar. Ardından SYSTEM'e ait ve delege
tarafından salt okunabilen bir sahiplik tanığı yayımlar. Delege, hedef
request hash'iyle tanığı ve güncel SCM fingerprint'ini karşılaştırır.
İki rol için ortak NTFS kilidi eşzamanlı SCM etkilerini sıralar.
Süreç sağlığı dosyası fixture hesabının korumalı alanına yazılır.
Kısıtlı süreç sorgu ACE'si yalnız query ve synchronize verir. SCM
RUNNING, Session 0, executable kimliği, process birth, sürüm ve ready
kaydı eşleşince `operation_verified` üretilir.

## Kullanım

Windows laboratuvarında aynı operatör kimliğiyle onaylı proje kaynağı ve
mevcut onaylı Windows Python 3.11 runtime kullanılır. Makine kimliği
Lab Registry ve grant ile aynı olmalıdır. `management_runtime_pin` fonksiyonu
operator incelemesi için offline runtime closure hash'ini hesaplar.
`rea.lab-management-package/1` tarifi, bu pin ile paket kimliğini,
sürümü, kaynak sınıfını, backend'i ve rollback yöntemini bağlar.

```powershell
python app/rea_lab_manage.py enroll-service --machine-id <registry-machine-id> --grant <private-grant.json> --recipe <private-recipe.json> --work <new-private-directory>
python app/rea_lab_manage.py prepare-service --provisioner-root <root> --delegate-root <root> --tool <catalog-id> --state <private-sqlite-path>
```

Hazırlama akışı eksik servisi SCM'de sorgular, onaylı planı evidence
store'a yazar, provisioner'ı açıp kaydı oluşturur ve kapatır. Ayrı
düşük yetkili hesap kaydı sorgular ve gerçek sağlık kontrolüyle
başlatır. `ready` sonucu alındığında çağıran iş akışı aracı kullanabilir.
Aynı RUN_ID ile `--resume <RUN_ID> --cleanup` durdurma, karantina ve
silme doğrulamasını yürütür. Belirsiz sonuç için
`--resume <RUN_ID> --cleanup --reconcile` ayrı inspect ve sahipliği
kanıtlanmış rollback kullanır. Native çağrı, yalnız receipt yok diye
yeniden dispatch edilmez. Saklanmış bir hazır receipt'i o anda gözlenen
sağlığı kanıtlar. Sonraki bir görev güncel servis durumunu ayrı sorgular.

Normal arayüze yüksek yetkili kabuk verilmez. Model önerisi katalogdaki
`tool_id` ile sınırlanabilir. Native handler operatör grant'ini ve kanıtı
ayrıca doğrular. Doğrudan ajan arayüzünde ayrıcalıklı operasyon
kaydedilmez. Windows-local aktivasyon mevcut yetkili operatör kimliğini
kullanır. Kanıt ve rol oturumları mevcut LabStore, RunCoordinator,
fencing ve SHA256 receipt altyapısında tutulur.

## Kapsam

Uygulanan backend `reviewed-python-service/1` ile offline paket
hazırlama ve kaynak kodu bilinen Windows servis yaşam döngüsüdür.
Katalog genel kurulum, konfigürasyon, registry, installer ve driver
kategorilerini taşır. Bu kategoriler için backend henüz mevcut değildir.
Paketler için ayrı imzalı kaynak zinciri, uzak makinede dar enrollment
ve aktivasyon, her backend'e özgü sağlık testleri ve geri alma
postcondition'ları sonraki işlerdir. Runtime ve servis kaydı koruma
sınırı olarak yetkili operatör ve işletim sistemi güvenilir kabul edilir.
Güç kaybı ve reboot sonrası davranış doğrulaması bu kapsama girmez.

## Regresyon

Linux başlangıç paketi **566/566**, son kaynak **575/575** geçti.
Önceki W4-B POSIX IDA/Ghidra tekrarında test IDA veritabanı açılırken
timeout oluşmuştu. Bu ayrı canlı senaryo W4-C'de tekrar çalıştırılmadı.

## Windows VM 116 canlı kanıtları

- `60f5a9499ac44645a9b33a8faa01f182` koşusunda SCM önce `1060`
  döndürdü. Plan SQLite kanıtı `5`, hazır süreç kanıtı `20` oldu.
  Gerçek start sonrasında aynı canlı süreç yeni bir sorguda da görüldü.
  Düşük yetkili token yapılandırma ve durum sorgusu, `READ_CONTROL`,
  start ve stop handle'larını açtı. `SERVICE_CHANGE_CONFIG`, `DELETE`,
  `WRITE_DAC` ve `WRITE_OWNER` için her ayrı OpenService çağrısı
  Windows hata kodu `5` döndürdü.
- Aynı koşuda cleanup ve iki ek resume tamamlandı. Yedi native receipt
  ve SQLite kanıtları aynı kaldı. Beş düşük yetkili çağrının her biri bir
  dispatch'te kaldı. Provisioner yalnız create ve delete için açıldı.
- `a5305cc29bc9417c90dd901a972fbdf1` koşusunda provisioner
  `ownership_established` sonrasında ve completion receipt öncesinde
  kesildi. Aynı create `unknown` kaldı ve tek dispatch ile sınırlıydı.
  Inspect saklanan SCM fingerprint'ini eşleştirdi ve ayrı rollback
  servis yokluğunu doğruladı.
- `3a03e68e3b3e48678a6af07a9cc9588a` koşusunda kesinti ilk SCM
  kaydından sonra ve yetki/sahiplik tanığı öncesinde gerçekleşti.
  Duplicate yine tek dispatch ve `unknown` verdi. Delege, inspect
  ve otomatik rollback kayıt üzerinde sahiplik kabul etmedi. Test
  operatörü yalnız kayıt anındaki config ile birebir eşleşen durmuş
  nesneyi kontrollü olarak kaldırdı.

- `a223e05fa61643959036886b418e4cb8` koşusunda yalnız test
  Control süreci start sırasında kesildi. Aynı delege Executor ready
  receipt'ini kesintiden sonra tek dispatch ile yazdı. Aynı create ID
  de tek dispatch üretti. Yanlış makine, service generation, grant/fence,
  kapsam dışı servis, keyfî komut, delege create ve delege delete reddedildi.
  Açık SCM handle'ı altında `marked_for_delete` kaydedildi. Handle
  kapandıktan sonra ayrı inspect `1060` ile yokluğu doğruladı.
- `c69438e8bc4743a1af8c1bef63016869` koşusunda başka bir izole test
  kaydına ait aynı servis adı create ve rollback taleplerini reddettirdi.
  Çakışan SCM config'i birebir aynı kaldı.

- `633ec604534345ebadf0a99893bc5436` koşusunda değiştirilen
  executable SHA256 denetiminde reddedildi ve servis durmuş kaldı.
  Gerçek dizin okuma handle'ı açıkken karantina `ERROR_SHARING_VIOLATION`
  (`32`) döndürdü. SCM kaydı korunarak sonuç
  `reconciliation_required` oldu. Handle kapandıktan sonra ayrı
  inspect ve explicit rollback karantinayı ve SCM yokluğunu doğruladı.

İlk uçtan uca denemede yerel planın authority tanımı eksikti.
İlk doğrudan Windows test istemcisinin sekiz saniyelik lease'i,
tam paket kontrolü bitmeden doldu. Test istemcisi yenileme ve daha
geniş gözlem süresiyle düzeltildi. Bazı eski bootstrap koşuları dış
süre sınırına ulaştı. İlk rollback denemesindeki metadata handle'ı
Windows'ta dizin taşımasını engellemedi. Bu erken denemeler başarılı
kesinti veya rollback testi sayılmadı.

Kapanışta bu çalışmada izlenen **75 geçici SCM adı** sorgulandı ve
hiçbiri kayıtlı değildi. Global SCM ile kalıcı REA Control/Executor
DACL'leri ve durumları canlı koşularda başlangıçla eşleşti. Geçici
profillerin SQLite kayıtları, receipt'leri ve karantina kanıtları korundu.

[Canlı receipt ve kanıt dizini](WINDOWS-LAB-W4C-EVIDENCE.json).
