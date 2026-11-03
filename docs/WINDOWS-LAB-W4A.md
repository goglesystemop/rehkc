# W4-A — Windows'ta onaylı özel paket hazırlama

W4-A, önceki W3-D doğrulaması `3e9d250` üzerine ayrı
`package-private-v1` SCM test profilini ekler. İlk paket
`rea-w4a-fixture` 1.0.0, kaynakta incelenebilen iki veri dosyasından oluşur.
Paket için proses başlatılmaz. `install_scoped`, sabit iki dosyayı
Executor'ın özel NTFS alanına yayınlar ve sonucu dosya handle'larından
yeniden okur.

## İstek ve yetki

`rea.windows-package-request/1` ve `windows_package_request` analiz
hedeflerinden ayrı bir sözleşmedir. Lab Worker'ın mevcut hedef SHA256 alanı,
bu profil için kanonik yönetim isteğinin hash'idir. Artifact SHA256
ayrı katalog alanıdır. İstek, Worker makine kimliğini, paket/sürüm,
mimari, sınırlar, sabit hedef yöntemi, grant, beklenen dosya hash'leri
ve rollback kapsamını içerir. Grant hash'i ve operasyon parametreleri
mevcut operation ID, Worker manifesti, HMAC nonce ve fence ile korunur.

| İşlem | Başarı koşulu |
| --- | --- |
| `lab.package.stage` | Pinned SSH relay üzerinden gelen sınırlı bytes doğru artifact SHA256'sına sahip. Private geçici dosya flush edilir, handle ve ACL doğrulanır, hedefe overwrite olmadan atomik taşınır. |
| `lab.package.verify` | Ayrı native işlem, staged bytes ve NTFS kimliğini yeniden doğrular. |
| `lab.package.install_scoped` | Verified stage receipt var. Yalnız yeni owned active dizininde sabit dosyaların ACL, kimlik ve SHA256 postcondition'ları geçti. |
| `lab.package.inspect` | Önceki kurulum journal'ı ve aktif dosya durumu karşılaştırıldı. Eksik veya belirsiz sonuç typed state olarak döner. |
| `lab.package.rollback` | Journal'a bağlı dizin ve dosyalar, kimlikleri tutarsa private karantinaya taşındı. Active hedef yok ve karantina postcondition'ları aynı. |

`prepared`, `applied`, `verified`, `rollback_required`, `rolled_back`
ve `unknown` aynı LabStore gözlem ve receipt zincirine yazılır.
Bir receipt'in native işlemi sonlandırması, paketin kurulduğu anlamına
gelmez. Örneğin `rollback_required` içeren geçerli receipt başarısız
paket postcondition'ını kanıtlar. Worker ölümü ayrı olarak mevcut
LabStore durumunu `unknown` bırakır ve completion receipt üretmez.

Dizin ve her yayınlanmış dosyanın NTFS kimliği yazma sırasında
journal'a kaydedilir. Eksik ownership kaydı, yanlış ACL, reparse,
hardlink, beklenmeyen dosya veya değişen kimlikte rollback durur.
Karantina rename'i aynı dizin altındadır ve mevcut hedefi değiştirmez.
Dosya sistemindeki bir yan etkinin journal'a yazılmadan kesilmesi
manuel inceleme gerektirebilir. Staging ve karantina kanıtları tutulur.
Windows ve mevcut journal için power-loss garantisi bu test kapsamında
doğrulanmadı.

## Kullanım

İzole test Worker'ı ve enrollment'ı oluşturmak için
`tests/windows_package_service_driver.py` mevcut, pinli SSH profili ve
Windows Python yolu ile kullanılır. Üretilen `client.json` ve
`package.dat` şu akışın girdileridir:

```bash
python3 app/rea_lab_manage.py package --profile "$client" \
  --artifact "$fixture" --state "$evidence_db" --rollback
```

`--rollback` aynı koşuda doğrulama sonrası karantinaya alma iznini
sabitler. Bu seçenek verilmezse doğrulanmış paket private hedefinde kalır.
Tamamlanmış bir koşu aynı parametreler ve `--resume RUN_ID` ile okunabilir.
Kurulum sonucu belirsiz ve rollback önceden yetkilendirilmişse aynı
koşuda `--resume RUN_ID --rollback --reconcile` inspect ve rollback'i
deneyebilir. Önceki `unknown` journal geçmişi saklanır. Profilin
manifest, Worker veya kod pinleri değişirse yeni mutasyon kabul edilmez.

Lab Manager'ın `assess_preparation` kararı taze metadata, eksik araç,
izinli katalog, grant ve ayrı runtime doğrulamasını ayırır. Hazırlama
receipt'i tek başına `operation_verified` olamaz. Katalogda bu ilk
paket dışında otomatik hazırlama yoktur.

## Doğrulama

Linux baseline **557/557**, son tam paket **561/561** geçti. Son pakette
W4-A sözleşmesi, artifact/istek ayrımı, sınır, bozuk transfer, grant ve
hazırlama ile runtime kanıtı ayrımı için dört yeni test var.

Windows VM 116 üzerinde gerçek SSH → Control → Executor koşusu
`6a643f2b7f3645a6b2d01f551d11fff2`. Transfer edilen artifact **187 byte**,
doğrulanan iki dosya toplam **102 byte**. SHA256, NTFS file ID ve protected
DACL sonucu native receipt içinde. Normal kurulum kodu 0, iki dosyanın
postcondition'ı `verified`, bağımsız inspect `verified`, rollback
`rolled_back`. Tamamlanmış RUN_ID ile CLI resume aynı SQLite kanıtlarını
ve görevleri döndürdü. Aynı native install operation tekrar gönderildiğinde
receipt ve native gözlemler değişmedi. Session 0 Executor virtual hesabında
yalnız `SeChangeNotifyPrivilege` etkin olarak gözlendi.

| Kanıt | SQLite gözlem ID |
| --- | --- |
| Transfer sonrası hash ve ACL | 2 |
| Bağımsız artifact doğrulama | 6 |
| Kurulum son koşulu | 13 |
| Bağımsız inspect | 17 |
| Rollback son koşulu | 21 |

- **Gerçek OS kesintileri.** `3df04bbf618e49abbf59e29105d1490c` koşusunda
  bir dosya yayınlanmışken test Control süreci sonlandırıldı. Named pipe
  çağrısı kesildi, aynı Executor daha sonra receipt'i tamamladı ve tek
  native dispatch doğrulandı. `722909773ae84a1db38572ae5034b6f5`
  koşusunda test Executor kesildi. Yeni Executor önceki install'ı
  `unknown` olarak açtı. Receipt bulunmadı, duplicate dispatch olmadı.
  Inspect `rollback_required`, sahipliği kanıtlanan kısmi dizin için
  rollback `rolled_back` döndü. Windows operator hesabının private dosyayı
  doğrudan okuması iki koşuda da `PermissionError` verdi.
- **Gerçek admission reddi.** Yanlış hash, kesilmiş artifact, yanlış
  makine, yanlış target, stale grant/fence ve gönderilen dizin parametresi
  reddedildi. Önceki staged artifact ve receipt aynı kaldı.
- **Windows üzerindeki kontrollü fixture hataları.** Kısmi yazma,
  eksik postcondition ile exit 0, disk bütçesi, erişim reddi, timeout,
  3010 ve rollback hatası ayrı koşularda tetiklendi. Disk ve erişim
  fault'ları enjekte edildi. Timeout testi sistem kaynaklarını tüketmedi.
  3010 `reboot_pending` ve `rollback_required` verdi, boot kimliği değişmedi.
  Rollback hata fixture'ı `unknown` verdi. Kısmi dosya, inspect ve NTFS
  karantina adımları gerçek Windows'ta işlendi.

İki W4-A test profilinin SCM kayıtları kaldırıldı. Journal, receipt,
staged paket ve karantina kanıtları tutuldu. Kalıcı servis durumu ve
yapılandırması cleanup öncesi ve sonrası eşleşti.

Son kaynakla mevcut analiz yolları da canlı doğrulandı. POSIX IDA/Ghidra
Control recovery koşusu `781ef0e0021248d6b6450a17309d2ac9` iki motoru
birer kez dispatch etti. Windows IDA, TShark ve Frida ayrı izole SCM
profillerinde geçti. IDA testi onaylı Notepad'in ayrı bir SHA256 eşleşen
kopyasına bağlı test instance'ını kullandı. Analiz testlerinin geçici SCM
kayıtları kaldırıldı ve yalnız IDA test lease'i bırakıldı.

[Receipt, run ID ve dosya hash manifesti](WINDOWS-LAB-W4A-EVIDENCE.json).

## W4-B sınırı

Frida gibi private veri/runtime hazırlığı için aynı artifact pin,
platform uyumu, staging ve postcondition zinciri kullanılabilir.
Paketleri ve lisans/yan etki sözleşmesini ayrı ayrı onaylamak gerekir.
x64dbg eklentisi için sürüm ve oturum uyumu, Procmon için servis/driver
yükleme ve kaldırma kapsamı ayrı kanıt ister. Makine kapsamlı MSI,
registry, driver, servis ve reboot için ayrı typed privileged broker
gerekir. Broker allowlist operation, imzalı veya pinli artifact,
dar servis SID'si, immutable yetki ve fence, native receipt, per-operation
rollback ve reboot sonrası doğrulama uygulamalı. Normal Executor
virtual hesabı bu işlemler için yükseltilmemeli.
