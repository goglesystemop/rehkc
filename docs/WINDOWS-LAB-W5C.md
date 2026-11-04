# W5-C — Procmon uyumluluk hazırlığı ve kernel kaynak engeli

**Durum: `blocked / reconciliation_required`. W5-C tamamlanmadı.**
Bu çalışma gerçek fixture olaylarını, PML finalize/export'u, çok motorlu
korelasyonu veya Gemma4 ajan seçimini başarılı olarak raporlamaz.

Başlangıç `feat/local-orchestration-core`, temiz `e45f0afb9b54c0d1d9e46c7bc859bceae539e420`.
622/622 Linux baseline ve son kaynakla **641/641** regresyon geçti.
Ham kanıtlar `../orchestration-windows-w5c/`; indeks `WINDOWS-LAB-W5C-EVIDENCE.json`.
Önceki W5-B/W5-B-R kanıtları ve çalışan masaüstü kurulumuna dokunulmadı.

## Doğrulanan runtime ve uyumluluk

VM116 salt okunur envanteri Windows 10 Pro x64, `10.0.19045` gösterdi.
Kurulu `C:\Tools\sysinternals\Procmon.exe` ve `Procmon64.exe` sürümü 4.12;
Microsoft Authenticode durumu `Valid`. Mevcut kurulumdaki bu executable'lar
çalıştırılmadı veya değiştirilmedi. Güncel Microsoft sayfası 4.12 için istemci
olarak Windows 11 ve sonrasını listeler; bu bilgi Windows 10 desteği sayılmadı.
[Güncel Microsoft belgesi](https://learn.microsoft.com/en-us/sysinternals/downloads/procmon).

Özgün Microsoft 4.01 indirmesinin arşivlenmiş ZIP'i bulundu. Arşiv bir repack
olarak kabul edilmedi: tüm ZIP'in SHA256'sı Microsoft'un tarihsel winget
manifestiyle **birebir** eşleştirildi; executable ve gömülü driver imzaları
VM116'da çalıştırılmadan ayrıca doğrulandı. Tarihsel Microsoft belgesi bu
sürüm için Windows 10 ve üstünü açıkça listeler.
[4.01 duyurusu](https://techcommunity.microsoft.com/blog/sysinternals-blog/process-monitor-v4-01/4172999),
[sabit winget manifesti](https://github.com/microsoft/winget-pkgs/blob/983dc7089961b11ae992aa81d00ff5b5b1483561/manifests/m/Microsoft/Sysinternals/ProcessMonitor/4.01/Microsoft.Sysinternals.ProcessMonitor.installer.yaml),
[sabit tarihsel destek belgesi](https://github.com/MicrosoftDocs/sysinternals/blob/6e0c6db78047d5c6a20f73339b27a0618ac27af8/sysinternals/downloads/procmon.md).

| Nesne | Sürüm / SHA256 |
| --- | --- |
| Özgün `ProcessMonitor.zip` | 4.01; `d4ed579fdc1957fde0124dd41efd8d72af0529254984bfa5a3864ecd8b539252` |
| `Procmon64.exe` | 4.01, x64; `3e15995894f38b2eead95f7ff714585471f34f3af3d8f50a7f83344781502468` |
| Gömülü `RCDRIVERNT` | 4.01, x64; `2a5a61bda7b7b5d6e69b588ffbf625a1534d5a94f39801f6e0376774aa103dd9` |

Executable imzası Microsoft Corporation, driver imzası Microsoft Windows
Hardware Compatibility Publisher, her ikisi `Valid`. Driver PE kaynağı
7-Zip ile statik olarak çıkarıldı; PML binary parser yazılmadı. 4.01'in gömülü
usage kaynağı CLI'yi doğrular: `/BackingFile`, `/WaitForIdle`, `/OpenLog`,
`/SaveAs`, `/NoConnect`, `/AcceptEula`, `/Quiet`, `/Minimized`.
**`/Terminate` tüm Procmon örneklerini kapatır; hiçbir denemede kullanılmadı.**

## Gerçek bulgu ve neden duruldu

İlk envanter SCM/WMI kayıtlarına dayanıyordu. Bu, kernel modülünün yüklenmiş
olup olmadığını tek başına kanıtlamıyordu; ilk kontroldeki bu eksik düzeltildi.
Procmon 4.01, SCM kaydı ve `ImagePath` kaybolduğunda bile `PROCMON24` modülünü
kernel'de tutabiliyor. Ayar anahtarı ve imzalı `.sys` dosyası da kalabiliyor.

Son kaynakta gerçek PSAPI `EnumDeviceDrivers` + `GetDeviceDriverFileNameW`
ölçümü modülün yüklü olduğunu gösterdi. `fltmc filters` bağımsız sorgusu:
`PROCMON24`, instance sayısı **0**, altitude **385200**, frame **0**.
SCM kaydı yok ve standart adlarla çalışan Procmon process'i gözlenmedi.
**Bu iki yokluk kernel unload kanıtı değildir.** Kernel adresleri rapora
veya model bağlamına aktarılmadı.
[Microsoft PSAPI sözleşmesi](https://learn.microsoft.com/en-us/windows/win32/api/psapi/nf-psapi-enumdevicedrivers),
[driver dosya yolu API'si](https://learn.microsoft.com/en-us/windows/win32/api/psapi/nf-psapi-getdevicedriverfilenamew).

İlk native denemeden önce PSAPI kernel-absence baseline'ı alınmadığı için bu
yükleme neslinin sahipliği kesinleştirilemedi. Dosyanın hash'i ve imzası
sürümü kanıtlar; yüklemeyi hangi oturumun başlattığını kanıtlamaz. Önceki
SCM-only gözlemler geriye dönük kernel-absence kanıtına çevrilmedi.

Son üç deneme yüklü driver'ı görüp collector **başlatmadan** reddedildi.
Zorla `NtUnloadDriver`, `fltmc unload`, driver/registry silimi veya reboot
yapılmadı. **Kernel cleanup tamamlanmadı; driver yüklü bırakıldı ve durum
`reconciliation_required`.** Sıfır instance tek başına unload yetkisi değildir.
Başka bir oturumun kaynağı olabilecek modül otomatik benimsenmedi.

## Uygulanan küçük dilim

| Kaynak | Değişiklik |
| --- | --- |
| `app/rea_procmon.py` | Sabit 4.01 katalog pin'leri; metadata/runtime ayrımı; Windows10 sürüm kapısı; kota, ownership, driver kayıt/kernel sınıflandırması. |
| `app/rea_lab_windows_procmon_probe.py` | Yalnız `lab.procmon.compatibility` tanısı; Session0 Broker, salt okunur PSAPI/SCM/process incelemesi, global mutex, bağımsız watchdog, private PML ve sahipli HWND close hazırlığı. |
| Mevcut service installer/policy/backend | Yeni, ayrı, demand-start test Broker profili; normal Executor hesabı/yetkileri aynı. Modelden komut/path/driver adı alınmaz. |
| `app/rea_lab_scm.py` | Yalnız yeni `REA-Test-<32hex>-Broker` için dar driver-probe privilege listesi. Kalıcı servis, normal Executor ve automatic profil bu listeden yararlanamaz. |
| `app/rea_lab_windows_process.py` | İsteğe bağlı `guarded_detached`: parent ölümünde hayatta kalan watchdog için CPU/memory/process Job sınırları; mevcut detached varsayılanı değişmez. |
| `tests/windows_procmon_service_*.py`, mevcut W3 bootstrap | Source/hash-pinned, yalnız operatörün başlattığı izole compatibility SCM testleri. |
| `tests/fixtures/windows_procmon_fixture.c`, `windows_procmon_witness.s`, build script | Kaynağı bilinen ayrı PE/DLL hazırlığı; önceki fixture'lar değişmez. **Windows'ta çalıştırılmadı.** |
| `tests/test_windows_procmon.py` | 19 taşınabilir pozitif/negatif sözleşme testi. |

İkinci scheduler/evidence store veya genel Administrator shell endpoint'i
oluşturulmadı. Mevcut LabStore, HMAC client, OperationRegistry, ProcessOwner,
Job, Windows Control/Broker hosting ve native receipt yapıları kullanıldı.
Broker LocalSystem'dir; bu **normal Windows Executor'ın yükseltilmesi değildir**.
Yalnız bu geçici Broker'a `SeChangeNotifyPrivilege`, `SeLoadDriverPrivilege`,
`SeDebugPrivilege` tanımlandı; mevcut kullanıcı/LSA hakları değiştirilmedi.

`analysis.procmon_owned_capture` **henüz kayıtlı bir ajan eylemi değildir**.
Compatibility provider `analysis_available=false` bildirir; remote LabTools
ve model action listesine bir capture yeteneği eklenmedi. Global mutex makine
nesnesidir, Worker UUID'si değildir; kalıcı makineler arası collector journal
ve üretim reconciliation sözleşmesi ise henüz tamamlanmadı.

## İlk denemeler, receipt ve SQLite

| Deneme | Gerçek sonuç |
| --- | --- |
| 1 | Zorunlu operation discovery eksikti; Broker readiness'e ulaşmadan kapandı. Capture/dispatch yok. |
| 2 | Watchdog ve Procmon başladı; eksik final diagnostic nedeniyle native operation `unknown`, receipt **null** kaldı. |
| 3 | `ImagePath` bulunmayan kayıt tanısında durdu. Bu sonuç capture başarısı değildir. |
| 4 | 64 MiB kota gerçek Windows koşusunda devreye girdi. PML'nin ilk mantıksal boyutu **128 MiB** ölçüldü; finalize edilmemiş veri korundu. |
| 5 | SCM-only readiness yedi saniyede doğrulanamadı; owned Procmon Job'u kapatıldı. Bu gözlem kernel'de driver yok demek değildi. |
| 6–8 | PSAPI ile yüklü driver kesinleştirildi; admission collector başlatmadan reddedildi. 8. koşu son app kaynak kimliğiyle. |

128 MiB ilk boyut, backing-file preallocation ile uyumludur; 128 MiB faydalı
event yakalandığı iddia edilmez. Ölçüme dayanarak sonraki profile 192 MiB
PML üst sınırı kondu; XML/parser 16 MiB, minimum free disk 512 MiB,
wall 35 saniye, CPU 20 saniye ve process memory 512 MiB sınırları korundu.
Watchdog ayrı bounded Job'da parent/SSH bağlantısından bağımsızdır. İlk 64 MiB
kota kesintisi gerçektir; güncel tüm kota/recovery yollarının canlı kabulü
tamamlandı sayılmaz. Event sayısı ve normalize evidence sınırlarının uçtan
uca uygulanması parser/capture aşamasının henüz eksik kısmıdır.

Önemli RUN_ID'ler:

- Receipt'siz unknown: `72f996f343254500a03f10c2e84a3c04`, operation
  `9fa51687fb65c1f4b9722b4c64f716256371e529061231fead43d3796ecc2e63`.
- Gerçek kota: `a70a231aef5240f78bd78b90b8d29a8e`.
- Son salt okunur admission reddi: `b65d7783a1a043439e9af0db98aa2883`, operation
  `cd05beeb48207c502c720c55e759a4ebed66f19f1a6a51845e5413f2eedcde94`.

Son diagnostic receipt SHA256:
`18d02565b4c1a05d6e1faa5162f0b0073ef862fa8997975fad9d171d84c377d4`.
Bu, **reddedilmiş compatibility incelemesinin** tamamlanmış receipt'idir;
capture başarısı veya analiz hedefinin doğrulandığı anlamına gelmez.

Mevcut EvidenceStore'a verified receipt/body SHA256 kontrolünden sonra
7 tanısal kayıt aktarıldı. `diagnostic-evidence.sqlite`, `quick_check=ok`;
unknown yerel evidence `#1`, son diagnostic `#7`, native observation `#1`.
Kaynak Windows LabStore'ların hash/operation/observation bilgileri manifestte.
Eski unknown task/rezervasyon ve receipt yokluğu korundu. Bu aktarım yerel
TaskStore resume veya Planning/Analysis/Critic akışı olarak sunulmaz.

Son app ve son Windows staging code identity:
`f93457f8ff14634b62c04db8d45d3723e6b5fc66f288f1d75f0e6b1ece86b289`.
Sekiz koşu yeni RUN_ID/profil kullanır; aynı native işlemin tekrar resume'u
olarak sunulmaz. Yedi native diagnostic dispatch, üç Procmon startup gözlendi;
duplicate/resume capture testi **yapılmadı**.

## Test kapsamı ve korunanlar

641 Linux testi son app kaynağıyla tam çalıştı. Yeni 19 test; yanlış hash,
imza/publisher, 4.12/Windows10, unknown OS, eksik inventory, mevcut collector,
grant/global lease/disk, quota, stale process generation, kernel/SCM ayrımı,
driver path ve ayrı Broker privilege sözleşmelerini sınar. Bunlar sentetik
sözleşme testleridir; kernel capture veya fault injection değildir.

Yeni PE SHA256 `5b5778227a1155b1bfa094d089d0dc2144abd8643e636dc5531e1562d2d3c8e2`;
DLL SHA256 `67ce00706764c98a1caed08b226e9746e3a0500ef4926729ee8f970f6d2155aa`.
CRT-free fixture dosya read/write, scoped HKCU, hash-pinned DLL ve benign
child kaynaklarını içerir. Linux gcc MS ABI instruction çıktısı mevcut
MinGW binutils ile gerçek PE/DLL'ye bağlandı. Build assembly ve compiler
kimliği korundu. **Bu build, Windows davranış doğrulaması değildir.**

Son gerçek SCM kontrolü **16/16 geçici servis kaydının yokluğunu** doğruladı.
Oluşturulan 10 watchdog/collector process neslinin boot/birth kimlikleriyle
sona erdiği doğrulandı. Kalıcı REA config/PID'leri, orijinal x64dbg'nin 36
runtime/plugin hash'i, orijinal Procmon 4.12 executable hash'leri ve Manalyze
hash'i aynı; SSH çalışıyor. Kanıtlar ve private runtime'lar silinmedi.
System-account Procmon EULA/cache etkileri kullanıcıya ait mevcut 4.12
kurulumunun güncellenmesi değildir; önceki System ayarları bilinmediğinden
registry'de körlemesine geri alma yapılmadı.

IDA `8737` dinleyicisi yok: **blocked**, oturum/lisans/start task değiştirilmedi.
Yeni gerçek Frida/x64dbg/TShark/Manalyze analizleri bu engelden sonra tekrar
üretilmedi; ilgili Linux regresyonları geçti ve korunmuş önceki canlı
kanıtlar yeni W5-C başarısı sayılmadı. LM Studio'ya yeni model isteği,
SSH/IDA servis restart'ı, VM/snapshot/ağ değişikliği veya GitHub push yok.
REHKC 0.4.0 kurulumu/ayarları güncellenmedi.

## On iki teslimat sorusunun yanıtı ve devam sırası

1. **Sürüm?** Gerçek Microsoft 4.01 executable/driver doğrulandı. Kurulu 4.12 korunuyor.
2. **Windows10?** Sabit tarihsel Microsoft destek belgesi, resmî paket hash'i ve gerçek Windows Authenticode. Tam capture uyumluluğu henüz kanıtlanmadı.
3. **Session0?** Broker/watchdog/Procmon Session0 startup gözlendi. Capture-ready + normal stop + export bütünü geçmedi.
4. **Hangi kernel olayları?** Hedefe bağlanmış file/registry/process/DLL olaylarının **hiçbiri henüz doğrulanmadı**.
5. **PML/export?** Native backing file oluştu; finalize/reopen/export doğrulanmadı. Dosya varlığı başarı değildir.
6. **Global etkiler?** PROCMON24 kernel'de yüklü, 0 filter instance; System driver dosyası/cache ve EULA etkisi var. Kernel cleanup bitmedi.
7. **Kesintiler?** Gerçek quota cut ve receipt'siz unknown var. İstenen Control/Executor/SSH capture recovery deneyleri yapılmadı.
8. **Tekrar capture?** Yeni bağımsız compatibility koşuları var; aynı RUN_ID duplicate/resume kabulü yapılmadı.
9. **Korelasyon?** Yeni Procmon native observation/correlation yok. Eski Ghidra/Frida/x64dbg yolları korunuyor.
10. **Gemma4?** Procmon seçimi/durable agent run yapılmadı; sahte ajan sonucu yok.
11. **Başka oturum/servis?** Başlangıç ve son envanterde standart Procmon process'i yoktu; mevcut kalıcı servisler değişmedi. Renamed collector keşfi/global session kontratı henüz geniş kabul testinden geçmedi. Global terminate kullanılmadı.
12. **Engel?** Yüklü kernel modülünün başlangıç sahipliği ve güvenli yaşam döngüsü uzlaştırılmalı.

Önce kernel kaynağı için salt okunur PSAPI + Filter Manager + kaynak journal
kanıtlarıyla bir operator recovery/ownership sözleşmesi tamamlanmalı. Yalnız
dosya hash'i, SCM yokluğu veya 0 instance otomatik unload izni üretmemeli.
Sahiplik kanıtlanamıyorsa bu VM'yi reboot/force-unload ile değiştirmek yerine
uygun, ayrıca onaylanmış temiz test ortamında **ilk kernel baseline'ı capture
öncesinde** alınmalı. Borrowed-driver modu da bağımlılık ve normal close'un
driver üzerindeki etkisi doğrulanmadan etkinleştirilmemeli.

Ardından global kalıcı collector journal + inspect/reconcile/release,
normal düşük-yetkili fixture yürütmesi, native PML finalize/export ve
identity-bound parser/oracle; sonra cross-engine correlation, gerçek Gemma4
seçimi ve Control/Executor/collector/SSH/duplicate-resume kabulü gelir.
Bu sırayı atlayarak mevcut profile bir analiz capability'si eklenmedi.
