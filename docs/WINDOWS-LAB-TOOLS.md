# Windows araç keşfi ve entegrasyon öncelik matrisi

**W4-A güncellemesi:** [Özel paket hazırlama](WINDOWS-LAB-W4A.md) onaylı
veri paketi için ayrı SCM profili, postcondition ve rollback sağlar.
Paket hazırlama kanıtı ile araç runtime doğrulaması ayrı değerlendirilir.

**W3-A güncellemesi:** [IDA read operasyonları](WINDOWS-LAB-W3A.md) ayrı
Windows SCM `ida-read-v1` profillerinde doğrulandı. Bu kanıt mevcut borrowed
database, onaylı SHA ve dört dar işlemle sınırlıdır. W1 metadata kayıtları,
kalıcı servis registry'si ve diğer araçların runtime durumu değiştirilmedi.

**W3-B güncellemesi** [Çevrimdışı TShark](WINDOWS-LAB-W3B.md) ayrı SCM
profilinde onaylı capture dosyalarını ayrıştırır ve yapılandırılmış paket
kanıtlarını aynı receipt zincirinden aktarır.

**W3-C güncellemesi** [Sahipli süreçte Frida](WINDOWS-LAB-W3C.md) ayrı SCM
profilinde incelenmiş tek Windows fixture export’unun çağrılarını, detach
ve hedef exit bilgisini aynı receipt zincirinden aktarır.

**W1 güncellemesi:** onaylı literal candidate'lar için metadata adapter'ı artık
mevcut; IDA/Notepad dosya metadata'sı gerçek Windows'ta alındı
([kanıt ve kapsam](WINDOWS-LAB-W1.md)). Aşağıdaki tablonun kurulum/runtime
envanteri `ab5ca70` plan baseline'ıdır; W1 metadata gözlemi tool runtime
entegrasyonunu veya sonraki fazları tamamlamaz.

2026-11-02; `717fd3d` kodu / önceki canlı kanıtlar. Bu tur Windows envanteri
alınmadı. **Resmî dokümanda API bulunması, VM 116'da tool kurulu/çalışır/entegre
olduğu anlamına gelmez.** Ana [mimari](WINDOWS-LAB-ARCHITECTURE.md) ve
[W1 görevi](WINDOWS-LAB-PHASE1.md) ile birlikte okunur.

## 1. Envanter ve doğrulama seviyeleri

Her capability ayrı kaydedilir: `unknown`, `metadata_observed`, `probe_verified`,
`operation_verified`, `unavailable`, `blocked` + reason. Bunlar önerilen snapshot
alanlarıdır; bugünkü Worker'ın native state enum'una eklenmiş değillerdir.
Her kayıtta machine/OS/build/arch, tool path+SHA256+file version, adapter/runtime
version, probe/schema/template hash, authenticated source, observed_at/TTL,
input/output hashes, privilege ve evidence ref bulunur. Directory/path varlığı
çalışabilirlik, `--version` de hedef analiz başarısı sayılmaz.

W1 registry uninstall kayıtları (32/64-bit view), operator'ın izinli araç kökleri
ve file version/signature metadata'sıyla keşif yapar. Disk çapında recursive scan,
`Win32_Product`, registry yazımı, package install ve ilk çalıştırma/EULA kabulü
yoktur. Tool listesi allowlist katalogdan gelir; gözlenen dosyanın adı/path'i
otomatik executable komutuna dönüşmez. Yetersiz erişim missing değil blocked,
tarama scope'unda bulunamama da global “kurulu değil” olarak raporlanmaz.

W3 ve sonraki ayrı smoke testler yalnız izinli operation'ları, bilinen input'u
ve bounded scratch alanını kullanır. EULA/driver/init davranışı keşfedilmediyse
tool çalıştırılmaz. Version metadata, runtime probe ve native başarı ayrı kalır.

## 2. Öncelik ve mevcut durum

| Öncelik / tool | VM 116 için eldeki kanıt | API/MCP/SDK ve CLI yaklaşımı | GUI / ilk gerçek doğrulama |
|---|---|---|---|
| **P0 IDA Pro / Hex-Rays** | Önceki resmî MCP üzerinden gerçek functions/disassembly/pseudocode/entry-xrefs ve ajan/recovery kanıtı var. 9.5 sürüm/env kullanıcı envanteri; embedded runtime ayrı sorgulanmalı | Mevcut `IdaProvider` reviewed templates ve explicit instance. Mevcut MCP araç yüzeyi esas; güncel internet sürümünün fazladan API'si varsayılmaz | Mevcut açık DB borrowed; fresh native service/headless deployment ayrı smoke. GUI otomasyonu gerekmez |
| **P0 Windows temel inventory/hash/process/service status** | Genel typed adapter henüz yok; SSH varlığı kullanıcı bildirimi | Fixed PowerShell metadata/CIM/registry sorguları; sonra Win32 API | GUI yok. W1'de sınırlı read-only JSON envanter ilk teslimat |
| **P1 TShark offline** | Windows'ta kurulum/versiyon/CLI çalışması doğrulanmadı; upstream PCAP kodu yeni scheduler entegrasyonu değil | TShark saved pcap input ve structured output; varsa `-r` + sabit fields/JSON parser | GUI yok. Source-known pcap'te beklenen paket sayısı/alanları; live capture yok |
| **P1 Ghidra** | Kubuntu 12.1.4 canlı entegrasyonu var; Windows yerel kurulum bilinmiyor | Mevcut headless/SDK pattern, Windows Java/launcher ve process backend uyarlanmalı | GUI zorunlu değil; ilk etapta mevcut Linux Ghidra'yı kullan, ikinci büyük kurulum yapma |
| **P2 Frida** | Upstream instrumentation manager kodu var; yeni scheduler Windows endpoint'i ve kurulu Frida doğrulanmadı | Python/Frida API, spawn/attach + reviewed script katalogları; model JS doğrudan çalıştırılmaz | Genellikle GUI yok. Sadece kaynağı bilinen kendi benign child'ında trace/hook doğrulaması |
| **P2 x64dbg / x32dbg** | Yeni Python adapter yok, kurulu olduğu doğrulanmadı | Resmî plugin SDK ve scripting surface var; mevcut sürüm/plugin envanteri incelenmeli. Headless/MCP desteği varsayılmaz | Önce plugin/command scripting; yalnız API gap veya desktop bağımlılığı kanıtlanırsa session GUI Worker. Benign x64/x86 debuggee |
| **P2 dumpcap / live capture** | Kurulum, Npcap/driver yetkisi ve adapter doğrulanmadı | CLI interface discovery + bounded capture; capture privileges ve Npcap lisansı/profili ayrıca | GUI gerekmez; seçili izinli interface ve benign test trafiği. Normal lab ağını kapatmaz |
| **P2 Procmon** | Kurulum/driver/adapter/uyumluluk doğrulanmadı | Logging ve file/registry/process telemetry yetenekleri var; CLI seçenekleri kurulu sürümün resmî help'iyle sabitlenmeli | Driver/elevation/EULA yan etkileri ayrı grant. İlk probe native metadata; sonra yalnız test child'ına ait log. W1'de başlatılmaz |
| **P3 XRefer** | 1.0.4 kullanıcı bildirimi; adapter'a özgü canlı kullanım yok | IDA plugin/API sürümü ayrı probe; generic execute_python'e keyfî model kodu verilmez | Plugin state/main-thread ihtiyacı somut ölçülür; GUI Worker varsayılmaz |
| **P3 Process Explorer** | Kurulu/çalışır/entegre olduğu doğrulanmadı | Genel SDK/MCP remote control varmış gibi kabul edilmez; temel process/handle inventory için Win32/CIM tercih edilir | Tool'a özgü yalnız GUI'den alınabilen ihtiyaç varsa GUI Worker; ilk sürüm için gerekli değil |
| **P3 angr** | Yeni scheduler Windows adapter yok; ortam doğrulanmadı | Python API; ayrı pinned venv, solver/arch/import smoke. Önce zaten uygun Linux executor seçilebilir | GUI yok. Bilinen kaynak fonksiyonunda solver sonucu + bağımsız fixture expected output; Windows uyumluluğu sürüm bazında test |
| **P3 PE analiz araçları** | REA'nın yerel PE preflight/statik yolları mevcut; Windows'taki ek tools bilinmiyor | Önce mevcut parser; gelecekte ayrı pinned parser/CLI adapter katalogları. Her “PE tool” tek yetenek sayılmaz | PE header/import/export fixture expected fields. Büyük/bozuk input kaynak bütçesi, dosyayı çalıştırmama |
| **P3 radare2 / RetDec** | Linux statik yolları/adapters mevcut; Windows native tool health ve process portu doğrulanmadı | Mevcut API/CLI pattern korunur; Windows path/runtime/exit/output schema test edilmeden advertise edilmez | GUI gerekmez. Önce mevcut Linux fallback'i kullan |
| **P4 FLARE-VM ve diğer araçlar** | Windows envanteri alınmadı; FLARE-VM bulunduğu veya içindeki tüm tools'un çalıştığı bilinmiyor | FLARE-VM tool suite provisioning script'leridir, analiz RPC'si değil. Her installed bileşen ayrı keşfedilir | Komple FLARE kurulumu ilk fazlarda yok; gereksinim/kaynak/security etkisi ayrı task/grant. Unknown tools sadece metadata |

P0 önce mevcut IDA entegrasyonunu korumak ve gerçek host görünürlüğü kazanmak;
P1 düşük yan etkili ikinci native CLI kanıtı; P2 kontrollü instrumentation/capture;
P3/P4 göreve göre. Aynı anda bütün tools'u kurmak/adapter yazmak planlanmaz.

## 3. Oturum, veri, kaynak ve doğrulama

| Tool grubu | Girdi → çıktı / ownership | Native recovery ve kanıt | Kaynak / gerekli yetki |
|---|---|---|---|
| IDA/Hex-Rays/XRefer | Approved SHA→DB instance + adres/symbol → yapılandırılmış fonksiyon/pseudocode/xref veya plugin sonucu | Her query target hash+DB+instance+template sürümü; ortak MCP/GUI borrowed, `close/kill` yok. Executor receipt sonrası recover; bağımsız server operation receipt yok. XRefer'a bu garanti otomatik devredilmez | DB/endpoint lease, decompiler/license slots; kullanıcı context ve plugin/version uyumu |
| Ghidra | Bilinen binary, bounded project/script → pseudocode/observation | Executor stdio/headless child tree sahibi; final adapter response, target hash ve receipt. Executor ölürse PID/project dosyası completion sayılmaz | JDK sürümü, RAM/disk, existing exclusive lease; user scratch |
| TShark / dumpcap | Bilinen pcap veya izinli interface+capture bütçesi → pcapng/JSON/fields + counts | File hash+parse schema+exit+capture termination coverage. Dosya oluşması final değil; receipt ve drops/truncation bilgisi gerekir | Offline user read; live driver/interface privilege ve disk/time/packet cap; GUI Wireshark gerekmez |
| Frida / x64dbg | Approved own process birth+input hash + sabit hook/script → trace/events/register/memory | Session, target PID+creation identity, script/plugin hash, detach/stop cause ve event completeness. Bağlantı koptu diye otomatik tekrar attach/run yok | Debug/injection rights, arch, code-sign/protection uyumu, memory/time bütçesi; kullanıcı süreçleri kapsam dışı |
| Procmon / Process Explorer | İzinli process scope+filters → log veya diagnostic evidence | Kaynak process/filter/version/time window, log kapanışı + parse kontrolü; ekran görüntüsü veya PML varlığı tek başına success değil. Başka Procmon capture'ı stop edilmez | Driver/admin ihtiyacı tool bazında; GUI session ayrıca, logging disk cap |
| angr / PE / diğer CLI | SHA-pinned input + adapter params → bounded symbolic/static results | Solver/timeout/coverage ve bağımsız test oracle'ı; sadece solver “sat” davranış eşdeğerliği değildir | Ayrı venv/solver/CPU/RAM cap; genellikle user scope |
| FLARE suite | Onaylı package manifest → bileşen metadata/install postconditions | Suite varlığı her tool sağlıklı demek değildir; install receipt ve her component health ayrı | Büyük disk/network/reboot/security policy etkisi; W1/W2 kapsam dışı |

## 4. Sürüm/uyumluluk ve resmî dayanaklar

- IDA'nın [resmî MCP projesi](https://github.com/HexRaysSA/ida-mcp) ile deployed
  `20261028.0.3` tool inventory ayrı tutulur. Esas adapter sözleşmesi repo
  `rea_ida.py::_prepare` ve [mevcut canlı kanıt](WORKER-CRASH-RECOVERY.md).
- [Ghidra resmî kaynakları](https://github.com/NationalSecurityAgency/ghidra)
  Windows/headless/scripting yaklaşımını destekler; bugün master JDK 25 isterken
  bu projenin son doğrulanmış Linux toolchain'i JDK 21'dir. Kurulu sürümün
  manifest/release gereksinimi esas; master gereksinimi otomatik güncelleme değildir.
- [x64dbg geliştirici belgeleri](https://help.x64dbg.com/en/latest/developers/index.html)
  plugin/scripting yollarını tanımlar; bu, deployed headless veya MCP sunucusu
  bulunduğu iddiası değildir.
- [TShark](https://www.wireshark.org/docs/man-pages/tshark.html) offline/structured
  çıktı; [dumpcap](https://www.wireshark.org/docs/man-pages/dumpcap.html) interface
  ve bounded capture için dayanak. Yeni seçenekler kurulu version/help'e göre seçilir.
- [Frida modes](https://frida.re/docs/modes/) API spawn/attach ve script yaşamını
  açıklar. Native detach/reconciliation yeteneği ayrıca gerçek handler testidir.
- **Windows 10 uyumluluğu açık kapıdır:** okunan güncel
  [Procmon](https://learn.microsoft.com/en-us/sysinternals/downloads/procmon) ve
  [Process Explorer](https://learn.microsoft.com/en-us/sysinternals/downloads/process-explorer)
  sayfaları client için Windows 11+ belirtir. VM 116 Windows 10 olduğu için
  “en son sürümü kur” planlanmaz. Mevcut sürümün resmî uyumluluğu/kurulum hash'i
  doğrulanır; uygun paket yoksa blocked veya başka diagnostic yöntem seçilir.
- [angr kurulum belgesi](https://docs.angr.io/en/latest/getting-started/installing.html)
  izole Python ortamını önerir; IDAPython venv'iyle birleştirilmez. Burada native
  Windows solver/toolchain uyumluluğu doğrulanmış değildir.
- [FLARE-VM resmî README](https://github.com/mandiant/flare-vm) geniş provisioning
  ve kapasite/security policy etkileri içerir. Bunları VM 116'ya uygulamak bu
  planın veya gelecekteki rutin tek-tool kurulum yetkisinin örtülü parçası değildir.

Resmî sayfalar API tasarımı için okundu, hiçbirindeki kurulum/servis/ağ komutu
çalıştırılmadı. Versiyon/kurulum bilinmiyorsa unknown kalır; LLM'nin bildiği
tool adı capability advertisement'ına dönüşmez.
