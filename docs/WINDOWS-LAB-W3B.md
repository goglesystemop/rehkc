# W3-B — Windows Worker ile çevrimdışı TShark

Başlangıç `a5890db`, dal `feat/local-orchestration-core`. W3-B, IDA’dan
bağımsız bir CLI aracını mevcut Windows Lab Worker, görev günlüğü, receipt ve
SQLite kanıt zincirine bağlar. `tshark-offline-v1` ayrı bir SCM test profilidir.
Yetkisi bir onaylı capture SHA256’sı ve `analysis.tshark_packets/1` işlemiyle
sınırlıdır. Girdi kapsamı `offline_packet_capture`, kanıt türü
`packet_capture_observation`. IDA statik sağlayıcısı kendi kapsamını korur.

## İşlem sınırı ve kanıt

- Operatör, kurulu `Program Files\Wireshark\tshark.exe` dosyasının yolunu,
  SHA256’sını ve sürümünü sabitler. Worker başlangıçta Job içinde sürümü
  kontrol eder. Her analizde executable hash’i ve x64 PE başlığı doğrulanır.
  Onaylı girdi, reparse ve ACL kontrollerinden geçen salt okunur bir handle
  ile tutulur. Çocuk süreç bitene kadar dosyanın yazılması veya yeniden
  adlandırılması engellenir.
- Tek sabit CLI şablonu `-n -r <approved-input> -T fields` ve 14 alan kullanır.
  `all`, `tcp` ve `udp` seçimleri ayrıştırılmış satırlar üzerinde uygulanır.
  Model komut, dosya yolu veya TShark filtresi gönderemez. Standart girdi
  kapalıdır. Preferences, home ve geçici dizinler Worker’ın özel alanındadır.
  PATH sistem diziniyle sınırlıdır.
  [TShark kılavuzu](https://www.wireshark.org/docs/man-pages/tshark.html)
- Job sınırları 1 süreç, 15 saniye CPU, 30 saniye duvar süresi ve 512 MiB
  bellek. Çıktı sınırları 4 MiB stdout ve 16 KiB stderr. Girdi en fazla
  16 MiB ve 16.384 tam Ethernet frame içerir. Klasik PCAP 2.4 ve tek
  bölüm/tek Ethernet arayüzü/Enhanced Packet Block kullanan seçeneksiz
  PCAPNG 1.0 kabul edilir. Truncated frame, bozuk blok veya destek dışı
  kapsayıcı reddedilir.
- Worker her satırın numarasını, timestamp’ini, yakalanan ve asıl uzunluğunu
  bağımsız girdi çerçevelemesiyle karşılaştırır. Eksik/fazla satır, bozuk alan,
  `_ws.malformed`, dolu stderr veya sıfır dışı exit tamamlanmış analiz
  sayılmaz. Sonuç toplam sayı, filtrelenmiş sayı, protokol başına paket sayısı,
  capture zaman aralığı ve ilk 12 eşleşmenin IP/port alanlarını taşır. Alan
  başına ilk değer kullanılır ve örnek listesi kesildiyse açıkça belirtilir.
- Receipt girdi, işlem, Worker ve sonuç hash’lerini bağlar. Kanıt ayrıca
  executable sürüm/hash’ini, argüman şablonu hash’ini, Job sınırlarını, exit
  ve stdout/stderr hash’lerini, süreç doğum kimliğini, Session 0 Executor
  hesabını ve coverage durumunu taşır. Yerel import, receipt → observation →
  tool result bağlantılarını tek SQLite işleminde kurar. Ajan akışındaki
  son doğrulayıcı dosya hash’ini yeniden alır ve paket sayısı/zaman aralığını
  eşleştirir. Protokol yorumunu kaynak fixture ile ayrı test ederiz.

## Kullanım

Operatör sürümlü test profilini onaylı capture ve mevcut Windows Python ile
hazırlar. `tests/windows_tshark_service_driver.py --help` sentetik fixture
üreten canlı doğrulama sürücüsüdür. Kendi onaylı capture dosyası için
`app/rea_lab_windows_service_install.py install --help` altındaki
`--tshark-profile` kullanılır. Profilde `executable`, `sha256`, `version`
bulunur. Windows kaynak snapshot’ı ve mevcut Windows Python yolu, benzersiz
`REA-Test-<UUID>` çifti ve önceden onaylı capture gerekir. Control ve Executor
başlatıldıktan sonra istemci W3-A’nın mevcut host-key sabitlemeli SSH relay
enrollment’ı üzerinden bağlanır. Kalıcı hash-only çift bu profili kabul etmez.

### Modelsiz ve kalıcı özet

```bash
python3 app/rea_lab_capture.py "$approved_capture" --state "$evidence_db" \
  --lab-config "$enrolled_client" --filter all
```

### Planning, Analysis ve Critic akışı

```bash
python3 app/rea_llm_orchestration.py "$approved_capture" --state "$evidence_db" \
  --lab-config "$enrolled_client" --durable --provider lmstudio \
  --base "$lm_studio_base" --model gemma4-12b --context 16384 \
  --goal 'Count the recorded packets and protocols using TShark and cite the evidence.'
```

Resume için aynı girdi, veritabanı, enrollment ve analiz seçenekleriyle
`--resume RUN_ID` eklenir. Belirsiz native sonucun uzlaştırılması mevcut
Worker receipt/recovery kurallarına tabidir.

## Doğrulama

### Kurulum ve doğrudan CLI

W1 salt okunur Windows 10 VM 116 envanteri Program Files altında TShark
dosyasını `metadata_observed` olarak kaydetti. Ardından sabit CLI
`--version`, `--help` ve `-G folders` başarılı oldu. Sürüm **4.6.9**
(`v4.6.9-0-g2d548b197c75`), mimari **x86-64**, executable SHA256
`662e10fd28a8c58575fe567845d0248080a2856c3d18d6f2ff7a4b4c8511f69b`.
Kurulu Wireshark DLL’leriyle çalıştı. Sürüm çıktısı Npcap 1.90 ve libpcap
1.10.7 bildirdi. Çevrimdışı okuma canlı yakalama veya sürücü yönetimi
yetkisi gerektirmedi.

Dört paketlik deterministik PCAP ve PCAPNG örnekleri hem `fields` hem
`json` kipinde exit 0 ve boş stderr verdi. Paket numaraları, kaynak
adresler ve UDP hedef portları JSON’da, TCP/UDP ve IPv4/IPv6 sayıları,
IP/port ve zaman alanları da fields çıktısında kaynak fixture ile
eşleşti. Örnek dağılımı 3 UDP, 1 TCP, 3 IPv4 ve 1 IPv6. Bunlar RFC
dokümantasyon adresleri kullanan sentetik veri dosyalarıdır.

### Windows Service ve modelsiz REA

SCM testinde gerçek Job ve aynı dört frame’den üretilen 16.384 paketlik
PCAPNG kullanıldı. TShark 12.288 UDP, 4.096 TCP, 12.288 IPv4 ve 4.096
IPv6 paket buldu. Girdi SHA256
`cd5fc1615cb67c5e90ce223539ea084e6e71f7fe120ef2c7f9c33aee278c57c9`.
Onaylı girdi Worker’daki özel kopyadan okundu. İkinci submit aynı
receipt’i döndürdü. Journal’da bir native dispatch ve bir TShark child
başlangıcı var. Kubuntu’daki modelsiz istemci SQLite’ta receipt **2**,
paket gözlemi **3** ve tool result **4** bağlantılarını kurdu.

Gerçek yanlış girdi SHA, yanlış makine, yanlış pipe SID, stale fence ve
enjekte edilmiş filtre reddedildi. Truncated PCAPNG servis kurulumu
öncesinde reddedildi. Gerçek receipt’in yerel kopyasında payload, receipt
hash, process boot identity ve template hash değiştirme girişimleri
ayrı ayrı reddedildi.

Modelsiz `udp` koşusu 16.384 girdi paketinin 12.288’ini eşleştirdi.
Farklı filtre de kendi işlem ve receipt kimliğiyle kaydedildi.

### Gerçek Planning → Analysis → Critic → Replanning

Yerel LM Studio `gemma4-12b` modeli `/v1/chat/completions` üzerinden
çağrıldı. Son koşu `8a617ae7af4647ee9619be34d2b232a3`. Planning **10**
ve Analysis **13** genel ayrıştırmayı seçti. İlk receipt, gözlem ve
sonuç **18 → 19 → 20**. Critic **32**, UDP doğrulaması istedi ve kararı
`insufficient` olarak kaydedildi. Planning **44** ve Analysis **47**,
bu karara dayanarak `udp` işini planladı. Strateji değişimi **49** ve
ikinci gerçek Worker receipt, gözlem ve sonuç **53 → 54 → 55**.

Son Critic **72**, **20** ve **55** ile ilk UDP hedef portunun **65001**
olduğunu doğruladı ve bu dar kapsamı `sufficient` değerlendirdi. Yerel
doğrulama **81** iki Worker gözlemindeki paket sayısı ve zaman aralığını
girdiyle eşleştirdi. Her filtre için bir native dispatch ve bir
TShark child kaydedildi. İki model turu ve sıfır model hatası ile görev
günlüğü `completed` oldu. Genel analiz raporu `partial` kaldı.

İlk canlı model koşusunda genel 850 karakterlik metin kesmesi
`65001` değerini `65` olarak modele ulaştırmıştı. Paket özeti artık
bütün JSON alanlarını koruyarak küçültülüyor ve atlanan örnekler
işaretleniyor. Yukarıdaki son koşuda Critic’in gerçekten aldığı JSON
portu 65001 içeriyor. Asıl Worker kanıtı ilk koşuda da 65001 idi.

### Gerçek kesinti

Control kesintisinde `RUN_ID=4e05e88e1ef04c0f81723908316cc218` ve
`OPERATION_ID=7b85098b387fc9e8439c5b484ab7f5f0e7560eec80634ef039d2e62b098d507f`
kullanıldı. Windows TShark süreci Control kapanırken hayattaydı. Aynı
Executor, Control kapanışı sonrası receipt’i tamamladı. Testin Kubuntu
istemcisi SIGKILL ile kesildi ve aynı iki kimlikle resume edildi. Tek
dispatch, tek TShark child ve tek TaskStore attempt kaldı. SQLite
**2 → 3 → 4** bağlantısı korundu. Tekrarlanan resume evidence, task ve
import satırlarını değiştirmedi.

Executor kesintisinde `RUN_ID=75fff9347b754224a69275126de7a93e` ve
`OPERATION_ID=a475f16405e0a545e057077d2d4143fea789e30daa67fb6c2effd8d47f86865a`
kullanıldı. TShark kesinti talebinden hemen önce çalışıyordu. Executor
sonlandırılınca Job child kapandı. Yeni Executor final receipt olmadan
`unknown` durumunu korudu ve tekrarlanan submit bir child daha açmadı.
Kubuntu istemcisi aynı işlem için uzlaştırma gerektiğini bildirdi.
TaskStore’da bir attempt ve önceki kanıtlar korundu.

İki kesinti, son model-prompt değişikliğinden önceki test profilinde
yapıldı. Staged uygulama hash’leri karşılaştırıldı. Değişen tek modül
Kubuntu’daki ajan özetleme koduydu. Windows process owner, SCM, Worker,
CLI adapter, receipt ve recovery kodu iki profilde byte düzeyinde eşleşir.

### Regresyon sınıfları

- Linux başlangıç **505**. Son koşum **528** ve bunun **23**’ü yeni Linux
  birim/sözleşme testi. Bunlar Windows API testi kapsamına dahil edilmedi.
- Gerçek Windows foreground **18 native/API testi + 1 kontrollü hata
  enjeksiyonu**, ayrıca ikinci SSH oturumunda kalıcılık doğrulaması.
- Gerçek Windows SCM regresyonu **12 senaryo**, ayrıca ikinci SSH
  doğrulaması. Bu gruptaki Control/Executor crash işlemleri native
  fixture kullandı. Yukarıdaki iki kesintide kurulu TShark çalışıyordu.

İzole üç W3-B profilinin altı test servis kaydı kaldırıldı. Kanıt ve
journal dosyaları saklandı. Son salt okunur envanterde kalıcı REA
servisleri ve SSH metadata’sı ile beş mevcut süreç kimliği eşleşti.
Mevcut tünelden IDA MCP ve ödünç alınan aynı instance doğrulandı.
Yerel masaüstü kurulumu **0.4.0** olarak doğrulandı.

## Kapsam ve sonraki araçlar

Bu testler kontrollü process kesintisi ve mevcut aynı Worker journal’ı
ile resume kapsamındadır. Reboot, güç kaybı ve native exactly-once bu
kanıtın kapsamı dışındadır. Windows ayrıştırıcı kurulu Wireshark
DLL’lerini kullanır ve Job sınırları ayrı bir ağ izolasyonu sağlamaz.
Girdi yalnız bilinen kaynaklı ve hash’i onaylı dosyadır. Canlı trafik
yakalama, driver yönetimi, genel uzaktan komutlar ve Windows dinamik
analizi ayrı yetkilendirme ve doğrulama gerektirir.

- **Frida.** İzinli konuk ve hedef sürecin doğum kimliğiyle bağlanması,
  incelenmiş sabit instrumentation şablonları, event aktarımı, detach ve
  iptalin nasıl doğrulanacağı tanımlanmalı.
- **x64dbg/x32dbg.** Debuggee/Debugger sahipliği, bitness ve kullanıcı
  oturumu keşfi, kontrollü API/CLI veya gerekiyorsa interaktif broker
  sözleşmesi gerekli. Breakpoint ve attach etkileri receipt ve
  uzlaştırma kurallarında ayrıca tutulmalı.
- **Procmon.** Operatörün izin verdiği driver ve yükseltme profili,
  sabit kısa yakalama, filtreleme, PML/çıktı kotası ve cleanup kanıtı
  gerekli. Normal laboratuvar ile disposable sandbox farklı profil
  olarak kalmalı. Windows Ghidra stdio MCP bu teslimatın kapsamı dışında.

[Makine tarafından doğrulanabilir kanıt manifesti](WINDOWS-LAB-W3B-EVIDENCE.json).
