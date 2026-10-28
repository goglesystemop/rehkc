# Faz 3A — izole dinamik analiz altyapısı

2026-10-28. Dal: `feat/local-orchestration-core`. Başlangıç HEAD'i `3c26264`; bu commit kullanıcının belirttiği `e7f5542` ve sonraki OAuth/Ollama tamamlamasını içerir. Hiçbiri geri alınmadı. GitHub push/release ve kurulu REHKC 0.4.0 değişikliği yapılmadı.

## Sonuç ve gerçek yürütme sınırı

Sandbox Manager, sağlayıcı adapterleri, trace/artefakt modeli ve opt-in ajan bağlantısı eklendi. **Gerçek bir executable konukta çalıştırılmadı ve gerçek guest trace toplanmadı.** Kullanılabilir VMware yapılandırmaları bu aşamanın izolasyon koşullarını sağlamıyor. Proxmox REST API kimlik bilgileri henüz yapılandırılmadığından canlı API testi yapılmadı; bu kullanıcıyla netleştirilen sınırdır.

31 yeni sözleşme/politika testi ve 195 önceki test, toplam **226 otomatik test** başarılı. Sözleşme testlerinde simüle sağlayıcı/kanal kullanılır; bu testler gerçek VM yürütmesi sayılmaz. Gerçek testler ayrıca: salt okunur `vmrun` envanteri, snapshot listeleme, mevcut VM için mutasyonsuz ret ve dokuz VMX dosyasının değişmediğinin SHA256 kontrolü.

## Doğrulanmış envanter

| Alan | Gözlem | Sınır |
|---|---|---|
| VMware | Workstation 26.0.1, build 25688693; `vmrun` 1.17.0 aynı build. Host'ta vmmon/vmnet cihazları ve modüller var | Boot/guest-control uyumluluğu bu tur test edilmedi |
| VM sayısı | Ventoy üzerindeki dokuz VMX okundu; hepsi kapalı. VMX `guestOS` alanları Windows 7 x64 | Kurulu konuk OS çalıştırılarak doğrulanmadı; hazır Linux test konuğu bulunmadı |
| Ağ | Etkin NIC'ler; bazı VM'lerde NAT açıkça ayarlı, diğerlerinde güvenli olmayan varsayımlar belirsiz | Ağ kartı veya güvenli kapatma bayrakları eksikse gate reddeder |
| Snapshot | `3` adlı VM'de bir snapshot listelendi; diğer sekiz VM'de sıfır. PC08x sıfır | Snapshot bulunması temiz baseline anlamına gelmez |
| VMware host ağları | vmnet1 host-only, vmnet8 NAT yapılandırması mevcut | Host-only ağ da host erişimi sağlar; bu aşamada ikisi de sandbox ağ izolasyonu olarak kabul edilmez |
| Kaynaklar | İnceleme başında yaklaşık 45.9 GiB toplam RAM, 38.9 GiB available; workspace dosya sisteminde yaklaşık 48 GiB boş | Bu bir kapasite anlık görüntüsüdür; VM ayırma/kurma yapılmadı |
| Proxmox | Kullanıcının bildirdiği adres `https://192.168.1.171:8006`, node `pve`, sürüm 9.2.21 | Sürüm, VM'ler, bridge'ler, storage/snapshot desteği ve kaynaklar API'den henüz doğrulanmadı |

Proxmox için ilk mevcut SSH yetkisi kontrolünde bu Codex oturumu kimlik doğrulayamadı. Kullanıcının son yönlendirmesiyle **SSH çalışma yolundan çıkarıldı**. Sağlayıcı yalnız REST API kullanır; root SSH, parola istemi veya yeni SSH yetkisi gerektirmez. Terminalde çalışan SSH bağlantısının burada çalıştığı varsayılmaz.

Envanter kaynakları: repo yanındaki `../orchestration-phase3a/initial-vmware.json`, `vmware-audit.json`, `proxmox-audit.json`. Koruma sonucu: `summary.json`.

## Mevcut REA / REHKC ile ilişki

- Faz 2'nin yerel/cloud model adapterleri, SQLite kanıt deposu, paralel scheduler ve Ghidra exclusive lease korunur.
- `rea_orchestration.py` içindeki Semantic hâlâ kullanılamıyor; Hybrid'in henüz semantik yürütme içermeyen kapsamı genişletilmiş gibi gösterilmez.
- Pinned upstream REA 6.7.0 kaynaklarındaki Frida/GDB, JavaScript semantik grafik sorgusu, managed reconstruction import ve sınırlı process-trace karşılaştırması korunur. Yeni `rea.trace/1` formatını bu upstream formatlara dönüştüren adapter henüz yoktur.
- Mevcut statik/decompile yolları çıkarılmadı. Daha önce kanıtlanmamış genel unpacking/devirtualization veya semantik eşdeğer kod üretimi bu aşamada eklenmiş sayılmaz.

## Mimari

```mermaid
flowchart TD
    Planner[Planning: izinli profil için öneri] --> Scheduler[Mevcut görev scheduler]
    Scheduler --> Static[Mevcut statik araçlar]
    Scheduler --> Manager[Sandbox Manager]
    Registry[Operatör registry: disposable VM / baseline / bilinen örnek] --> Manager
    Manager --> Gate[İzolasyon, kimlik, snapshot ve lease kontrolleri]
    Gate --> VMware[VMware vmrun adapter]
    Gate --> PVE[Proxmox HTTPS REST adapter]
    Manager --> Guest[Önceden provision edilmiş GuestChannel sözleşmesi]
    Guest --> Trace[rea.trace/1 doğrulama]
    Trace --> Objects[SHA256 artefakt deposu]
    Trace --> Evidence[Mevcut SQLite kanıt deposu]
    Static --> Evidence
    Evidence --> Critic[Critic: kapsamı karşılaştır / belirsizliği belirt]
    Manager --> Cleanup[Stop / restore / doğrula / hata varsa karantina]
```

### Sağlayıcılar ve yaşam döngüsü

`rea_sandbox_providers.py` içindeki `VMwareProvider` gerçek `vmrun list`, `listSnapshots`, `start`, `stop hard` ve `revertToSnapshot` komutlarını sabit argv ile çağırır. Shell açılmaz. `ProxmoxProvider` TLS doğrulamalı HTTPS REST üzerinden inventory/config/status/snapshot okur; güç ve rollback isteklerinde dönen UPID'yi terminal `OK` durumuna kadar bekler. HTTP 200 tek başına kontrol görevi başarısı kabul edilmez.

Bu mutasyon yolları kodda var; **canlı ortamda start/stop/rollback denenmedi**. İki sağlayıcının `disposable_vms` izin listesi varsayılan olarak boştur. Mevcut VM'ler otomatik kaydedilmez, klonlanmaz, silinmez veya düzenlenmez. İki adapter ortak Manager sözleşmesine uyar; birini kullanmak diğerini veya CLI kurulumunu gerektirmez.

`rea_sandbox.py` içindeki operatör kaydı:

- `SandboxProfile`: provider/VM kimliği, guest OS, temiz snapshot adı, beklenen snapshot/config fingerprint'leri ve baseline onay receipt'i.
- `known_samples`: binary SHA256 → bilinen kaynak SHA256 onayı. Bu onay modelden alınmaz. Derlenmiş örneğin kaynakla eşleşmesi operatörün build/provenance sorumluluğudur.
- `GuestChannel`: operatör tarafından yerleştirilmiş güvenilir transport; model tarafından import edilen eklenti veya serbest komut yolu değildir.
- `CaptureJob`: run/job/target/VM/collector bağlamı, 60 saniyelik guest bütçesi, 1000 event ve 8 artefakt sınırı.

İzinli profil olmayan/çalışan VM, eksik baseline onayı, snapshot/config sapması, izolasyon hatası veya eksik collector halinde **restore bile yapılmaz**. Uygun profil olduğunda sıra: restore → kapalı temiz state doğrulama → start → tekrar izolasyon/kimlik → guest attestation → hash kontrollü aktarım → tekrar kontrol → capture → stop → restore → kapalı temiz state doğrulama.

### İzolasyon ve temizlik

- Bu sürümün güvenli profili **NIC'sizdir**. NAT, bridged, host-only veya Proxmox `link_down=1` bile kabul edilmez. İleride ayrı bir kontrollü sahte ağ tasarlanabilir.
- VMware için clipboard/copy/paste/dnd/HGFS kapatma bayrakları ve sıfır shared folder açıkça aranır. USB/VMCI/ilgili passthrough/seri-paralel kanallar ve ham host cihazları reddedilir; belirsiz varsayımlar güvenli sayılmaz.
- Proxmox'ta net/hostpci/USB/virtiofs/ivshmem/host hook/serbest QEMU args, shared/raw disk ve SPICE/clipboard kanalları reddedilir; display açıkça `std` veya `none` olmalıdır. Bu whitelist tam hypervisor güvenlik ispatı değildir; konservatif bir başlangıç politikasıdır.
- Aynı VM için süreçler arası `flock`, Manager başına bir aktif VM bütçesi ve scheduler resource anahtarı vardır. Bağımsız statik işler devam edebilir. Profil registry ve GuestChannel programatik olarak açıkça bağlanır; normal menü başlatıcısı değiştirilmedi.
- İlk VM mutasyonundan **önce** private/fsync edilmiş dirty lease yazılır. Çökme veya doğrulanamayan temizlik sonrası işaret kalır, profil tekrar kullanılamaz. Otomatik karantina temizleme yoktur.
- Analiz iptalinden bağımsız 120 saniyelik cleanup bütçesi vardır. Kontrol görevinin bitişi bilinmiyorsa, sonrasında power-off gözlense bile profil karantinaya alınır. Kontrol araçlarının child süreçleri ve ağ istekleri bounded cleanup kullanır.
- Fingerprint doğrulaması baseline metadata/kimlik sapmasını yakalar; disk içeriğinin kötü amaçlı olmadığını kendiliğinden kanıtlamaz. Temiz image hazırlığı ve baseline receipt'i operatör tarafından güvenilir süreçte sağlanmalıdır. Bu aşamada disk-image attestation sistemi uygulanmadı.

### Guest transfer ve toplama arayüzleri

`GuestChannel.attest(job)`, `stage(job, bytes)` ve `capture(job)` sözleşmeleri tanımlı. Attestation exact VM/job/collector kimliği ve loopback dışındaki NIC'lerin yokluğunu ister. Stage receipt'i exact SHA256/byte sayısı/job eşleşmesini ister. Kaynak dosya hiçbir zaman host üzerinde hedef olarak çalıştırılmaz.

**Somut VMware guest-control / QEMU guest-agent collector transportları henüz uygulanıp provision edilmedi.** Bu nedenle güvenli profil bulunsa bile channel yoksa Manager reddeder. Sözleşme testindeki `SimulatedChannel` gerçek örnek aktarımı veya guest trace sayılmaz. Windows/Linux collector kurulumu sonraki aşamadır; var olan VM'lere araç yüklenmedi.

### Trace ve büyük artefaktlar

`rea_trace.py` modeli `rea.trace/1`: job/target/guest/collector kimliği, sıralı göreli zaman, event ID/PID/tip/veri ve her kategori için açık coverage. Kategoriler: process tree ilişkileri, file, registry, network, API, syscall, memory, execution, exception, termination. Coverage `collected`, `partial` veya gerekçeli `unavailable`; boş kayıt eksiksiz toplama diye sunulmaz. Tanınmayan sürüm, tekrar ID, geriye zaman, uyumsuz coverage ve boyut aşımı reddedilir.

Büyük veriler `ArtifactStore` altında host tarafından hesaplanan SHA256 adlarıyla tutulur; guest dosya adı host yolu olmaz. Nesne başına 64 MiB, toplam 256 MiB ve capture başına 8 binary artefakt sınırı vardır. Canonical JSON trace de artefakt olur; SQLite'a trace ref'i, coverage, event sayıları ve parent evidence bağlantıları girer. Özetler guest verisini `untrusted` ve `semantic_equivalence_verified=false` olarak işaretler.

Faz 3B semantic tüketici sözleşmesi: `reconstruct(validated_trace_ref, scope_spec)` → aday kod artefaktı + provenance + limitations; bağımsız validator `compare(candidate_ref, reference_trace, input_corpus, sandbox_profile)` → verified/different/unknown kapsam raporu. Bunlar bu aşamada tasarım arayüzleridir; çalışan reconstruct/compare implementasyonu yoktur.

### Ajan bağlantısı

`AgentTools(engine, sandbox_manager=...)` opt-in. Yalnız bu registry bağlandığında Planning/Analysis JSON Schema'sına `sandbox_inspect` ve `sandbox_capture` eklenir; model yalnız kayıtlı `profile` enum'undan seçim yapabilir. VM yolu, endpoint, shell, guest program veya collector komutu model alanı değildir. Varsayılan statik şema değişmez.

Analysis görevi Manager'a yönlenir. `sandbox_request` model kararının evidence ID'sine bağlanır. Critic snapshot'ına dinamik event sayıları, coverage ve temizleme/refusal kayıtları girer; böylece statik iddiaları gözlem kapsamıyla karşılaştırabilir. Bu yol programatik registry ile test edilmiştir; bu tur dinamik veri üzerinde gerçek LLM çalıştırılmadı.

## Proxmox: REST, scoped token ve secret sınırı

[Resmi Proxmox API](https://pve.proxmox.com/wiki/Proxmox_VE_API), [qm yapılandırması](https://pve.proxmox.com/pve-docs/qm.1.html) ve [yetki ayrımı](https://pve.proxmox.com/pve-docs/pveum.1.html) incelendi. Bu dokümanlar API sözleşmesi içindir; erişilemeyen node'un gerçek konfigürasyonu yerine geçmez.

- `REHKC_PROXMOX_URL`: `https://192.168.1.171:8006`.
- `REHKC_PROXMOX_TOKEN` **veya** `REHKC_PROXMOX_TOKEN_FILE`: tam `PVEAPIToken=USER@REALM!TOKENID=SECRET` header değeri. İkisi birden verilirse reddedilir. Token CLI argümanına veya loga yazılmaz.
- Secret dosyası normal, symlink olmayan, mevcut kullanıcıya ait, yalnız kullanıcıya açık ve en fazla 4096 byte olmalıdır.
- `REHKC_PROXMOX_CA_FILE`: gerekiyorsa operatörün güvenilir CA dosyası. `verify=false`/`-k` seçeneği yoktur.
- Inventory için salt okunur token/ACL; gelecekteki yaşam döngüsü için yalnız **ayrı disposable test VM ID'leri** üzerinde gerekli izinler. Sunucuda privilege separation açık kalmalı; kullanıcı/token yetkilerinin kesişimi esas alınmalı. `VM.Audit`, `VM.PowerMgmt`, `VM.Snapshot.Rollback` gibi izinler gerçek endpoint ihtiyacına göre operatörce sınırlandırılmalı; root/full-admin token gerekli değildir.
- Kod token, kullanıcı, ACL veya yeni yetki oluşturmaz. PVE misafirlere erişmek için yeni kimlik istemez. API erişimi hazır olunca önce read-only envanter ve etkili ACL kontrolü, sonra yalnız disposable test VM ile canlı test yapılmalı.

Salt okunur CLI (kimlik bilgileri operatör tarafından dışarıda hazırlanmışsa):

```bash
python3 app/rea_sandbox_audit.py --proxmox-origin https://192.168.1.171:8006
```

Bu oturumdaki sonuç: `configured=true`, `connected=false`, credential eksik ve **API isteği gönderilmedi**. Sunucu VM'leri/ağları/snapshot'ları veya kaynakları tahmin edilmedi.

## Testler ve dosyalar

Yeni kaynaklar: `app/rea_sandbox.py`, `app/rea_sandbox_providers.py`, `app/rea_sandbox_audit.py`, `app/rea_trace.py`.

Entegrasyon: `app/rea_agent_tools.py`, `app/rea_llm_orchestration.py`. CI'a eklenen test: `tests/test_sandbox.py`. Gerçek read-only test: `tests/sandbox_refusal_live_probe.py`.

31 sözleşme testi: lifecycle/cleanup, iptal, dirty lease, kimlik/snapshot/config/network/collector/transfer retleri, karantina, kanıt hatasında cleanup, artefakt kota/bozulma/path güvenliği, trace coverage/sürüm/sıra, opt-in şema/ajan bağlantısı, API secret/TLS/default-mutation reddi ve UPID terminal kontrolü. Simülasyon verileri test temporary directory'lerinde tutulur.

Gerçek ret testinde bilinen C yalnız derlendi; ELF yürütülmedi. PC08x için readonly inspect yapıldı ve disposable olmayan VM isteği mutasyondan önce reddedildi. SQLite'ta ret/failure kaydı var, `dynamic_observation` veya guest trace yok. Dokuz VMX'in başlangıç SHA256 değerleri iş sonunda aynı kaldı. Kurulu current link'i hâlâ `releases/0.4.0`.

## Faz 3B planı

1. Mevcut VM'leri değiştirmeden ayrı, bilinen kaynaktan hazırlanmış küçük Linux test VM'si ve kapalı/temiz snapshot oluştur; disk/baseline manifest'i ve collector build kimliğini sabitle.
2. İlk somut kanal: ağ kartı gerektirmeyen QEMU guest-agent veya VMware guest-control transportu. Sabit job protokolü, guest-side kaynak sınırları, hash kontrollü transfer, job/PID kimliği ve timeout'ta process tree temizliği uygulanmalı.
3. Linux için strace/eBPF temelli process/file/network/syscall collector; Windows için ETW/Procmon/registry collector. Toplanamayan API/memory/execution alanları açık coverage ile unknown kalmalı.
4. Proxmox API hazır olduğunda read-only VM/ağ/storage/snapshot ve token ACL doğrulaması; ardından yalnız allowlist'teki yeni disposable VM'de start → benign ELF → gerçek trace → SQLite → restore testi.
5. Trace importer'ı upstream sonlu trace karşılaştırmasına bağla; kapsamı tanımlı oracle ve bağımsız referans testleri ekle. Semantik kod üretimine ancak bu kanıt hattı gerçek guest testleriyle doğrulandıktan sonra geç.

Bu aşamada kalan somut engeller: güvenli Linux test konuğu, provision edilmiş GuestChannel/collector ve Proxmox API erişimi. Bunlar olmadan gerçek dinamik yürütme başarısı iddia edilmiyor.
