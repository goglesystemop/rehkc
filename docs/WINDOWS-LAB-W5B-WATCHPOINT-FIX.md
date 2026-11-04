# W5-B-R — Gerçek read/write watchpoint doğrulaması

Başlangıç: `feat/local-orchestration-core`, temiz `09437b5bd7d768bf31c5a78d0cdf8cca956f3883`.
611/611 başlangıç ve son kaynakla **622/622 Linux testi** geçti.
Gerçek Windows VM116 testlerinde pin'li x64dbg `2026.04.20` ile memory-load
instruction'ına bağlı read/write hardware hit alındı. Yeni runtime veya plugin
gerekmiyor. Ham kanıtlar repo yanındaki `../orchestration-windows-w5br/`
dizininde; SHA256 indeksi `WINDOWS-LAB-W5B-WATCHPOINT-FIX-EVIDENCE.json`.
Önceki W5-B kanıtları değiştirilmedi; eski rapordaki `not_observed` tarihsel
sonuç olarak korunur ve bu ek raporla yeni sonuçtan ayrılır.

## Kök neden ve hipotezlerin ayrılması

Eski yolda, v4'ün doğrudan load instruction'ına (`0x1037`) software breakpoint
konuyor, kaldırılıyor ve aynı pause'ta `bphws CELL,r,4` kuruluyordu. Gerçek
Windows `GetThreadContext` ile debugger register sorguları aynı sonucu verdi:
doğru creation TID, `DR0 = module_base + 0x2000`, 4 bayt hizalama ve
`DR7 = 0xF0001` (slot0 local enable, RW=3, LEN=4). Buna rağmen arm sırasında
`EFLAGS=0x300`, yani TF set idi; ilk read'in hardware callback'i gelmedi.
Program beklenen `35` sonucunu üretip normal çıktı. Yalnız komut kabulünü,
TRAC içindeki okuma operandını veya doğru stdout'u watchpoint başarısı saymadık.

Pin'li x64dbg ağacı TitanEngine'i
`ec7a8b9352c47eb0f8cc63f033d36f705d658743` commit'ine bağlar. Bu kaynağın
`STATUS_SINGLE_STEP` yolunda internal breakpoint restore (`ResetBPX`,
`ResetHwBPX`, `ResetMemBPX`) dalı hardware callback dalından önce ve onun
alternatifi olarak işleniyor. Bu nedenle software restore ile aynı ilk
instruction'a denk gelen debug event'in hardware hit olarak iletilmemesi,
ölçülen TF ve kontrollü A/B sonucu ile açıklanıyor.
[Pin'li DebugLoop kaynağı](https://github.com/x64dbg/TitanEngine/blob/ec7a8b9352c47eb0f8cc63f033d36f705d658743/TitanEngine/TitanEngine.Debugger.DebugLoop.cpp#L665),
[x64dbg bağımlılık pini](https://github.com/x64dbg/x64dbg/tree/2026.04.20/src/third_party/TitanEngine).

Runtime'ın özel `ResetBPX` değişkeni doğrudan okunmadı. Teşhis, pin'li kaynak,
gerçek register ölçümü ve aşağıdaki negatif/pozitif deneylerin birleşimidir;
özel engine durumunun doğrudan ölçümü iddia edilmez. Hit sonrasında alınan
**DR6 snapshot'ları 0** idi. CPU'nun callback öncesi ham DR6 değeri elimizde
yok; B0=1 uydurulmadı veya hangi katmanın DR6'yı temizlediği kesinleştirilmedi.

| İhtimal | Gerçek sonuç |
| --- | --- |
| Yanlış/geç arm adresi | Arm öncesi RIP gerçek load'da; cell VA gerçek module base + RVA `0x2000`. |
| Hizalama veya `r` parse hatası | Windows ve debugger `DR0/DR7` aynı; RW=3, LEN=4. `r`, read/write'dır; salt read türü değildir. |
| Yanlış thread | Oluşturulan ana TID, process boot/birth/SID ve thread FILETIME ile bağlandı. |
| Continue gönderilmiyor | Gerçek `run`, beklenen oracle, callback veya tamamlanmış invocation ve process exit ayrı kaydedildi. |
| Okuma yerine yazma hit'i | Read koşusunda arm sonrası cell'e yazma yok; load baytları, değişmeyen cell ve EAX birlikte doğrulandı. |
| Trap sonrası adres yanlış yorumlanıyor | Exception/RIP load+6'yı gösterir; load RVA ve RIP-relative hedef ayrıca çözülür. |
| Software/step çakışması | TF set ile hit yok; önce explicit step tamamlanıp TF clear olduktan sonra aynı runtime/fixture'da hit var. |

## Dar düzeltme ve kanıt sözleşmesi

v4 binary'si değiştirilmedi. Read hazırlığı önce store instruction'ında
(`0x1031`) software pause yapar. Breakpoint silinir; tek resmî `sti` ile store
tamamlanır. RIP `0x1037`, aynı TID ve TF clear doğrulanınca `r,4` arm edilir.
Kaynak cell artık `35` içerir ve devam eden instruction yalnız bu cell'i okur.
Memory read'i gerçekleştirmeden önce hardware slot hazırdır.

REA `SetThreadContext` veya elle TF temizleme kullanmaz. Windows context'i
yalnız bilinen owned debugger pause'unda okunur. `GetProcessIdOfThread`,
thread creation FILETIME ve process ownership birlikte kontrol edilir.
`GetThreadContext` running thread doğrulaması olarak kullanılmaz.
[Microsoft GetThreadContext sözleşmesi](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-getthreadcontext),
[x64 CONTEXT alanları](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-context).

Gerçek v4 Control recovery koşusunda:

- Cell VA `0x7FF6BCA02000`, load VA `0x7FF6BCA01037`, pause VA `0x7FF6BCA0103D`.
- `8b05c30f0000` = `MOV EAX,[RIP+0xFC3]`; altı baytlık load tam cell VA'ya gider.
- Owned target PID 804, TID 1008; process ve thread birth değerleri manifestte.
- Arm `DR0=cell`, `DR1..3=0`, `DR7=0xF0001`, `EFLAGS=0x200`.
- Gerçek `Hardware breakpoint (dword, read/write)` event'i;
  exception `0x80000004`, first-chance=1, flags=0, address=load+6.
- Bağımsız `ReadProcessMemory`: önce/sonra `23000000` (=35), hit EAX=35.
- Delete sonrası gerçek Windows/debugger context'inde `DR7=0`; target ve
  debugger normal exit code 0. Üç frame ve 272 instruction trace korunur.

Native receipt'teki target/debugger SHA256, boot/birth/SID, module base,
TID, thread birth, exception, üç context, ham cell ve opcode kaydedilir.
Controller import doğrulaması komut metnine güvenmek yerine bu alanları
çapraz denetler. `unknown` veya eksik veri için başarı receipt'i üretilmez.

## Değişen modüller

| Dosya | Sorumluluk |
| --- | --- |
| `app/rea_lab_windows_debug_trace.py` | Settled-step hazırlığı, öncesi/hit/cleanup context, exception ve cell ölçümü; gerçek read hit sonrası bounded recovery penceresi. |
| `app/rea_lab_windows_debug_registers.py` | Windows-only, salt okunur owned TID CONTEXT ve committed MEM_IMAGE cell okuma; debugger/Windows register eşitliği. |
| `app/rea_x64dbg_trace.py` | Taşınabilir DR7 decoder ve native watchpoint kanıt doğrulayıcısı; genel RIP-relative load hedefi. |
| `app/rea_x64dbg_advanced.py` | Pozitif read/write sonuçlarında tam native proof zorunluluğu; eski partial/write kanıt uyumluluğu korunur. |
| `tests/windows_x64dbg_recovery_live.py` | `--read-hit`: kesintiyi gerçek read event'ine bağlar; mevcut reconcile/resume yolları kullanılır. |
| `tests/build_windows_frida_fixture.py`, yeni `windows_debug_watchpoint.s/.def` | Ayrı v5 pure-read fixture; önceki build bayraklarının çıktıları aynı. |
| `tests/windows_x64dbg_watchpoint_probe.py` | Gerçek Windows foreground tanısı; production SCM başarısı değildir. |
| `tests/windows_x64dbg_watchpoint_comparison.py` | Aynı v5 için dört bağımsız gerçek Windows koşusu, mevcut LabService/LabStore ve native receipt. |
| `tests/test_windows_x64dbg_watchpoint.py` | 11 taşınabilir pozitif/negatif regresyon; sentetik context'ler canlı test diye sunulmaz. |

Yeni Worker, scheduler veya evidence store yok. Runtime/code/config pin'leri,
owned HANDLE/Job, fencing, import/idempotency ve unknown admission kuralları
korunur. Modelden keyfî Python, shell, register yazımı veya dış PID attach
aracı eklenmedi. Üretim ajan allowlist'ine v5 tanısal işlem eklenmedi.

## Bağımsız v5 karşılaştırması

v5 eval gövdesi: NOP → immediate store → NOP pause → **gerçek memory-load** → RET.
Read koşusu initialization sonrasındaki NOP'ta durur, bir `sti` ile restore'u
tamamlar ve load'dan önce arm eder. Arm sonrasında aynı cell'e başka write yok.
ObjDump çıktısı `fixture-v5-objdump.txt` dosyasında; load RVA `0x100C`,
`8b05ee0f0000`; trap sonrası RIP `0x1012`, cell RVA `0x2000`.
Bağımsız oracle kaynakta sabit `0x12345678` (=305419896), bellek `78563412`.

Bu dört koşu **Windows foreground native Worker** üzerinde bağımsız process
generation'ları ve gerçek LabStore receipt'leri ile yapıldı. SCM düşük-yetki
service kabul testi olarak sunulmaz; aşağıdaki v4 recovery koşuları SCM'dir.

| Ayrı koşu | RUN_ID | Sonuç |
| --- | --- | --- |
| Write | `5d4e41d911ad4cfcb8cdf6a53381fbcd` | Gerçek store `0x1001`, pause `0x100B`, cell 0→305419896; hardware hit. |
| Read/write | `a3e5658fa6c74a87948c1a59e458006c` | Gerçek load `0x100C`, pause `0x1012`; TF clear, cell değişmez, EAX oracle ile aynı; hardware hit. |
| Normal trace | `13f4c09dc8064b3aacff83de23f36d3a` | Tam 5 instruction: `1000,1001,100B,100C,1012`; hardware hit iddiası yok. |
| Eski collision yolu | `cd7ff1b27b5140be9c6d1b1cb1b7ef8d` | Doğrudan load'da software pause, `DR7=F0001`, TF set (`395`); hit yok, `not_observed`, oracle ve normal exit var. |

Hepsinde target/debugger exit=0. Collision receipt'i **tamamlanmış negatif
deneyin** receipt'idir, hardware-hit başarısı değildir. Read/write `r` türünün
yazmaya da duyarlı olması read kanıtını zayıflatmaz: bu koşuda arm ile hit
arasında kaynak/PE baytları ve pause konumu yalnız load içerdiğini gösterir.
Write ve trace kanıtları read başarısı yerine kullanılmadı.

## Gerçek SCM recovery ve kanıt aktarımı

Final Windows deployment ile controller'ın app code identity değeri aynıdır:
`332f19e5d64453be15bfd492e455faae1709b674d383f4c3051e65cdc5a41315`.
İzole düşük-yetkili Executor, Session0, mevcut servis ayrımını kullanır.
Kesinti gözlem noktası `x64dbg_read_hit_ready` yalnız doğrulanmış hit sonrasında
yazılır; 3 saniyelik bounded pause'ta yalnız seçili test süreci kesilir.

| Koşu | RUN_ID | Sonuç |
| --- | --- | --- |
| Control kesintisi | `f4e0d470d4f54515a0e5c186d964cadd` | Aynı Executor session işi bitirdi; tek dispatch, tek debugger nesli, tek x64dbg import. Task `debug`, attempts=1, completed, receipt evidence `#13`. |
| Debugger ölümü | `31ab25e9f549456293916834ded9f1e6` | Eski operation unknown/receipt'siz; yeni admission gerçekten reddedildi. Inspect→reconcile→release sonrası aynı Worker yeni operation ile genuine read hit ve completion receipt üretti. |
| Executor ölümü | `c23512dd6df743e59808072ff1c62d08` | Eski Executor nesli/children ölü, named Job'lar yok; eski operation unknown/receipt'siz. Kanıtlı release sonrası yeni Executor nesli tamamladı. |

Control koşusunda read-write observation `#11`, tool result `#12`, durable
receipt `#13`, Ghidra/Frida/debugger korelasyonu `#14`, etiketli karşı örnek
`#15`. İki ek resume aynı RUN_ID/OPERATION_ID'yi kullandı; evidence=16,
tasks=4, attempts=4, imports=2 (Frida+x64dbg) kaldı. Bu tabloların içerik
hash'leri, checkpoint ve native kayıt hash'leri değişmedi. Yeni observation,
watchpoint veya debugger generation oluşmadı.

Debugger/Executor koşularında eski ve replacement operation ayrı ayrı birer
kez dispatch edildi. Yerel release evidence `#2`, yeni tool evidence `#4`;
eski task unknown ve receipt null kaldı. Yanlış proof ve aktif/stale release
reddi mevcut recovery sürücüsünde canlı doğrulandı. Yeni başarılı iş, eski
belirsiz işin otomatik tekrarı veya eski sonucu başarıya çevirme değildir.
Tam OPERATION_ID, receipt SHA256, generation ve release proof'ları manifestte.

Bu turda yeni LLM koşusu gerekmedi ve yapılmadı. Önceki W5-B Gemma4
Planning/Analysis/Critic kanıtları ve `insufficient` sonucu aynen korunur.
Yeni testler typed tool/recovery akışını doğrular; LLM başarısı iddiası yoktur.

## Testler, ilk denemeler ve cleanup

- Başlangıç: 43 Linux suite, 611 test, sıfır failure.
- Final: 44 Linux suite, **622 test**, sıfır failure/error; bütün paket son
  app kaynağıyla baştan sona çalıştırıldı. Rapor yazımı sonrasında app değişmedi.
- 11 yeni test: DR7 type/size/address, disabled/extra slot, TF pending,
  post-RIP/opcode/oracle, exception/first-chance, boot/birth/TID,
  memory/debugger uyuşmazlığı, cleanup, v5 RIP-relative hedef, POSIX import.
- Eski v2/v3/v4 yeniden derlendi; SHA256'ları önceki değerlerle birebir aynı.
- İlk eski-yol tanısında read hit yoktu; bu başarısız capability gözlemi korundu.
- İlk v5 foreground setup özel anahtarın parent-owner/DACL kontrolünde
  **native dispatch başlamadan** reddedildi. Mevcut PrivateStorage ile private
  directory kullanıldı; izin koruması gevşetilmedi. Sonraki dört koşu ayrıdır.
- İlk SCM referansı generic v5 decoder son değişikliğinden önceydi. Final
  Control/debugger/Executor koşuları son identity ile tekrarlandı; ilk referans
  final kaynak koşusu gibi sunulmaz.

Yalnız bu görevin yarattığı iki geçici SCM çifti (4 kayıt) temizlendi.
Son gerçek SCM sorgusu dört kaydın da yokluğunu doğruladı. Kalıcı REA
servislerinin config ve PID değerleri aynı; orijinal x64dbg'nin 36 runtime/plugin
dosyası ve Manalyze executable hash'i değişmedi; SSH çalışıyor. Ham kanıtlar,
private runtime'lar ve unknown geçmişleri silinmedi. REHKC 0.4.0 kurulumu,
IDA/SSH/LM Studio servisleri, VM/ağ/snapshot ayarları değiştirilmedi.
GitHub'a push/release yapılmadı.

## Kullanım ve W5-C sınırı

Mevcut ayrı W5-B enrollment'ı son app code pin'i ile hazırlanır; kalıcı
kullanıcı kurulumuna otomatik deploy edilmez. Operatörün recovery kabulü:

```bash
python3 tests/windows_x64dbg_recovery_live.py \
  --profile /private/worker-client.json --target /approved/v4.exe \
  --engine /approved/rea-engine --python /approved/windows/python.exe \
  --work /private/new-control --read-hit --repeat-resumes 2 control
```

Debugger/Executor testleri için ilgili positional scenario ve `--reconcile` kullanılır.
v5 `--watchpoint` ile ayrı derlenir; operator-only comparison script'i
pin'li test runtime config'i ve yeni private work directory ister. Linux
üzerinde Windows API çalışmış gibi gösterilmez.

**İlk-read watchpoint açığı kapandı; W5-C'ye geçişi bu açıdan engelleyen kritik
sorun yok.** Çok thread'li slot dağıtımı, genel/optimize unwind, farklı
mimariler, canlı quota-cut ve genel executable eşdeğerliği doğrulanmış değildir.
DR6'nın callback öncesi ham değeri bu arayüzle alınmadı. VM116 genel lab'dır;
malware sandbox değildir, bilinmeyen executable çalıştırılmadı.

W5-C Procmon için ayrı işler: mevcut signed driver/sürüm/CLI ve privilege
envanteri; dar broker grant'i; owned benign process filtresi ve süre/disk kotası;
stop/finalize/driver cleanup receipt'i; SHA256 + process birth + trace olay
referanslarıyla Frida/debugger korelasyonu. Driver'ın gerçek erişimi ve bu
capture/recovery sözleşmesi doğrulanmadan Procmon capability'si tamamlandı
sayılmaz. Bu görevde Procmon kurulmadı veya capture başlatılmadı.
