# W5-A — x64dbg headless ve üç motorlu kanıt

Başlangıç dalı `feat/local-orchestration-core`, commit `2ff0358`.
Başlangıçtaki 585 Linux testi geçti. Mevcut W3-C/D, W4-C/D ve W4-D
kapanış raporlarıyla aynı Worker, LabStore, RunCoordinator,
Operation/Authority, lease/fence ve SHA256 receipt zinciri kullanıldı.

## Kaynak değişiklikleri

| Modül | Sorumluluk |
| --- | --- |
| `app/rea_x64dbg.py` | Hash-pinned dağıtım, v3 fixture ve taşınabilir result/receipt doğrulama sözleşmesi. |
| `app/rea_lab_windows_debugger.py` | Headless diyalogu, iki sahipli Job, gerçek breakpoint/register/memory/step ve cleanup. |
| `app/rea_debug_analysis.py` | Mevcut scheduler üzerinde Ghidra/Frida/x64dbg birleşimi ve korelasyon. |
| Mevcut service installer/backend/client | Yeni izole profil, bağımlılık pin'leri ve native evidence import. |
| Mevcut Frida ve semantic fixture modülleri | v3 için ayrı hash/script kimliği ve beklenen girdiler. |
| Mevcut LLM orchestration | Parametresiz debugger eylemi ve kanıta bağlı tek Critic takip görevi. |
| `tests/windows_x64dbg_recovery_live.py` | Gerçek Control/Executor/debugger kesintileri, sorguyla uzlaştırma ve tekrarlı resume. |
| `tests/test_windows_x64dbg.py` | On negatif/pozitif sözleşme regresyonu. |

## Debugger ve oturum

VM 116'da `C:\Tools\x64dbg\release\x64\headless.exe`, x64dbg GUI ve
mevcut eklentiler salt okunur gözlendi. GUI version resource'u
`0.0.2.5`; headless dosyasının version resource'u boştu. Bu alanlar
yayın etiketi yerine kullanılmadı. Kurulu dosyaların bir kısmı
resmî 2026.04.20 arşiviyle aynı değildi. Ayrı profilin runtime'ı,
resmî `snapshot_2026-04-20_19-04.zip` arşivinden alındı.
Arşiv SHA256'sı GitHub release asset digest'iyle eşleşti
`985561ea9fbd5e3cc557c9b5868ec608fcf450bfc88f0ac4a7279ded2a9ce7ec`.
On sekiz executable/DLL dosyası ve hash'i profilde sabitlendi.
Mevcut plugin dizini kopyalanmadı. Her işlem özel `-userdir` aldı.
[Resmî yayın](https://github.com/x64dbg/x64dbg/releases/tag/2026.04.20),
[headless sürüm kaynağı](https://github.com/x64dbg/x64dbg/blob/2026.04.20/src/headless/headless.cpp),
[başlangıç seçenekleri](https://github.com/x64dbg/x64dbg/blob/2026.04.20/src/bridge/startupargs.h).

Headless initialize, sahipli fixture'a attach, breakpoint, register,
stack okuması, iki tek adım, continue, normal hedef çıkışı ve debugger
shutdown Session 0'da gerçek olarak gözlendi. Native Executor sanal
Windows servis hesabıyla çalıştı. Debug privilege native analizde
açılmadı. Hata enjekte eden ayrı test operatörü yalnız pin'li test
servisi veya kayıtlı debugger generation'ını sonlandırdı.

İlk probe, attach log'unda bulunmayan bir durumu beklediği için timeout
aldı. Bir sonraki probe da yanlış pause beklentisiyle durdu. Geçerli
akışta `Attached to process!` sonrası modül ifadesi okunup breakpoint
kuruldu. Ayrı düşük yetkili ilk deneyde `pid()` ifadesi beklenen biçimde
çözülemedi. Bu profil `unknown` kaldı. Sonraki runtime, native
`Process Started` satırındaki modül/path bilgisini, held HANDLE ve
Job ile doğrulanan hedefe bağladı. Bu ilk başarısızlıklar ayrı kayıtlı.

## Fixture ve instruction kapsamı

W3-D v2 assembly kaynağı korundu ve yeniden derlendiğinde eski
`b83449300a01f5b770fa494246c6d3958de92392882ad7eef5ca50396e2a977f`
SHA256'sı üretildi. W5-A yalnız yeni `windows_debug_branch.s`
fonksiyon gövdesini aynı ince I/O iskeletine ekler.

- v3 PE SHA256 `63fd8f2dffbc3e4f6aec633cb78ac92b3ad76caed845c60ab9deeaf855b663b9`.
- Branch kaynak SHA256 `87366486d37a47100262827c68ab22e2ff047743fdaa77164e3a4c9db4404c16`.
- Export `rea_fixture_eval`, ordinal 1, RVA `0x1000`.
- Derlenmiş gövde `83f9077c068d044901d0c38d044929d0c3`.
- RVA `0x1003` gerçek `JL`, hedef `0x100b`, fallthrough `0x1005`.
- Test girdileri `[1,4]` ve `[7,3]`. Kaynak oracle sonuçları
  sırasıyla `-1` ve `24`. Frida ek olarak `[11,2]` ve detach sonrası
  `[13,6]` girdilerini gözledi.

Ghidra 12.1.4 aynı hash'in export'unu, iki dalı, assembly ve pseudocode'u
okudu. Frida 17.5.1 aynı PE'yi ayrı generation'da çalıştırdı. x64dbg iki
breakpoint hit, RIP/RSP/RAX/RCX/RDX/flags, thread ID, sekiz bayt stack
okuması ve iki adımlık instruction dizisi topladı. Win32
VirtualQueryEx sayfanın committed/private olduğunu ve okumanın tek
sayfada kaldığını denetledi. ReadProcessMemory sonucu debugger'ın
stack ifadesiyle karşılaştırıldı.

Her dinamik adres için `address - module_base = RVA` doğrulandı.
Korelasyon modül hash'i, RVA, ayrı process birth identity, Windows boot
GUID, Session 0, Worker/operation kimliği ve native receipt referanslarını
korur. Tek fonksiyonun iki girdi için dallanma kapsamı raporlanır.

## Operasyon ve korumalar

`analysis.x64dbg_owned_debug`, parametresiz, kayıtlı bir instrumentation
operasyonudur. Model PID, debugger komutu, script, patch veya memory
write sağlamaz. Debugger ve debuggee iki ayrı held HANDLE ve
KILL_ON_JOB_CLOSE Job ile başlatılır. Attach öncesi ve gözlem
sırasında birth identity, SID ve Job üyeliği mevcut ProcessOwner ile
kontrol edilir. Her işlem tek debugger generation'ı kullanır.

Debugger süreci en fazla 512 MiB, hedef 128 MiB, ayrı Job'lar en fazla
birer süreç, CPU sınırı 12 saniye ve debugger gözlem penceresi 36 saniye.
Trace dört adıma ve stdout 128 KiB'a sınırlandırılmıştır. Page read
sekiz bayttır. Eksik event, yanlış hash, beklenmeyen register, bozuk
çıktı ve incomplete cleanup başarıya çevrilmez. Başka debugger
kabiliyetleri aynı registry altında sürümlü schema ve collector
ile genişletilebilir. Session-plugin backend'i bu tur uygulanmadı.

Başlatıcıya örnek kullanım

```bash
python3 app/rea_llm_orchestration.py approved-v3.exe \
  --state private-analysis.sqlite --durable --debug-fixture \
  --engine /approved/path/rea-engine --lab-config private-client.json \
  --provider lmstudio --base http://127.0.0.1:1234 \
  --model gemma4-12b --context 8192 --output-tokens 700 \
  --goal 'Observe this export with Ghidra, Frida and x64dbg and compare the branch.'
```

SSH profili ve Lab kaydı operatörün özel alanında kalır. Kullanım örneği
yalnız W5-A hash'i için onaylanmış yeni Worker profilini gerektirir.

## Recovery bulguları

Control kesintisi koşusu `69521253e6664c97a38d61896786803d`.
Breakpoint'te yalnız test Control'ü kesildi. Aynı Executor iki girdiyi
bitirip receipt üretti. Bir native dispatch, bir debugger launch ve bir
debuggee generation gözlendi. Tek SQLite import ile görev tamamlandı.
Aynı RUN_ID'ye iki sonraki resume, SQLite evidence/tasks/attempts/
checkpoints/imports tablolarını ve native operasyon kaydını değiştirmedi.
Üç motorun korelasyon kanıtı `consistent`.

Debugger kaybı deneyinde hedef breakpoint'teyken yalnız ilgili
x64dbg generation'ı sonlandırıldı. Debugger ve hedefin gerçek
sonlanması gözlendi ve native receipt oluşmadı. İlk test harness'i,
kalıcı durumun mutlaka `approval_required` olmasını bekledi. Mevcut
recovery adapteri `unknown` durumunu koruduğu için bu assertion
düzeltildi. İlk ham deneyin kaydı korundu.

Böyle bir `unknown` işlem, Worker'ın native kaynak rezervasyonunu
koruyor. Bu profilde sonraki debugger deneyi başlamadı. Ayrı test
profilleri kullanılarak normal analiz ve kesinti senaryoları ayrıldı.
Kaynak rezervasyonu otomatik silinmedi. Çocukların sonlanma kanıtları
toplandıktan sonra yalnız ilgili test servis kayıtları kaldırılır.
Power-loss ve reboot sırasında aktif debugger recovery denenmedi.

## Gerçek ajan döngüsü

LM Studio'nun `gemma4-12b` modeli, loopback
`/v1/chat/completions` transport'u ve 8192 token bağlamıyla
`7eb25b28dea943cb944d29270c51bf2c` koşusunda çalıştı.

| Kanıt | Gerçek karar veya sonuç |
| --- | --- |
| #24 ve #27 | Planning ve Analysis, Ghidra incelemesini seçti. |
| #32 | Ghidra'nın gerçek assembly ve pseudocode gözlemi. |
| #44 | Critic instruction ve bağımsız runtime kanıtını eksik buldu. |
| #56 ve #59 | Planning ve Analysis, `x64dbg_owned_debug` seçti. |
| #65, #66, #67 | x64dbg native receipt, debugger gözlemi ve tool sonucu. |
| #79 | Critic bağımsız Frida kontrolünü eksik buldu. |
| #90 | Yeni gözlem ve novel öneriyle sınırlandırılmış tek takip kabul edildi. |
| #92, #95, #97 | Modelin Planning ve Analysis rolleri Frida'yı seçip gerekçelendirdi. |
| #101, #102, #103 | Gerçek Frida native receipt, gözlem ve tool sonucu. |
| #108 | Aynı hash/RVA üzerinde üç motor korelasyonu `consistent`. |
| #111 | Critic yeni kanıtları yeterli buldu ve iki girdinin farklı dallarını açıkladı. |

Toplam 11 gerçek model kararı, üç araç görevi, iki native receipt ve
sıfır model erişim hatası. Son Critic, `a>6` için `3a+b`, diğer
girdiler için `3a-b` hipotezini kaydetti. Genel rapor `partial` ve
`goal_verified=false` kaldı.

İlk model koşusu ilk Ghidra sorgusunda eksik yanıt aldı. Bu geçici
durumun kök nedeni kesinleştirilemedi. Ayrı teşhis sorgusu ve sonraki
gerçek Ghidra koşuları geçti. Aynı native hatayı otomatik tekrar etme
eklenmedi. Başka bir ara koşu crash profilindeki korunan rezervasyonda
bekledi ve yalnız test istemcisi durduruldu. İlk sağlıklı iki turluk
koşuda Critic x64dbg önerdi, fakat mevcut statik takip kuralı öneriyi
uygulamadı. Bu kural yalnız W5 scope'unda debugger/Frida için,
aynı süre, araç ve model çağrı bütçeleriyle genişletildi. Takipte
Planning ve Analysis öneriyi reddedebilir. Yeni native deneme
Critic'in gerçek kararıyla seçildi.

Ham eski ajan raporunun genel sınırlama metninde `No target execution`
ifadesi vardı. Receipt'ler yalnız sahipli benign fixture'ın yürütüldüğünü
gösteriyor. Son kaynakta bu raporlama koşulu W5 kapsamını da içeriyor.
Ham kanıt raporu tarihsel kayıt olarak korundu.

## Test ve temizleme ayrımı

Son Linux paketi 595/595. Başlangıç 585/585, yeni debugger testleri
10/10. Bunlar izin, hash, yanlış RVA/base/register, hit yokluğu,
eksik memory read, yanlış süreç/SID/boot/birth zinciri, timeout/crash
sonucu, trace truncation ve çelişki sözleşmelerini sentetik Linux
girdileriyle doğrular. Worker'ın stale fence, kimlik doğrulama ve
duplicate/resume testleri mevcut paketin içindedir. Bu sentetik
negatifler canlı x64dbg hatası olarak sayılmadı.

Gerçek Windows sonuçları ayrı kaydedildi

- x64dbg headless Session 0 debugger gözlemi, iki breakpoint ve iki
  branch yolu.
- Ghidra ve Frida v3 ile gerçek üç motor korelasyonu.
- Control kesintisi ve iki sonraki resume.
- Executor kesintisi `2284e14e9c454f2f9288b8a75b8c15d0`. İlk
  yeniden bağlantı SCM readiness yarışı nedeniyle pipe hatası aldı.
  Sınırlandırılmış, salt okunur capabilities beklemesiyle aynı run
  yeniden sorgulandı. İki çocuk süreç sonlanmıştı, native durum
  `unknown`, receipt ve SQLite import sayısı sıfırdı.
- Son debugger kesintisi `47023a373bce4b25805377ed227fef31`.
  İki çocuk süreç sonlandı, tek dispatch korundu ve görev `unknown`
  kaldı.
- Önceki v2 PE ile gerçek Frida regresyonu ve mevcut TShark ile gerçek
  offline capture regresyonu geçti.
- Manalyze için bu tur SHA256 bütünlüğü ölçüldü.
- IDA MCP `blocked`. Windows listener ve `rea-lab` etkileşimli
  oturumu yoktu, görev `Ready/Interactive` durumundaydı. POSIX
  Ghidra gerçek olarak çalıştı.

Son SCM sorgusunda bu tura ait 16 test servis adı için 1060
döndü. Kalıcı REA servisleri başlangıçtaki yapılandırma ve süreç
durumlarıyla eşleşti. Mevcut x64dbg kurulumuna ait 36 executable,
DLL ve plugin hash'i ile Manalyze SHA256'sı eşleşti.
[Kimlikler ve ham kayıt hash'leri](WINDOWS-LAB-W5A-EVIDENCE.json).

### Son kaynak snapshot'ı

Son kaynakla ayrı profil üzerinde gerçek ajan koşusu
`f776465ad608446487952b5f9c63c6e7` tamamlandı. Bu kez Planning ve
Analysis ikinci turda Frida'yı, Critic'in önerdiği tek takipte x64dbg'yi
seçti. Üç araç görevi, 11 model kararı ve sıfır model hatası kaydedildi.
Korelasyon #108 `consistent`, açıkça sentetik yanlış aday #109
`conflict`. Critic #112 test edilen fonksiyon için `sufficient`
kararı verdi. Genel rapor yine `partial`, `goal_verified=false`.

Aynı snapshot'taki son Control kesintisi koşusu
`3072f523040d48279f3ecf5c3365c21d`. Bir debugger/target generation,
bir native dispatch ve tek evidence import korundu. İlk repeat
yardımcısı eksik import nedeniyle yerel `NameError` verdi. Bu hata
düzeltildikten sonra aynı tamamlanmış run, native işlem başlatılmadan
iki kez daha açıldı. SQLite analiz tabloları ve native kayıt değişmedi.
Önceki başarılı koşuların ve ilk hataların kayıtları korundu.

## Sonuçlar ve sonraki aşama

1. Gerçek x64dbg INT3 hit oluştu.
2. Register ve sekiz bayt stack değeri gerçek debugger'dan okundu,
   bağımsız Windows memory read ile karşılaştırıldı.
3. Gerçek JL'nin alınan ve alınmayan yönleri ardışık RIP adresleriyle
   doğrulandı.
4. Backend `x64dbg-headless`, resmî 2026.04.20 dağıtımı.
5. Test edilen akış Session 0'da çalıştı. Session-plugin backend'i
   uygulanmış yetenekler arasında değil.
6. Frida/Ghidra aynı v3 SHA256/export/RVA üzerinde eşleşti.
7. Deterministik sentetik negatifler çelişki üretti. Gerçek Critic
   `3a+b` genellemesini gerçek gözlemlerle reddetti.
8. Control kaybında yeni debugger oturumu oluşmadı. Sonraki iki
   resume'da native kayıt ve SQLite analiz tabloları aynı kaldı.
9. Debugger ve Executor kaybında iki sahipli process generation'ın
   sonlandığı doğrulandı. Native outcome ve kaynak rezervasyonu
   `unknown` kaldı. Ayrı sorgulama ve test profilinin kontrollü
   kaldırılması tamamlandı.
10. Sonraki adımlar, aynı debugger adapterinde daha uzun trace,
    watchpoint/exception/call-stack ve daha geniş mimari desteği,
    uzun süreli `unknown` kaynaklar için ayrıca denetlenmiş
    yeniden kullanım sözleşmesi ve Procmon için imza/driver
    provisioning, capture bütçesi, export parser ve rollback'tir.
    IDA'nın oturumsuz başlatılması ayrı bir readiness ve lisans
    çalışması gerektirir.
