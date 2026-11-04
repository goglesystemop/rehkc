# W5-B — Bütçeli native trace ve belirsiz kaynak uzlaştırması

Başlangıç: `feat/local-orchestration-core`, `710b8b6`.
Çalışma kurulu REHKC 0.4.0'dan ayrı geliştirildi. Başlangıç 595/595 Linux
testi geçti. Ham kanıtlar repo yanındaki `../orchestration-windows-w5b/`
dizinindedir; indeks `WINDOWS-LAB-W5B-EVIDENCE.json` dosyasıdır.

## Mimari ve kaynaklar

Yeni scheduler, Worker veya evidence store oluşturulmadı.

| Kaynak | Değişiklik |
| --- | --- |
| `app/rea_x64dbg_trace.py` | Bütçeli bağımsız TRAC okuyucu, PE/RVA eşlemesi, dar opcode gösterimi, dallar, register farkları, x64 unwind ve `rea.trace/1` dönüşümü. |
| `app/rea_x64dbg_advanced.py` | Ayrı W5-B kabul profili, gözlem/receipt/oracle doğrulaması. |
| `app/rea_lab_windows_debug_trace.py` | Pin'li headless üzerinden owned trace, stack ve donanım watchpoint gözlemleri. |
| `app/rea_lab_windows_process.py` | İsteğe bağlı private named Job, yaratılan ana TID ve salt okunur Job yokluğu doğrulaması. Mevcut adsız Job yolu korunur. |
| `app/rea_lab_reconciliation.py` | Ayrı inspect → reconcile → release kontrol düzlemi; LLM aracı değildir. |
| `app/rea_lab_store.py`, `app/rea_lab_worker.py` | Ek uzlaştırma journal'ı, atomik unknown admission engeli ve aktif native handler kontrolü. |
| `app/rea_lab_client.py`, `app/rea_task_store.py` | Kimliği doğrulanmış uzak release'in yerel kanıta atomik aktarımı ve yalnız rezervasyonların bırakılması. |
| `app/rea_debug_behavior.py` | Mevcut Ghidra/Frida/Lab yolları üzerinde ayrıntılı korelasyon. |
| Mevcut LLM orchestration, action/receipt doğrulaması, installer/backend/relay | Parametresiz `x64dbg_behavior_trace`, dar operator grant ve version-pinned test kaydı. |
| `tests/fixtures/windows_debug_advanced.*` | Önceki fixture'ları değiştirmeyen, CRT'siz benign v4 kaynak ve export listesi. |
| `tests/test_windows_x64dbg_advanced.py` | Taşınabilir negatif/pozitif regresyonlar; sentetik native kanıtlar açıkça test doubles. |
| `tests/windows_x64dbg_behavior_live.py`, mevcut recovery sürücüsü | Gerçek referans, Control/Executor/debugger kesintileri, tekrar resume ve aynı Worker'da yeni admission. |

Runtime, W5-A'daki resmî x64dbg `2026.04.20` arşividir. SHA256:
`985561ea9fbd5e3cc557c9b5868ec608fcf450bfc88f0ac4a7279ded2a9ce7ec`.
Ayrı test runtime'ında aynı 18 pin'li executable/DLL bulunur; kullanıcı
kurulumundan plugin kopyalanmaz. Her operasyon ayrı private `-userdir` alır.

Fixture SHA256:
`b70fb917a54fdc1e39b12e8ec11d312b5527d312720900e6abda80ecccd69ffe`.
`eval` RVA `0x1000`, A `0x1010`, B `0x1020`, 4 baytlık hücre `0x2000`.
Girdiler `(1,4)`, `(7,3)`, `(11,2)`; bağımsız beklenen dönüşler `-1`, `24`, `35`.
B, `a<7` için `3*a-b`, aksi halde `3*a+b` hesaplar, hücreye yazar,
hücreden okur ve 64 kez add/sub/dec/jnz döngüsünden geçer. Host dosya/ağ
etkisi yoktur. Mevcut v1/v2/v3 hash ve davranışları korunur.

## Trace, memory ve stack kapsamı

Native `StartRunTrace`, bütçeli `sti` ve `StopRunTrace` kullanılır.
İlk çağrıda 272 instruction'ın sıra ve opcode'ları hem Windows'ta hem
Kubuntu'daki bağımsız okuyucuda kontrol edildi. Dosya yalnız oluştu diye
başarı sayılmaz. PE kaynak baytları, 64 loop branch'i, iki doğrudan call,
return sırası, thread ve register context'leri doğrulanır.

Ham `.trace64` SHA256 nesnesi mevcut LabStore artefakt deposunda tutulur;
SQLite gözlemi referansını içerir. `rea.trace/1` execution olayları aynı
hedef ve operation'a bağlıdır. Olay zamanları batch toplama zamanıdır;
instruction başına uydurma nanosaniye üretilmez. Native register update'leri
instruction öncesi context'i; komşu aynı-thread context'lerinden türetilen
`register_changes` ise önce/sonra farkını gösterir. Son instruction için
sonraki register context'i yoksa fark `null` kalır.

Sınırlar: 320 step, 1 MiB trace, 128 KiB debugger log, 65 saniye wall,
20 saniye process CPU, debugger için 512 MiB, hedef için 128 MiB ve her
ayrı Job için bir process. Trace büyümesi bekleme sırasında da denetlenir.
Tam bir quota prefix'i ile kesik/bozuk dosya ayrımı taşınabilir testtedir;
bu kabul fixture'ı canlıda limite ulaşmadan biter. Native quota-cut, OOM
ve bozuk dosya enjeksiyonu canlı Windows başarısı olarak sunulmaz.

Gerçek write watchpoint ikinci çağrıda hücrenin `0xffffffff → 24`
değişimini gösterir. Belgelenmiş `r` tipi read/write anlamındadır;
**saf read tipi değildir**. Komutun kabul edilmesi ile hit ayrı kaydedilir.
Read/write probe'u, instruction öncesi ayrı software pause'ta arm edilir.
Hit gelmezse yalnız üçüncü owned çağrının tam `35` stdout sonucu ve normal
owned cleanup doğrulandığında `not_observed` raporlanabilir; hit üretilmez.
Bozuk çıktı, yanlış sonuç veya belirsiz süreç sonucu yine `unknown` olur.
İlk native trace'in gerçek memory operand okuması bu eksik hardware hit'in
yerine watchpoint başarısı diye gösterilmez.

Stack, B'nin başındaki gerçek pause'ta okunur. PE `.pdata/.xdata`
`UNWIND_INFO v1` ve `UWOP_ALLOC_SMALL`/leaf bilgisi kullanılır. Her return
slot'u held process HANDLE ile okunur; önceki doğrudan CALL baytlarının
ilgili fonksiyona gittiği kontrol edilir. Üç frame B → A → eval güvenilir;
dış caller kapsam dışıdır. Frame pointer, chained unwind, exception handler,
optimize/tail-call ve genel Windows unwinding desteği iddia edilmez.

## Kaynak uzlaştırma sözleşmesi

`unknown` operasyon ve TaskStore görevi tarihsel olarak `unknown` veya
`approval_required` kalır; receipt veya başarı sonucu oluşturulmaz.

1. `resource_inspect`: mevcut run/realm, operator grant, lease ve fence;
   receipt yokluğu, in-flight Future bulunmaması; iki child'ın boot/birth/SID,
   private Job isimleri, başlangıç niyeti ve held HANDLE/Job kanıtı okunur.
2. `resource_reconcile`: aynı proof SHA256 yeniden gözlenir. İki child nesli
   ölü ve iki private Job yok olmalıdır. Aynı Executor ya doğrulanmış
   Job-close kaydına sahip olmalı ya da önceki Executor nesli ölmüş olmalıdır.
3. `resource_release`: en fazla 30 saniyelik aynı proof, mevcut fence ve
   rezervasyon sahibi transaction içinde tekrar kontrol edilir; yalnız
   rezervasyon silinir. Ayrı journal/tombstone ve kanıt korunur.

PID'nin yokluğu tek başına yeterli değildir. Eksik spawn journal'ı, farklı
boot veya belirsiz ownership fail-closed kalır. Mevcut Job boş olsa bile
handle kaldığı için Job nesnesi hâlâ varsa release reddedilir. Named Job
non-inheritable ve KILL_ON_JOB_CLOSE'dur; child'a yalnız stdio HANDLE'ları
aktarılır. Bilinmeyen/external process benimsenmez veya sonlandırılmaz.

Yeni operasyon, unknown kaynak varken admission'da reddedilir. Eski kimlikle
submit eski unknown satırı döndürür. Stale complete/observe state ve Worker
session kontrolünden geçemez. Uzak release sonrasında `LabTools.reconcile_resources`
ayrı yerel `lab_resource_release` kanıtını ve TaskStore rezervasyon silimini
tek transaction'da yapar; eski task, attempt ve kanıtlar korunur. Aynı release
ikinci kez evidence oluşturmaz ve yeni görevin kilidini silemez.

Bu kontrol düzlemi Planning/Analysis action listesinde yoktur. Model yalnız
önceden kayıtlı, parametresiz benign analiz işlemlerini seçebilir.

## İlk başarısız denemeler ve teşhis

İlk denemeler saklandı; final başarılarına dahil edilmedi.

- `[STATE]` bildirimleri asenkron/coalesced olduğundan her native adıma bir
  `running` satırı beklemek doğru değildi. Gerçek pause/RIP kontrolü eklendi.
- Pin'li attach callback'i hedefi running bırakır. İlk girdiden sonra ek
  `run`, bazen yeni yakalanan entry breakpoint'ini tekrar devam ettiriyordu.
  Bu fazla komut kaldırıldı; gerçek breakpoint beklenir ve owned RIP doğrulanır.
- Conditional trace ile hardware exception sonrası step aynı pause'ta
  beklenmeyen sıfır adım üretti. Bütçeli resmi `sti N` yolu kullanılır;
  trace ve watchpoint ölçümleri ayrı çağrılarda tutulur.
- İsimsiz instruction breakpoint'i `input.ADDRESS!` biçimindeydi;
  yalnız `(ADDRESS)!` bekleyen çıktı eşlemesi dar biçimde düzeltildi.
- Read/write komutu arm edildiği halde read hit'i doğrulanamadı. Bunu
  tamamlanmış capability gibi gösterecek bir fallback yapılmadı.

Ghidra için mevcut read yolu yeniden yazılmadı. Hatalı ilk yanıtın tool adı,
packet SHA256, isError/error ve native-retry yapılmadığı mevcut evidence
store'a tanısal olay olarak kaydedilir. W5-A'daki geçici hatanın kök nedeni
bu çalışmayla kesinleştirilmiş sayılmaz. Yeni W5-B statik probe ilk çağrıda
başarılıydı; otomatik native retry eklenmedi.

## Kullanım

Önce ayrı, pin'li W5-B Worker enrollment'ı gerekir. Özel SSH/credential
profili repo dışındadır. Hiçbir IP veya anahtar yolu koda sabitlenmedi.

```bash
python3 tests/build_windows_frida_fixture.py approved-v4.exe \
  --advanced --prefix /approved/toolchain/x86_64-w64-mingw32-
python3 tests/windows_x64dbg_behavior_live.py \
  --profile /private/worker-client.json --target approved-v4.exe \
  --work /private/new-reference
python3 app/rea_llm_orchestration.py approved-v4.exe \
  --state /private/new-agent.sqlite --durable --debug-fixture \
  --engine /approved/path/rea-engine --lab-config /private/worker-client.json \
  --provider lmstudio --base http://127.0.0.1:1234 \
  --model gemma4-12b --context 8192 --output-tokens 700 \
  --goal 'Statik çağrı ilişkisini, gerçek döngüyü ve memory yan etkilerini karşılaştır; eksik kapsamı açıkla.'
```

Recovery testi `tests/windows_x64dbg_recovery_live.py` ile yürütülür.
Control senaryosunda `--repeat-resumes 2`; debugger/Executor senaryosunda
`--reconcile` kullanılır. Operatör programatik yerel rezervasyon aktarımı:
`lab.reconcile_resources(coordinator.master, task_id)`. Bu bir LLM shell,
genel memory-write, dış PID attach veya yönetici Python endpoint'i değildir.

## Gerçek test sonuçları

Son kaynakta **611/611 Linux testi** geçti: 595 baseline + 16 W5-B testi.
Windows ve controller `code_identity` değerleri aynı:
`91271fda7450f01c1d2d8bbfd2e702584f694147629dff68f8bb8d99e5c527e2`.
Önceki v2/v3 fixture'ları yeniden derlendi; eski hash'lerle birebir eşleşti.

| Gerçek test | RUN_ID / sonuç |
| --- | --- |
| Native referans | `c96b1ffe31404f329b231772fce60ff9`; receipt, SQLite import, 272 instruction, 3 frame, write hit; readwrite açıkça `not_observed`. |
| Bağımsız Kubuntu parse | 13.986 bayt; SHA256 `81cbf02b6646191aa2c754c91ada96e3f0fb39ca6c22a72a63dc62bcd982faff`; bütün instruction/context satırları native parser ile aynı; 64 loop branch'i. |
| Control crash ve tekrar resume | `6b5b2094b5b34f779233bdbb35dd4a7f`; aynı Executor session, bir native dispatch ve bir import. İki ek resume'da evidence/task/attempt/checkpoint/import tabloları ve native kayıt hash'i değişmedi. |
| Debugger crash → aynı Worker'da yeni iş | `5e798db9ffbe42a4baf9bee41ff4a8be`; eski `ed538d40d86f04fefbe1f9c66d8f89b07a6a838f9950355504fc5fce9e5f002a` unknown/receipt'siz. Yeni `02ed5b4222734b808382b0dab9f8aeac044d4dff8548eca16554ed4735041db1` completed receipt üretti. |
| Executor crash → aynı Worker'da yeni iş | `d84fbc8e0a614f559a79b4db80cd51a6`; eski Executor nesli ve child'lar ölü, named Job'lar yok. Eski `7129df92c4c7c4f7a970ff3fd5d9ee83254f0bbf443f3aac3cbc40e62da4b3b7` unknown kaldı. Yeni `41ff45340c1c3dfa5d7fbad37f28d91b35f529790313f7f2136167b029a51c1a` completed. |
| Gerçek Gemma4 agent loop | `816f3d554a9a437ebfd62275e766b3fd`; 11 karar, 3 araç görevi, 0 model erişim hatası. Sonuç `partial`, Critic `insufficient`, `goal_verified=false`. |
| Ayrı, kaynaklı negatif Critic testi | `d5b1c1d568954da5b8d423e33dd3cc41`; tek gerçek model çağrısı. Gerçek `24` ile sentetik `7` farkını RVA `0x1031` üzerinden açıkça ayırdı; sahte değeri native gözlem saymadı. |

Aynı Worker kimliği `a02ec3cfce6a4c6e881e3a293a9b48fe` korundu.
Debugger/Executor crash testlerinde yeni iş önce gerçekten reddedildi;
inspect/reconcile/release ardından yeni operation ve process generation
başarıyla çalıştı. Eski ve yeni operation'ların dispatch sayısı ayrı ayrı
bir kaldı. İki koşuda da yerel release evidence referansı `#2`; eski
TaskStore görevinin state/receipt'i değiştirilmedi. Remote release proof
SHA256'ları ve fencing değerleri manifestte kayıtlıdır.

Aktif trace sırasında release ve stale fence girişimleri canlı reddedildi.
Yanlış proof SHA256 canlı reddedildi. Geç completion/observation, yanlış
boot/ownership, eksik journal, mevcut Job, phase sırası, bozuk/truncated
trace, yanlış RVA/opcode/alignment/size ve yerel rezervasyon tutarlılığı
Linux test doubles ile ayrıca sınandı. Bunlar canlı kernel/VM fault testi
olarak sunulmaz.

Control koşusunda Ghidra statik call graph + Frida I/O + debugger korelasyonu
`#14 consistent`; açıkça falsifiye edilen memory adayı `#15 conflict` oldu.
Uyuşmazlık `area=memory`, instruction RVA `0x1031`, expected `24`, observed
`7` olarak kaydedildi. Bu sentetik değer gerçek araç çıktısını değiştirmedi.

Gemma4 loopback LM Studio `/v1/chat/completions` transportu üzerinden,
8192 context ve 700 output-token bütçesiyle çağrıldı; cloud/OAuth kullanılmadı.
Statik `#32` sonrası Critic `#44` dynamic observation önerdi. Planning `#56`
ve Analysis `#59` yeni debugger eylemini seçti; gerçek sonuç `#67` oldu.
`#61` strateji değişimi bunlara atıf yapar. Critic `#84` bağımsız Frida istedi;
Planning `#92` ve Analysis `#95` takipte seçti, gerçek Frida sonucu `#103`,
korelasyon `#108`, sentetik karşı örnek `#109` üretildi. Son Critic `#112`
`insufficient` kaldı ve Frida önerisini yineledi. Scheduler bu tamamlanmış
eylemi tekrar çalıştırmadı. Genel Critic'in sentetik farkı açıkça açıklaması
bu ilk loop'ta kanıtlanmadığından ayrı, tek çağrılık kaynaklı review yapıldı.
Bu review özgün final kararı değiştirmedi ve otonom loop'un parçası gibi
sunulmadı. İçe aktarılan review örnekleri kaynak RUN_ID/evidence SHA256 ile
ilişkili ve sentetik kontrol etiketi korunmuştu.

Son SCM kontrolü **20/20 geçici service kaydının yokluğunu** doğruladı.
Kalıcı REA servislerinin config/PID değerleri, orijinal x64dbg'nin 36 dosya
ve plugin hash'i ve başarılı Manalyze executable hash'i aynı kaldı.
SSH çalışıyordu. Kanıtlar, private runtime'lar ve eski unknown/karantina
kayıtları silinmedi. REHKC 0.4.0 güncellenmedi; VM/ağ/snapshot ve IDA/SSH/
LM Studio servislerine lifecycle müdahalesi yapılmadı.

## Teknik kaynaklar

- [Resmî pin'li yayın](https://github.com/x64dbg/x64dbg/releases/tag/2026.04.20)
- [TRAC dosya biçimi](https://help.x64dbg.com/en/latest/developers/tracefile.html)
- [StepInto step bütçesi](https://help.x64dbg.com/en/latest/commands/debug-control/StepInto.html)
- [Hardware breakpoint türleri ve hizalama](https://help.x64dbg.com/en/latest/commands/breakpoint-control/SetHardwareBreakpoint.html)
- [Pin'li komut uygulaması](https://github.com/x64dbg/x64dbg/blob/2026.04.20/src/dbg/commands/cmd-breakpoint-control.cpp)
- [Pin'li attach/callback davranışı](https://github.com/x64dbg/x64dbg/blob/2026.04.20/src/dbg/debugger.cpp)

## Sonraki aşama

W5-C Procmon için mevcut W4 management grant/provisioner ve bu Worker/journal
ayrımı yeniden kullanılmalı. Önce signed driver/CLI kurulum ve privilege
kapsamı salt okunur keşfedilmeli; driver veya capture otomatik başlamamalı.
Owned benign process filtresi, collection süresi/disk kotası, stop/finalize
receipt'i ve artefakt import'u tanımlanmalı. Procmon, Frida ve debugger
kanıtları aynı SHA256 + process birth + RVA/olay referanslarıyla bağlanmalı.

Read/write hardware hit'i ayrı capability açığıdır. Multi-thread register/
watchpoint slot yönetimi, genel unwind, farklı mimariler ve canlı quota-cut
henüz doğrulanmış değildir. Normal VM116 malware sandbox olarak kullanılmaz;
bilinmeyen executable yürütmek için Faz 3A izolasyon/snapshot korumaları ve
ayrı disposable guest profili gerekir. Bu çalışmada Procmon veya sandbox
çalıştırılmadı; kalıcı servis/VM/ağ yapılandırması değiştirilmedi.


## On teslimat sorusunun yanıtı

1. **Kaç instruction?** İlk invocation için 272; 64 loop branch'inin 63'ü
   taken, sonuncusu fall-through. Dosya iki makinede bağımsız çözüldü.
2. **Hangi watchpoint çalıştı?** 4 baytlık aligned hardware **write**.
   Read/write komutu arm edildi, gerçek hit **doğrulanamadı**.
3. **Hangi memory değişimi?** İkinci çağrıda RVA `0x2000` hücresi
   `0xffffffff → 24`; gerçek yazan instruction `0x1031`, pause `0x1037`.
   İlk native trace ayrıca `0x12345678 → 0xffffffff` yazmasını ve ardından
   okuma operandını içerir. Bunlar farklı girdili invocation'lardır.
4. **Stack yöntemi?** Gerçek B pause'unda Windows x64 `.pdata/.xdata`
   unwind metadata'sı, held HANDLE ile return slot okumaları ve doğrulanmış
   CALL baytları; B → A → eval olmak üzere üç frame. Kapsam dışı caller açık.
5. **Headless'te ne çalışmadı?** Read/write hit doğrulanamadı. GUI trace
   penceresi açma stub'ı TODO bildirir; native TRAC kaydı çalışır. Conditional
   trace/hardware sonrası continuation davranışı güvenilir kabul edilmedi;
   bounded `sti N` ve ayrı invocation yolu kullanıldı.
6. **Unknown kaynak ne zaman bırakıldı?** Aktif handler yokken; boot/birth/SID,
   iki named Job'un yokluğu, child ölümleri ve aynı Executor'ın close kaydı
   veya eski Executor'ın ölümü tekrar doğrulandıktan sonra. Fence/proof SHA
   bağlı ayrı transaction ile; eski sonuç ve receipt değişmeden.
7. **Yeni iş aynı Worker'da çalıştı mı?** Evet, hem debugger hem Executor
   crash testinde ilk admission reddinden sonra yeni operation/generation
   gerçek completion receipt üretti. Eski operation bir kez dispatch edildi.
8. **Üç motor yeni ne gösterdi?** Ghidra'nın iki statik call edge'i gerçek
   nested çağrılar ve unwind ile bağlandı; ilk çağrının 64 turu, kaynak hücre
   yan etkisi ve üç bağımsız Frida dönüşü aynı SHA256/RVA üzerinde birleşti.
   Process generation'lar ayrı kaldı. Tüm executable için eşdeğerlik iddiası yok.
9. **Ajanlar gerçekten seçti mi?** Evet, gerçek model kararları static →
   debugger → Frida şeklinde yeni görev üretti. Sonuç partial/insufficient.
   Odaklı Critic, `24/7` sentetik uyuşmazlığını gerçek native veriden ayırdı.
10. **Kalan engeller?** Hardware read/write hit'i, genel/multi-thread unwind,
    canlı quota-cut ve geniş hedef profilleri henüz doğrulanmış değil.
    Kanıtlı resource reuse için kritik açık kalmadı. Procmon hazırlığına
    mimari olarak geçilebilir; yeni driver/privilege/capture kapsamı ayrı
    sözleşme ve canlı kabul gerektirir. Mevcut VM116 malware sandbox değildir.
