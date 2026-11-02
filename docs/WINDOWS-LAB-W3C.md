# W3-C — Windows Worker ile sahipli Frida trace

Başlangıç `07e2af1`, dal `feat/local-orchestration-core`. W3-C, mevcut
Lab Worker ve RunCoordinator üzerinden bir Windows test sürecinin yaşam
döngüsünü ve tek fonksiyonunu gözlemler. `frida-owned-v1` yalnız ayrı SCM
test profillerinde açılır. Kapsam `owned_fixture_instrumentation`, işlem
`analysis.frida_attach_trace/1`, kanıt türü `frida_trace_observation`.

## Yetki ve süreç sahipliği

- İşlem `instrumentation` etkisine ve `instrument_owned_process` yetkisine
  sahip. Şema parametre kabul etmez. Modelin PID, executable, JavaScript,
  bellek yazımı veya patch seçebileceği bir RPC yoktur.
- Windows Executor, kendi Job’ında çalıştırdığı sabit yardımcı programı
  kullanır. Yardımcı, ayrı iç Job’ında onaylı `input.exe` hedefini başlatır.
  Hedefin salt okunur handle’ı hash kontrolünden itibaren açık tutulur.
  Attach öncesi ve analiz sırasında ProcessOwner canlı HANDLE, Job üyeliği,
  PID, doğum zamanı, boot kimliği, image path hash’i, servis SID’i ve
  Session 0 bağını doğrular. Kontrol başka süreçlerin benimsenmesine izin
  vermez. Journal kaynağı çakışan owned trace işlemlerini sıraya alır.
- Dış Job sınırları süreç başına 12 saniye CPU ve 512 MiB bellek, en fazla
  3 süreç ve işlem başına 22 saniye duvar süresi. Hedefin iç Job sınırları
  5 saniye CPU, 128 MiB bellek ve 1 süreç. Helper stdout/stderr sınırları
  64/16 KiB. Frida mesaj kuyruğu 8 kayıtla sınırlıdır. Timeout, eksik
  çıktı veya belirsiz attach/detach başarılı receipt oluşturamaz.
- Tek sabit script `input.exe` içindeki `rea_fixture_eval` export’una
  bağlanır. `Interceptor` girişte iki tamsayıyı, çıkışta sonucu kaydeder.
  Mesajlar sayısal fixture referansıyla karşılaştırılır.
  [Frida JavaScript API](https://frida.re/docs/javascript-api/#interceptor)

## Runtime ve fixture

Windows VM 116, Windows 10 build 19045 x64 ve mevcut Python 3.11.9 x64.
W1 katalog ve ek literal Python dizinlerinde Frida CLI ve Python paketi
`unavailable` bulundu. İzole runtime’a yalnız resmî Frida **17.5.1**
`cp37-abi3-win_amd64` wheel’inden üç çalışma dosyası çıkarıldı. Wheel
SHA256 `7efdeb7e95c8e025517e203c2d1121c9eb07c9a3f33a1312ed5960c757e2fe98`.
Üç dosyanın ayrı hash’leri ve DACL’leri SCM runtime manifestinde doğrulanır.
Python API ve native extension gerçek Session 0 sanal servis hesabında
çalıştı. Standalone Frida CLI ayrı kurulum olarak kalır.
[Frida 17.5.1 dağıtımı](https://pypi.org/project/frida/17.5.1/#files)

[Fixture kaynağı](../tests/fixtures/windows_frida_fixture.s) ve [derleyici
sürücüsü](../tests/build_windows_frida_fixture.py) birlikte incelenebilir.
Windows x64 MinGW binutils ile CRT’siz, zaman damgası sabit PE üretilir.
Tek import KERNEL32. Fixture stdin’den `P` ve `Q` bekler, yalnız stdout
borusuna küçük tamsayı sonuçları yazar. İki ayrı derlemenin binary SHA256’sı
`ef2693d70ad7521a957721aa4864d632849342c7e03d3fcfef6c72e23c1b76a1`
olarak eşleşti.

| Çağrı | Argümanlar | Beklenen ve gözlenen dönüş |
| --- | --- | --- |
| 1 | 1, 4 | 7 |
| 2 | 7, 3 | 24 |
| 3 | 11, 2 | 35 |
| Detach sonrası bağımsız stdout | 13, 6 | 45 |

Kayıtlı üç hook olayından sonra script unload başarılı oldu. Açık detach
sonrasında `application-requested` callback’i geldi. Hedef aynı HANDLE ile
canlı doğrulandı, dördüncü çağrının sonucu stdout’ta görüldü ve yeni hook
mesajı gelmedi. `Q` ile hedef **exit 0** verdi. Hedef exit ve callback ayrı
kanıtlardır. Başarı koşulları içinde script hatası, drop ve timeout sıfırdır.

## Trace ve kalıcılık

`rea.trace/1` şeması olduğu gibi kullanılır. Collector
`rea.frida.owned-fixture.v1`, execution coverage `partial`, diğer
kategoriler `unavailable`. `time_ns` helper’ın monoton saatinde mesajın
alındığı anı ifade eder. Tam CPU izi veya hook’un kesin çalıştırma zamanı
anlamına gelmez. Trace’in kanonik SHA256’sı ayrı kaydedilir. Tam trace
ve provenance, LabStore’un mevcut içerik adresli sonuç artefaktında saklanır.
Receipt bu artefaktı RUN/TASK/OPERATION, makine ve Worker kimliğine bağlar.
Kubuntu doğrulaması iz, temiz kapanış, süreç, araç ve script hash’lerini
karşılaştırır. SQLite import aynı receipt’i atomik olarak gözlem ve araç
sonucu kayıtlarına bağlar.

## Kullanım

İncelenmiş fixture’ı build sürücüsüyle üretin ve hash’i eşleştirin. Sabit
wheel’i operatör alanına alın. Mevcut pinned Windows SSH profiliyle
`tests/windows_frida_service_driver.py --help` altında verilen
`--fixture`, `--wheel`, `--python`, `--profile` ve `--work` argümanlarını
kullanın. Kurucu yeni test çiftini ve enrollment dosyasını hazırlar. Bu
enrollment mevcut kalıcı hash-only servislere erişim vermez.

### Modelsiz test

```bash
python3 tests/windows_ida_client_live.py --target "$fixture" --client "$enrollment" \
  --work "$work_dir" --frida
```

### Ajan akışı

```bash
python3 app/rea_llm_orchestration.py "$fixture" --lab-config "$enrollment" \
  --state "$evidence_db" --durable --provider lmstudio --base "$lm_studio_base" \
  --model gemma4-12b --context 16384 \
  --goal 'Observe the owned fixture calls and assess detach and exit with citations.'
```

Aynı yapılandırmayla `--resume RUN_ID` kullanılır. İşlem tamamlanmışsa
mevcut receipt içe alınır. Belirsiz işlem operatör uzlaştırması bekler.
Yalnız test kayıtlarını kaldırmak için `tests/windows_ida_recovery_driver.py
... cleanup` kullanılır ve özel journal ile artefaktlar saklanır.

## Doğrulama sonuçları

### Gerçek Windows ve SQLite

- İzole SCM hesabı ve Frida API ile üç fonksiyon olayı toplandı ve
  temiz kapanış doğrulandı. Native journal aynı işin ikinci submit’inde
  bir attach kaydı tuttu. Modelsiz Kubuntu koşusu
  `9694809529634d16996a6a6d5afab6bd`, SQLite receipt **2**, observation
  **3**, tool result **4**.
- Yanlış target SHA, makine, SID, fence ve ek PID/script/executable
  parametreleri gerçek servis tarafından reddedildi. Kopyalanmış gerçek
  receipt üzerinde bozuk body, değiştirilmiş doğum/boot kimliği, script
  hash’i ve detach durumu da reddedildi.
- Session 0 servis testi sırasında sahipli hedef zorla **91** ile
  kapatıldı. Frida `process-terminated` bildirdi ve Worker final
  `failed` receipt yazdı. Başarı gözlemi oluşmadı.
- Ayrı SSH-owned Windows native testlerinde sabit script hata üretti ve
  erken detach enjekte edildi. Her ikisi de gerçek Frida API kullandı.
  Hata testi unload ve detach callback’i, erken detach testi callback
  ve hedef exit kaydetti. Erken detach senaryosunda script unload
  başarısı ileri sürülmedi.
- İlk canlı koşuda instrumentation ve owned cleanup gerçekleşti,
  ancak collector adındaki `/` karakterini mevcut trace şeması reddetti.
  Collector adı düzeltildi ve gerçek koşu tekrarlandı. Hata sırasında
  test harness’ının özel Executor log’una doğrudan erişim denemesi de
  ACL tarafından reddedildi. Harness hata ayrıntısı için yetkili
  diagnostics yolunu kullanacak şekilde düzeltildi.

### Control ve Executor kesintileri

Control koşusu `4cf4e899efc647f597ae2269210efa2d`, işlem
`840999138c04da7b1a510c62c9564bb6a1c6398985962e3bc914c9bfbdab58e3`.
Control çıkarken Frida’ya bağlı hedef hayattaydı. Aynı Executor receipt’i
Control çıkışından sonra yazdı. Kubuntu test istemcisi SIGKILL ile kesildi
ve aynı run ile devam etti. Tek attach ve tek TaskStore attempt kaldı.
Önceki SQLite kanıtları korundu. Resume **2 → 3 → 4** zincirini içe aldı.
Tekrarlanan resume evidence, task ve import satırlarını değiştirmedi.

Executor koşusu `3e3f92e60d094b0282ef534849ab4819`, işlem
`fad50f4a749dab3a4c8218327469df69c01d1fe099ba12b39a2917a25c93e926`.
Kesinti isteği sırasında bağlı hedef hayattaydı. Executor çıkınca hedefin
HANDLE’ı sinyal verdi. Ayrı salt okunur kontrolde aynı boot içinde helper
ve hedefin süreç kuşakları bulunmadı. Yeni Executor final receipt ve detach kanıtı
olmadığı için işlemi `unknown` bıraktı. Resume uzlaştırma bekledi.
Aynı işlem tekrar gönderildiğinde ikinci dispatch veya attach oluşmadı.

### Gerçek model

Yerel LM Studio `gemma4-12b`, `/v1/chat/completions` üzerinden çalıştı.
Koşu `0285709d45cf4c8686b640a49f01383c`. Planning **10**, Analysis **13**,
receipt **19**, observation **20**, tool result **21**. Critic **38**,
bağımsız fixture **4** ve gerçek araç sonucu **21** ile sıralı üç çağrıyı
karşılaştırdı ve bu kapsamı `sufficient` değerlendirdi. Yerel doğrulayıcı
**47** ayrı olarak fixture ve temiz kapanış kanıtını kontrol etti.

Ayrı canlı ajan-resume koşusu `8c46d3a83b9d417a8699991d32dd37f2`,
işlem `04caee53d3fe4df0ca5064f07bed3eca4c692a0f2108f08574d5151725b40d72`.
Gerçek Planning **10** ve Analysis **13** kararları kaydedildikten sonra,
Frida hook’u aktifken Control ve yalnız testin Kubuntu istemcisi kesildi.
Aynı Executor trace’i tamamladı. Resume önceki kararları byte düzeyinde
korudu ve receipt **20**, observation **21**, tool result **22** zincirini
ekledi. Yeni attach oluşmadı. Critic **33**, baseline **4** ve tool result
**22** ile üç sıralı çağrıyı, `application-requested` detach nedenini ve
exit 0’ı karşılaştırdı. Sonuç `sufficient` ve durable run `completed`.
Yerel bağımsız doğrulama **47**. Genel ajan raporu `partial` ve kapsamı
tek fixture export’u.

### Regresyonlar

- Temiz `07e2af1` baseline **528/528**. Yeni Linux koşusu **542/542**,
  **14** yeni sözleşme/yaşam döngüsü testi. Başlangıçtaki `umask 077`
  dünya-okunabilir dizin fixture’ını 0700 yarattığı için tek yanlış
  test başarısızlığı verdi. Temiz baseline normal `umask 022` ile baştan
  çalıştırıldı.
- Windows foreground **18 native API + 1 hata enjeksiyonu**. Windows SCM
  **12 fixture senaryosu**. Her iki koşuda ikinci SSH doğrulaması var.
- Gerçek POSIX IDA/Ghidra testinde her motor bir kez dispatch edildi
  ve sahipli gateway kesintisi sonrası receipt’ler geri alındı.
- W3-A ayrı Windows SCM profilinde dört gerçek IDA read işlemi geçti.
- W3-B gerçek TShark servis regresyonunda **16.384** paket yeniden doğrulandı.

Frida ve önceki Windows sağlayıcıları için bu tur açılan beş izole çiftin
on servis kaydı kaldırıldı. Özel test journal ve artefaktları saklandı.
Son salt okunur envanterde kalıcı Windows servisleri, SSH ve mevcut
süreç kimlikleri eşleşti. Mevcut IDA MCP tünelinde aynı database instance
görüldü. Masaüstü sürümü 0.4.0 olarak doğrulandı.

### Sonraki araçlar ve kapsam

- **x64dbg.** Ayrı debugger/debuggee sahipliği, bitness ve oturum keşfi,
  erişilebilir API veya kontrollü interaktif broker ve breakpoint/detach
  uzlaştırması gerekir.
- **Procmon.** Operatörce onaylı driver profili, ayrı yükseltme yetkisi,
  kısa capture, PML kotası ve driver/session cleanup kanıtı gerekir.
- **Semantik analiz.** Bu trace formatı tek export’un gözlenen sayısal
  davranışını taşır. Aday kod üretimi için daha çeşitli girdiler, ayrı
  doğrulama örnekleri, dinamik coverage ve çıktı/yan etki karşılaştırması
  gerekir. Sandbox politikaları bu profilden bağımsızdır.

Recovery kanıtı süreç kesintileriyle sınırlıdır. Reboot, güç kaybı, Frida
session persistence ve native exactly-once ayrı doğrulama konularıdır.

[Kanıt manifesti](WINDOWS-LAB-W3C-EVIDENCE.json).
