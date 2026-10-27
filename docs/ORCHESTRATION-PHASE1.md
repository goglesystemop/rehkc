# REA / REHKC çok ajanlı orkestrasyon — ilk aşama

Denetim tarihi: 2026-10-27. Çalışma tabanı REHKC `ee364b292db65370c1f0df9939bc01a1a950b70b` (0.4.0), yerel dal `feat/local-orchestration-core`. Bu çalışma yayımlanmadı; normal masaüstü kurulumu değiştirilmedi.

## 1. Denetim kapsamı ve kanıt sınırı

REHKC kaynakları ile `packaging/doctor-runtime-spec.json` içindeki companion kaynak sabitlemesi incelendi: [raymerjacque/rea, 8cfb213bf41fca5aacd0452ae4696cd2648b709a](https://github.com/raymerjacque/rea/tree/8cfb213bf41fca5aacd0452ae4696cd2648b709a). Bu kaynak `package.json` içinde REA 6.7.0 olarak tanımlanıyor. REHKC motoru doğrulanmış hazır binary ve ondan çıkarılan Bun/JS paketi üzerinden çalıştırıyor. Kaynak sürümü ve runtime kimliği eşleşmesi, kaynaktan bit düzeyinde tekrarlanabilir derleme kanıtı değildir.

Bu denetimde gerçek `mcp doctor --json`: REA 6.7.0, beklenen/görülen **207/207 araç**, **6/6 prompt**, katalog kimliği eşleşmesi ve hedef gerektirmeyen `binary_session` isteği başarılı. Bu sonuç her araç için uçtan uca analiz testi değildir. Ayrı `doctor --format json` raporunda opsiyonel sağlayıcılar eksik olduğundan genel `healthy=false`; bu, sağlıklı MCP bağlantısıyla çelişmiyor.

## 2. Doğrulanmış mevcut mimari

| Alan | Kodda var olan | Sınır / eksik |
|---|---|---|
| REA / REHKC ilişkisi | REA: TypeScript domain/application/provider katmanları, CLI/MCP ve analiz servisleri. REHKC: Python/Qt arayüz, kurucu, yönetilen motorlar, yerel/cloud Copilot ve runtime sarmalayıcı | REHKC ayrı bir analiz motorunun baştan yazımı değil. Bu aşama vendor REA binary veya upstream kaynaklarını değiştirmiyor |
| Copilot | `app/rea_copilot.py`, `McpCopilotWorker`: bütçeli model/tool döngüsü; tekrarlanan araç isteği sonuç/hata paylaşımı | Döngü içindeki araç çağrıları sıralı; bağımsız uzman ajan planlayıcısı bulunmadı |
| REA Electra | Upstream `src/electra/electraClient.ts`: API anahtarlı Electra istemcisi, `electra-nano`, en fazla 15 tur, sıralı tool executor | Electra servisi OpenAI/Codex abonelik erişimi değildir |
| ChatGPT | `app/rea_chatgpt.py`: uygulamanın kendi OAuth public-client kaydı, PKCE/state/nonce, kimlik doğrulaması ve kilitli özel token deposu; Responses transport | Genel OpenAI API anahtarıyla aynı yetki değildir. Yeni çekirdek token okumuyor, yenilemiyor veya başka istemcinin kimliğini almıyor |
| Codex | Upstream `src/application/SupportedClients.ts` içinde Codex MCP kayıt/config desteği ve başlangıç/zaman aşımı yönlendirmesi var | Bu, REHKC'nin Codex hesabını model API anahtarı olarak kullandığı anlamına gelmiyor. REHKC tarafında böyle bir adapter bulunmadı |
| Yerel modeller | `rea_model_control.py`, `rea_copilot.py`: Ollama/LM Studio model yönetimi ve OpenAI uyumlu yerel sohbet transportları | Mevcut GUI sağlayıcı seçimi otomatik karma model yönlendirmesi değil |
| Analiz araçları | Upstream Ghidra/IDA adapterleri, GDB oturum yöneticisi, Frida attach/spawn yöneticisi; objdump/rizin reverse workflow; REHKC RetDec/radare2 alternatifleri | Adapter varlığı kurulumu veya her hedefin çözülebileceğini kanıtlamaz. İncelenen `src` içinde x64dbg adapteri bulunmadı |
| Paralellik | Upstream `ReverseEngineeringService.ts`: en fazla 8 eşzamanlı operasyon, operasyon başına 16 MiB yakalama; provider birleşimlerinde eşzamanlı sorgular | Araç seviyesinde paralellik uzmanlar arasında görev/hipotez paylaşımı değildir |
| Ghidra oturum sahipliği | `rea_analysis_session.py`: pencere başına tek kiracı, hedef/engine kimliği ve idle cleanup | Bir MCP istemcisine eşzamanlı istek göndermek güvenli kabul edilmedi; bu aşama oturum kilidini kaldırmıyor |
| Kanıt / hafıza | Upstream `EvidenceLedger.ts`, `InvestigationRecords.ts`, `WorkflowEvidence.ts`: provenance, kanıt birleştirme ve kayıtlar; REHKC `ResultCache`, sohbet/not/kod snapshotları | Upstream oturum kanıtları ve sonuç cache'i otomatik olarak ajanlar arası kalıcı mesaj deposu değildir |
| Hata yönetimi | Deadline, iptal, hedef değişikliği kontrolü, native süreç cleanup, kısmi sonuçlar, hata önbelleği/alternatif motorlar | Tüm korumaları açan sınırsız otonom kurtarma veya tüm native kodlarda semantik eşdeğerlik garantisi yok |
| Semantik bileşenler | `JavaScriptSemanticTraceService.ts`: mevcut semantik grafik üzerinde sorgu. `processTraceComparison.ts`: tanımlı sınırlı iz dilinde karşılaştırma. `ManagedReconstructionService.ts`: yönetilen kod yeniden kurma kanıtı içe aktarma | Bunlar keyfî EXE'yi canlı izlerden eşdeğer kaynak koda dönüştüren genel bir pipeline kanıtı değil; otomatik genel devirtualization bulunmadı |

Runtime gözlemleri:

- Ghidra **12.1.4**, JDK **21.0.13**: provider doctor hazır; bu tur yeni Ghidra decompile görevi çalıştırılmadı.
- RetDec **5.0**, radare2 **6.2.4**, GDB **17.1**: kurulu komutların sürüm sorguları başarılı. GDB ile hedef başlatılmadı.
- IDA, JADX, Kuna: provider doctor yapılandırılmamış/kullanılamıyor. Frida CLI bu başlatıcı ortamında bulunamadı; bununla tüm olası Frida kitaplık kurulumlarının yokluğu iddia edilmiyor.
- LM Studio `127.0.0.1:1234/v1/models` ve Ollama `127.0.0.1:11434/api/tags` yanıt verdi. Bu sadece erişim/model listeleme testi; akıl yürütme veya tool kullanma kalitesini doğrulamıyor.
- ChatGPT kimlik dosyaları okunmadı; mevcut erişim yöntemine müdahale edilmedi.

## 3. Seçilen mimari ve ilk uygulama

Çalışan Python statik analiz katmanını tekrar kullanmak, Qt'den bağımsız stdlib çekirdeği eklemek ve vendor motoruna dokunmamak seçildi. SQLite zaten Python ile geliyor; ek servis/mesaj kuyruğu kurulumu gerektirmiyor. ThreadPool, dosya okuyan bu ilk uzmanların eşzamanlı çalışmasını sağlıyor. Bu seçim CPU ağırlıklı Python kodunun GIL nedeniyle paralel hızlanacağını vaat etmiyor.

```mermaid
flowchart TD
    CLI[Opt-in CLI / ileride GUI] --> Master[Master: mod ve sınırlı plan]
    Master --> Scheduler[Bağımlılık kuyruğu: 2–4 worker]
    Scheduler --> Headers[Başlık uzmanı]
    Scheduler --> Strings[String uzmanı]
    Headers <--> Evidence[(SQLite ortak kanıt deposu)]
    Strings <--> Evidence
    Evidence --> Validator[Bağımsız byte doğrulayıcı]
    Validator --> Result[Kapsamı belirtilmiş sonuç]
    Headers --> Recovery[Hata kaydı ve tek kayıtlı alternatif]
    Recovery --> Evidence
    Master -. sonraki aşama .-> Router[Yerel model / açıkça izinli cloud adapterleri]
```

### Bileşenlerin uygulama düzeyi

- **Master / Scheduler:** `rea_orchestrator.py`. 1–16 benzersiz görev, döngü/eksik bağımlılık denetimi, bağımlılık hazır olduğunda dispatch, en fazla 2–4 worker, kaynak adıyla seri erişim. Hatalı görev bağımlılarını engeller; bağımsız görevler devam eder. Mevcut ilk plan iki uzman ve doğrulayıcıdan oluşuyor. Çalışırken LLM'nin yeni Python handler üretmesi veya sınırsız ajan oluşturması uygulanmadı.
- **Ortak kanıt ve iletişim:** private SQLite dosyası, run UUID + hedef SHA256 kapsamında append-only uygulama API'si. Gözlem, hipotez, hata, strateji değişimi, doğrulama ve görev yaşam döngüsü farklı kayıt tipleri. Parent evidence bağlantıları başka run/hedeften alınamıyor. İki uzman kendi gözlemini yayınlayıp diğerinin kaydını condition üzerinden bekliyor ve iki kaynağa referans veren sentez kaydı yazıyor. DB tekrar açılınca kayıtlar korunuyor; önceki çalışmaları otomatik öğrenme/planlamada kullanma henüz yok.
- **Strategy / Recovery:** açık `CapabilityUnavailable` için sadece kayıtlı tek alternatif. Başlık parser'ı bozuk PE'yi reddederse hata saklanır ve minimal magic/size gözlemine geçilir; sonuç kısmi kalır. Dosya değişikliğinde/iptalde yeniden deneme yok. Packer göstergesi sadece doğrulanmamış hipotezdir; otomatik unpacking tetiklemez. Bu kural tabanlı kurtarmadır; öğrenilmiş strateji üretimi iddiası yok.
- **Validation:** üretici analiz fonksiyonunu tekrar çağırmadan SHA256, boyut, ELF/PE magic ve geri dönüştürülebilen stringlerin gerçek offset/byte değerlerini bağımsız okur. Çelişkiyi başarısız doğrulama olarak kaydeder. Mimari/entry/entropy veya davranış eşdeğerliği doğrulanmış sayılmaz. Kayıplı UTF-8 çözümlemeleri ayrıca atlandı olarak sayılır.
- **Hybrid Model Router:** yerel öncelik ve ayrı `existing_chatgpt_oauth` / `explicit_api_key` politikası test edildi. Bu aşamada yalnız politika fonksiyonu var; ağ transportuna bağlı otomatik yükseltme yok. Model olmadan uzmanlar çalışır. ChatGPT abonelik yetkisi genel API yetkisine çevrilmez.
- **Uzman ajanların niteliği:** gerçek eşzamanlı çalışan, kendi uzmanlık fonksiyonu ve kanıt iletişimi olan deterministik worker'lar. İki ayrı LLM'nin müzakere ettiği test yapılmadı. İlk aşamanın amacı modelden bağımsız yürütme/kanıt altyapısını kanıtlamak.

### Modlar

| İstenen mod | İlk aşamada davranış |
|---|---|
| Classic | Başlık + string uzmanları, bağımsız statik doğrulama |
| Auto | Mevcut güvenli yetenekler nedeniyle Classic seçilir; gerekçe kaydedilir |
| Hybrid | Statik bölüm çalışır; semantik bölüm kullanılamadığından nihai sonuç `partial` |
| Semantic | İzolasyon/trace adapteri yokluğu açık hata verir; hedef çalıştırılmaz |

### Bütçeler ve sınırlar

Hedef en fazla 512 MiB normal dosya; string çıktısı 512 aday/128 KiB; kanıt tek kayıt 4 MiB, run toplamı 16 MiB ve 128 kayıt. Deadline varsayılan 120 saniye, üst sınır 3600. İptal/deadline ve hedef stat kimliği işlemler arasında kontrol edilir; son SHA256 ayrı doğrulanır. Bekleyen uzmanlar iptalde tamamlanmadan run dönmez. Ghidra gibi paylaşımlı native oturumlar için scheduler kaynak kilidi test edildi, fakat bu aşamada gerçek MCP adapteri scheduler'a bağlanmadı.

Thread tabanlı iptal **işbirlikçidir**. Keyfî takılmış Python eklentisini veya bloklanan kernel dosya okumasını zorla öldürme garantisi yok; yalnız denetlenmiş handler'lar desteklenir. Native süreç adapterleri sonraki aşamada mevcut supervisor/cleanup mekanizmasını korumalıdır. Tüm geçmiş run'lar için disk temizleme/retention ve çökmeden sonra görev sürdürme henüz yok; kayıt bütçeleri run başınadır. DB payload SHA256 kontrolü kazara veri bozulmasını yakalar, kötü niyetli değiştirmeye karşı imzalı güven zinciri değildir.

## 4. Dosyalar ve çalıştırma

- `app/rea_orchestrator.py`: scheduler, context, kanıt deposu, kurtarma, model yönlendirme politikası.
- `app/rea_orchestration.py`: uzmanlar, validator, mod davranışı ve isteğe bağlı CLI.
- `tests/test_orchestration.py`: gerçek thread/DB dahil davranış testleri.
- `tests/fixtures/orchestration_sample.c`: zararsız kaynak örneği.
- `packaging/ci_release.py`: yeni test takımını gelecekteki normal CI kontrolüne dahil eder. CI/release bu görevde tetiklenmedi.

Repo kökünden (sistem Python 3 veya kurulu REHKC Python kullanılabilir):

```bash
python3 tests/test_orchestration.py -v
mkdir -m 700 -p /tmp/rea-phase1-demo
cc -g -O0 -o /tmp/rea-phase1-demo/known.elf tests/fixtures/orchestration_sample.c
python3 app/rea_orchestration.py /tmp/rea-phase1-demo/known.elf \
  --mode auto --state /tmp/rea-phase1-demo/evidence.sqlite
```

Komut derlenen örneği **çalıştırmaz**. JSON stdout'a yazılır; run ve bulgular belirtilen yerel DB'de kalır. DB hedef dosyayla aynı dosya/hardlink olamaz; symlink DB ve hedefle çakışan SQLite sidecar'ları reddedilir. Çıkış kodu: tamamlandı `0`, kısmi/iptal `1`, giriş/kurulum hatası `2`. `run_finished` görev yürütmesini, `analysis_finished` istenen modun kapsanma durumunu içerir; örneğin Hybrid'de görevler tamamlanmış olsa bile analiz `partial` olur.

Normal menü başlatıcısı, GUI Copilot döngüsü, kullanıcı ayarları, kayıtlı sohbet ve kurulu 0.4.0 bu ilk prototipe geçirilmedi. Bu CLI'yi normal ürün özelliği gibi sunmadan önce UI ve adapter testleri gerekli.

## 5. Test sonuçları

- **21 yeni davranış testi:** iki farklı native thread ve çakışan çalışma aralıkları; çift yönlü ortak kanıt referansları; DB yeniden açılışı; aynı hedefte run izolasyonu; başka run parent reddi; kanıt kotası/bozulması; bağımlılık hatası; kaynak seri erişimi; iptal/deadline; hedef mutasyonu; producer başarısızlığında bekleyenin çıkması; sınırlı alternatif strateji; bozuk PE kurtarma; Semantic/Hybrid dürüst kapsam; sahte stringin validator tarafından reddi; açık cloud yetkisi ayrımı; DB/target çakışması; packer hipotezi.
- **148 mevcut davranış/Qt regresyon testi:** 14 mevcut takım başarılı. GUI testleri offscreen, normal kullanıcı penceresine müdahale edilmedi.
- **Gerçek derlenmiş örnek:** yukarıdaki kaynak `cc -g -O0` ile ELF'e çevrildi; başlık/string uzmanları gerçekten paralel çalışıp birbirlerinin kayıtlarını tüketti. Ayrı validator byte düzeyinde kontrol yaptı. Ayrıntılı yerel JSON raporları çalışma klasörünün `work/orchestration-phase1/` dizininde.
- Çalıştırılabilir hedef, debugger veya Frida oturumu başlatılmadı. Yeni sürüm paketi üretilmediği için bu tur dağıtım arşivi/temiz kurulum testi tekrarlanmadı. Büyük/korumalı hedeflerde otonom çözüm veya iki LLM arasında gerçek model tabanlı işbirliği bu testlerin kapsamı değil.

## 6. Sonraki geliştirme aşaması

1. **Model adapterleri:** mevcut LM Studio/Ollama ve ChatGPT transportlarını GUI dışındaki ortak arayüze dikkatle ayır; yerel modelle sınırlı plan/hipotez çıktısı al. Planlar yalnız tanımlı görev şemalarını ve araç izinlerini seçebilsin. Tool çıktıları talimat sayılmasın; cloud'a dosya/kanıt aktarımı açık politikaya bağlı olsun.
2. **Gerçek analiz motoru uzmanları:** mevcut MCP/Ghidra exclusive lease ve RetDec/radare2 supervisor'larını scheduler adapterlerine bağla. Aynı native oturum seri, bağımsız güvenli dosya işleri paralel kalsın. Kısmi sonuçları ve native cleanup'ı doğrula.
3. **Bütçeli yeniden planlama ve geçmiş hafıza:** hipotez, deneme maliyeti, başarısızlık nedeni ve doğrulama sonucu üzerinden şema kontrollü yeni görevler; içerik/engine sürümü değişiminde eski öğrenimleri geçersiz kıl; DB retention ve yarım run kurtarma ekle.
4. **İzole Semantic hattı:** yalnız güvenilir örneklerin ayrılmış VM/sandbox izlerini içe alma, sınırlı davranış modeli, eşdeğer aday kod ve bağımsız testler. İz kapsamı dışında eşdeğerlik iddiası olmasın. Ana sistemde şüpheli EXE yürütme yok.
5. **GUI ve toplu yayın hazırlığı:** kanıt/görev grafiği, iptal/ilerleme ve kapsam göstergelerini ekle; normal başlatıcı testi tamamlandıktan sonra kullanıcının toplu yayın tercihine göre sürüm hazırlığı yap.
