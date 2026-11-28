# Faz 2 — gerçek yerel LLM karar döngüsü

2026-10-27. Faz 1 dalı `feat/local-orchestration-core` üzerinde geliştirilmiştir. Kurulu 0.4.0, GUI ayarları, ChatGPT OAuth deposu ve vendor REA motoru değiştirilmedi. GitHub'a gönderim, release veya dağıtım yapılmadı.

## Uygulanan değişiklikler

| Dosya | Sorumluluk |
|---|---|
| `app/rea_model_adapter.py` | Qt'den bağımsız ortak yerel model arayüzü; Ollama ve LM Studio transportları; şema doğrulama, yetenek probları, çağrı/input/output bütçeleri ve socket iptali |
| `app/rea_llm_orchestration.py` | Planning, Analysis ve Critic rolleri; model kararları ve kanıt referansları; bağımsız review görevleri; en fazla iki tur yeniden planlama |
| `app/rea_agent_tools.py` | İzinli statik görevleri mevcut Ghidra lease, radare2 ve RetDec adapterlerine bağlar |
| `app/rea_mcp.py` | Varsayılanı açık kalan `enable_cache` seçeneği. Yeni döngüde cache'e bağlı örtük motor fallback'ini kapatır; GUI'nin varsayılan davranışı aynı kalır |
| `tests/test_llm_orchestration.py` | 13 otomatik politika/adapter/iptal regresyon testi |
| `tests/llm_orchestration_live_probe.py` | Gerçek yerel model, bilinen C örneği, sembollü veya stripped ELF, kanıt zinciri ve yeniden planlama doğrulaması |
| `tests/orchestration_engines_live_probe.py` | Gerçek Ghidra/radare2/RetDec, sıcak lease ve süreç cleanup testi; kaynak ifadesiyle sınırlı bağımsız karşılaştırma |
| `packaging/ci_release.py` | Yeni otomatik test takımını gelecek CI çalışmalarına ekler; bu görevde yayın komutu çalıştırılmadı |

Faz 1 scheduler, SQLite deposu ve byte validator tekrar kullanıldı. Faz 2 bunları değiştirmek yerine ek bir opt-in CLI katmanı oluşturuyor.

## Gerçekte kullanılan modeller ve transportlar

| Sağlayıcı | Gerçek model | Transport | Gözlem |
|---|---|---|---|
| Ollama | `gemma4:12b` | `http://127.0.0.1:11434/api/chat` | JSON şema, native tool call ve sınırlı bağlam hatırlama başarılı. Gerçek planlayıcı/analist kararları alındı; uzun review denemelerinde timeout yaşandı. Tam başarılı kurtarma döngüsü bu transport için iddia edilmiyor |
| LM Studio | `gemma4-12b`, geçici instance `rea-phase2-gemma` | `http://127.0.0.1:1234/v1/chat/completions` | Üç yetenek probu başarılı. Üç uzman rolünü içeren 8 gerçek karar ve hata sonrası farklı stratejiye geçiş başarılı |

Rol/model eşlemesi sabit değil: aynı `LocalModelAdapter` aynı sunucu/modeli tüm rollere sağlar; kodda özel model ismi yoktur. LM Studio test instance'ı ayrı identifier ile geçici yüklendi. Var olan kullanıcı modelleri boşaltılmadı, kalıcı model/GUI ayarı değiştirilmedi. Test bitince bu özel LM Studio instance'ı boşaltıldı; Ollama test yüklemesi 5 dakikalık idle TTL kullanır.

Ollama `think:false`, LM Studio isteği `reasoning_effort:none` kullanır. LM Studio'nun varsayılan düşünme davranışı ilk denemelerde 1024 token bütçesini tüketip boş/kesik karar döndürdü. İstek düzeyindeki kontrol gerçek testte sıfır reasoning tokenı ve geçerli çıktı verdi; son başarılı döngü bu kontrolle yapıldı. Her modelin bu seçeneği desteklediği varsayılmaz: desteklenmeyen istek veya geçersiz/kesik JSON model hatasıdır ve araç çalıştırmaz.

Adapter, mevcut Copilot'un kullandığı [LM Studio Chat Completions endpoint ailesini](https://lmstudio.ai/docs/developer/openai-compat/chat-completions) kullanır; native API'nin ayrı [reasoning ayarları](https://lmstudio.ai/docs/developer/rest/chat) ile endpoint parametreleri birbirine karıştırılmaz. Buradaki Chat Completions reasoning davranışı ayrıca kurulu sunucuda gözlendi.

Yetenek sınırı: yapılandırılan bağlam 8192; kısa şema/tool örneği ve yaklaşık 4 KiB dolgu içinden marker hatırlama test edildi. İlan edilen 262144 token tavanı stres testinden geçirilmedi. Yetenek probunun geçmesi her karmaşık soruda doğru çıkarım veya geçerli plan garantisi değildir.

## Karar akışı

1. Faz 1 başlık/string uzmanları ve bağımsız byte validator çalışır.
2. Planning Agent hedefi ve gerçek kanıt özetlerini okur, JSON Schema kapsamındaki görevleri önerir.
3. Analysis Agent planı ve ortak kanıtları değerlendirip en fazla iki izinli işi seçer.
4. Scheduler bağımsız işleri paralel yürütür. Aynı Ghidra oturumu `ghidra` kaynak anahtarı ve mevcut exclusive lease ile seri kalır.
5. Analysis review ve Critic ayrı görevlerde paralel model çağrıları yapar; aynı kanıt deposuna referans verir. Model sunucusunun GPU üzerinde gerçekten iki isteği paralel hesaplayacağı garanti edilmez.
6. Sonuç yetersizse Planner gerçek hata/eleştiri kayıtları üzerinden ikinci planı üretir. Yeni plan için Analysis tekrar karar verir. En fazla dört yeni araç işi çalışabilir.
7. Son byte validator hedefi yeniden kontrol eder. Modelin “sufficient” kararı tek başına doğrulanmış fonksiyon davranışı sayılmaz.

Her model isteği için rol, girdi/kanıt özeti ve şema digest'i; her kabul edilen karar için model, transport, kullanım bilgisi, gerekçe, hipotezler ve parent evidence bağlantıları saklanır. Planlayıcı iptali de kalıcı `llm_run_aborted` kaydı üretir. Geçersiz yanıtların nedeni ve mevcutsa son yanıt/usage kaydedilir. Gizli reasoning metni kaydedilmez. Kanıt özetlerinde kesilme açıkça işaretlenir.

Hipotezler sürekli `unverified` kalır. Şemanın geçerli olması bir çıkarımı doğru yapmaz. Örneğin modelin başlangıçta yalnız fonksiyon adına dayanarak yaptığı yorumlar doğrulanmış gözlem kabul edilmedi.

## Gerçek hata → LLM kararı → farklı araç sonucu

Bilinen `tests/fixtures/orchestration_sample.c` önce derlendi, test kopyasından `strip --strip-all` ile semboller kaldırıldı. Hedef hiçbir zaman yürütülmedi. Girdide “önce transform adıyla Ghidra ve radare2 analizi dene” hedefi vardı; alternatif yöntemin adı modele verilmedi.

Son başarılı run: `5b8511c81c0c4785bf5c53e48a981cb8`.

- İlk plan ve Analysis kararı: `ghidra_decompile(transform)` + `radare_disassemble(transform)`.
- **Kanıt 21/23:** gerçek radare2 isim→adres çözümlemesi ve Ghidra prosedür araması başarısız. Ghidra mesajı: `Unknown Ghidra procedure name or address: transform`.
- Critic bu hatalara referans verdi, isimle erişimin başarısız olduğunu ve kanıtın yetersiz kaldığını belirtti.
- **Kanıt 37/39:** Planner ve Analysis, hata/eleştiri kanıtlarından hareketle `functions` envanterini seçti.
- **Kanıt 40:** gerçekten kabul edilip sıraya alınan farklı strateji kaydı.
- **Kanıt 43:** radare2/rabin2 gerçek çıktısı; `entry0` adresi `0x401020` bulundu. Bu envanter kısmidir ve `transform` kimliğini belirlemez. Upstream envanterde çözümlenmemiş import sentinel adresi de bulunabilir; bunu gerçek kod adresi kabul etmiyoruz.
- Parent evidence zinciriyle hata → plan → seçim → yeni sonuç ilişkisi ayrıca doğrulandı.
- **8 kabul edilmiş model kararı, son döngüde 0 model hatası.** Toplam raporlanan kullanım 10990 token. Review görevleri farklı native threadlerde yaklaşık 8,35 saniye çakıştı.
- Son Critic değerlendirmesi **insufficient**, `goal_verified=false`. İki tur bütçesinde sembolsüz `transform` tamamen kurtarılmadı. Başarı, kanıta dayalı farklı strateji ve yeni kanıt edinimidir; tam fonksiyon kurtarma iddiası değildir.

Bu akışta `Task.alternative` veya eski cache'e bağlı motor fallback'i çalıştırılmadı. Ayrıca başlangıçta zaten yapılmış headers/strings işleri yeni strateji sayılmıyor; tekrar engelleme kümesine dahil. Önceki denemede model bunları önermişti; bu tekrar boşluğu giderildikten sonra yukarıdaki `functions` geçişi tekrar gerçek modelle doğrulandı.

## Gerçek motor ve bağımsız doğrulama sonuçları

Ayrı sembollü, bilinen C örneğinde:

- **Ghidra 12.1.4:** gerçek `transform` decompile başarılı; `return value * 3 + 7;`.
- **RetDec 5.0:** seçili fonksiyon decompile başarılı; `return 3 * value + 7;`.
- **radare2 6.2.4:** gerçek seçili fonksiyon assembly başarılı.
- İkinci Ghidra çağrısı aynı native PID ve sıcak lease kullandı; sonuç cache'i kapalıydı.
- Ghidra ve RetDec return ifadeleri, `eval/exec` kullanmayan sınırlı AST yorumlayıcısıyla bilinen C'deki `(katsayı=3, sabit=7)` ifadesine normalize edildi. Bağımsız objdump çıktısı da kaydedildi. Bu, sınırlı kaynak-ifade karşılaştırmasıdır; tüm machine-code davranışları veya signed overflow için eşdeğerlik ispatı değildir.
- Native test süreçleri kapandı; hedef SHA256 değişmedi.

## Bütçeler ve güven sınırı

- Yalnız literal loopback HTTP adresleri; redirect takibi, credential discovery ve bulut transportu yok. Mevcut ChatGPT OAuth kodu/deposu değişmedi. OAuth genel API anahtarı gibi kullanılmıyor. Bu aşamada yeni döngüden açık izinle bile cloud'a geçiş henüz bağlı değil; desteklenmeyen provider reddedilir.
- İzinli işler: headers, strings, functions, ghidra_decompile, radare_disassemble, radare_decompile, retdec_decompile.
- Model shell/Python/komut satırı üretip çalıştıramaz. Parametre yalnız şemadaki prosedür adı/adresidir; shell metakarakterleri reddedilir. Hedef/provider/path model tarafından değiştirilemez.
- JSON Schema + istemci tarafında aynı kontrollü altkümenin doğrulaması. Fazladan alan, yanlış tip, sahte kanıt ID'si, kesilmiş yanıt ve boş native prosedür reddedilir. Model yalnız gönderilen kanıtlara atıf yapabilir; bu semantik doğruluk garantisi değildir.
- Varsayılan adapter en fazla 12 model isteği, istek başına en fazla 1024 output token; giriş için bağlamdan output/framing rezervi çıkarılan muhafazakâr byte sınırı. Faz 2 en fazla iki plan turu, dört yeni native araç işi, scheduler'da iki eşzamanlı worker kullanır.
- Model isteği en fazla 120 saniye ve kalan run süresiyle sınırlı. İptal/deadline socket'i keser. Native işlemler mevcut timeout/resource guard/cleanup yöntemlerini kullanır.
- Faz 1'in hedef değişikliği kontrolleri ve SQLite kayıt bütçeleri korunur. Bilinmeyen executable yürütme, debugger/Frida attach veya unpacking eklenmedi.
- Model başarısızsa doğrulanmış deterministik statik sonuçlar tutulur; hedefin tamamen çözüldüğü söylenmez. Başarılı LLM döngüsünde de rapor şimdilik `partial` kalır; otomatik semantik başarı ilan edilmez.

## Testler ve tekrar çalıştırma

**169 önceki test + 13 yeni test = 182 otomatik test başarılı.** Bunlar arayüz/regresyon/politika testleridir. Gerçek inference ve motor testleri ayrıca çalıştırıldı; mock testleri gerçek LLM başarısı olarak sunulmuyor.

Yeni testler: şema/tip/parametre kısıtları, cloud/uzak adres reddi, prompt/çağrı bütçesi, sahte referans reddi, model kesintisinde deterministik devam, tekrar engelleme, canlı HTTP yanıtını iptal etme ve örtük native fallback'in kapalı kalması.

Repo kökünden, kurulu runtime'ın Python'u ile (çalışan kurulum yalnız okunur):

```bash
~/.local/share/rehkc/current/runtime/python/bin/python3 tests/test_llm_orchestration.py -v

~/.local/share/rehkc/current/runtime/python/bin/python3 tests/orchestration_engines_live_probe.py \
  --package ~/.local/share/rehkc/current --work /tmp/rea-phase2-engines-new

# Model sunucusunda kullanıcı tarafından seçilmiş/yüklenmiş gerçek model ID'sini verin.
~/.local/share/rehkc/current/runtime/python/bin/python3 tests/llm_orchestration_live_probe.py \
  --package ~/.local/share/rehkc/current --work /tmp/rea-phase2-llm-new \
  --provider lmstudio --base http://127.0.0.1:1234 --model MODEL_ID --stripped
```

Live probe var olan çalışma dizinini reddeder; kendisi bilinen kaynağı derler. Model çıktısı deterministik başarı garantisi değildir; gerekli gerçek rol/kanıt/geçiş koşulları sağlanmazsa test assertion ile başarısız olur ve rapor korunur. Normal GUI başlatıcısına yeni akış henüz bağlanmadı.

Bu oturumun yerel kanıtları repo yanındaki `work/orchestration-phase2/` altında:

- `verified-replanning.json`, `stripped-verified/report.json`: gerçek karar ve nedensel referans zinciri.
- `engines-final/report.json`, `engines-final/objdump.txt`: motor ve bağımsız ifade karşılaştırması.
- `lmstudio-capabilities-final.json`, `ollama-capabilities-final.json`: gerçek yetenek probları.
- `regression.json`, `test-*.log`: otomatik test sonuçları.
- Önceki başarısız denemeler de ayrı klasör/raporlarda saklandı; son başarıyla karıştırılmadı.

## Kalan eksikler ve Faz 3

1. **Kanıt seçimi ve parametre temellendirme:** özetler sınırlı; kritik çıktılar kesilebilir. Gözlenmiş/mapped fonksiyon adreslerini yapılandırılmış seçicilere dönüştürmek, sentinel import adreslerini ayırmak ve model önerisini bu seçicilerle doğrulamak gerekli.
2. **Daha güçlü doğrulama:** Critic ayrı bir rol, aynı model ailesini kullanıyor; model hataları ilişkili olabilir. Byte kontrolü ve bilinen kaynak karşılaştırmasının ötesinde bağımsız disassembly/CFG ve test-oracle katmanı gerekli.
3. **Uyarlanan ama sınırlı planlama:** iki turdan sonra durmuş kalan görevi kalıcı saklama, güvenilir previous-run hafızası, engine sürümüne göre invalidation ve maliyet tabanlı yeniden planlama. Şu an öğrenilmiş/sınırsız kendi stratejisini geliştiren bir sistem değil.
4. **Model dayanıklılığı:** yetenek probu basit görevleri doğrular. Ollama CPU gecikmesi, sınırlı çıktı/token bütçesi ve sunucu kuyruğu üretimde yönetilmeli; düşünme kontrolü backend/model bazında müzakere edilmeli. Otomatik model değiştirme ve cloud'a güvenli veri aktarımı henüz yok.
5. **İzole Semantic ve GUI:** izinli VM/sandbox trace adapteri, davranış karşılaştırması, sonra GUI görev/kanıt görünümü. Ana sistemde şüpheli EXE yürütme hâlâ kapsam dışı. Kullanıcının tercihi doğrultusunda birkaç geliştirme tamamlanınca toplu yayın hazırlanabilir.
