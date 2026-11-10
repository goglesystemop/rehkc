# Üç motorlu referans analizi

Geliştirme REHKC arayüzündeki **Analiz → Referans analizi…** menüsüyle hedef ve Worker seçimi, ilerleme, kanıt inceleme ve aynı görevden devam kullanılabilir. [Arayüz kullanımı ve doğrulaması](REFERENCE-UI.md)

Referans akışı, kaynağı bilinen bir Win64 PE üzerinde Ghidra ile export ve komutları inceler, Frida ile işlevin girdi ve dönüşlerini gözler, x64dbg ile yürütülen komutları doğrular. İki dinamik gözlem ayrı sahipli süreçlerde yapılır. Korelasyon aynı hedef SHA256’sına ve RVA’ya bağlanır. Rapor, kapsamı ve gözlemlere ait kanıt kimliklerini birlikte verir. [Referans giriş noktası](../app/rea_reference_analysis.py)

## Onaylı örnekler

Hedef ve Lab Worker profili aşağıdaki iki PE’den biri için aynı SHA256 ile eşleşmelidir. PE kaynakları ve derleme seçenekleri depodadır. [Fixture derleyicisi](../tests/build_windows_frida_fixture.py)

| Örnek | Sabit PE SHA256 | Bağımsız kaynak beklentisi |
| --- | --- | --- |
| W5-A v3 dallanma | `63fd8f2dffbc3e4f6aec633cb78ac92b3ad76caed845c60ab9deeaf855b663b9` | `rea_fixture_eval` iki dalı kapsar. `(1, 4) → -1`, `(7, 3) → 24`. [Assembly kaynağı](../tests/fixtures/windows_debug_branch.s) |
| W5-B v4 davranış | `b70fb917a54fdc1e39b12e8ec11d312b5527d312720900e6abda80ecccd69ffe` | İç içe çağrılar, hücreye yazma ve okuma, 64 yinelemeli döngü. `(1, 4) → -1`, `(7, 3) → 24`, `(11, 2) → 35`. [Assembly kaynağı](../tests/fixtures/windows_debug_advanced.s) |

## Çalıştırma ve devam

Depo kökünden çalıştırın. `client.json`, seçili hedef için operatör tarafından hazırlanmış özel Worker profilidir. Her örnek için o hedefe kayıtlı profili kullanın. `--engine` için Ghidra'yı çağıran mevcut REA motor başlatıcısının yolunu verin. Durum dosyasını yalnız operatörün erişebildiği bir dizinde tutun.

```bash
python3 -B app/rea_reference_analysis.py "$TARGET" \
  --engine "$REA_ENGINE" --lab-config "$LAB_CLIENT" --state "$STATE_DB"
```

Devam için ilk koşunun `run_id` değerini, aynı hedefi, Ghidra yapılandırmasını, Worker profilini ve SQLite dosyasını kullanın. İsteğe bağlı `--timeout` ile çalışma penceresini belirleyebilirsiniz.

```bash
python3 -B app/rea_reference_analysis.py "$TARGET" \
  --engine "$REA_ENGINE" --lab-config "$LAB_CLIENT" --state "$STATE_DB" \
  --resume "$RUN_ID"
```

Raporun `status` alanı analizin kapsamını, `durable_state` alanı görevin yaşam döngüsünü gösterir. `verified` yalnız raporda belirtilen örneğin gözlenen kapsamını doğrular. Üç motorun kanıtları, iki native işlem receipt’i ve kasıtlı yanlış iddiayı reddeden negatif kontrol bu sonucun koşullarıdır. `conflict` motorların bulgularında uyuşmazlık olduğunu, `partial` eksik gözlem veya doğrulama kaldığını, `paused` ise güvenli devam için giderilmesi gereken bir durum bulunduğunu bildirir. `scope.cases`, `evidence_refs`, `conflicts`, `reasons` ve `failures` alanları sonucu incelemek için kullanılır. CLI `verified` için `0`, diğer rapor durumları için `2` döndürür. Girdi veya yapılandırma hataları ayrıca komut hatası olarak çıkabilir.

## İşlem ve kanıt sahipliği

Referans CLI mevcut `RunCoordinator` ve `OperationRegistry` ile çalışır. Ghidra gözlemi kayda geçtikten sonra Frida ve x64dbg adımları aynı kalıcı görev akışında yürür. `TaskStore` yerel görev kimliğini, denemeleri ve checkpoint’i tutar. Windows Worker, native işlemin durumunu ve receipt’ini `LabStore` içinde saklar. `LabTools` hedefi, Worker’ı, işlem kimliğini ve sonuç hash’ini doğrulayarak receipt ve gözlemleri `EvidenceStore` içine bağlar. Tamamlanan adımlar ve rapor aynı RUN_ID üzerinden kayıtlarından okunur. Belirsiz native sonuçta mevcut uzlaştırma kuralları uygulanır. [Koordinatör](../app/rea_run_coordinator.py) · [Receipt aktarımı](../app/rea_lab_client.py)

Bu akışta Ghidra, Frida ve x64dbg işlemlerinin sırası ve sonuç denetimi kodla belirlenir. Rapor `model_required=false` alanını taşır. Mevcut ajan CLI’si kendi ayrı RUN_ID’siyle model destekli analiz yapabilir.

## İsteğe bağlı canlı kabul

Kabul sürücüsü operatörün ayırdığı SCM test profiliyle çalışır. `--profile` için seçili PE’ye ait özel client dosyası, `--python` için kesinti gözlemcisini çalıştırabilen onaylı Windows Python yolu ve `--work` için henüz oluşturulmamış bir çıktı dizini gerekir. Sürücü, canlı native breakpoint veya read/write olayı sırasında test Control’ünü ve kendi Linux istemcisini keser. Aynı Executor’dan kalan x64dbg receipt’ini resume sırasında içe aktarır. Kesintiden önce tamamlanan Ghidra ve Frida receipt’lerini, native dispatch sayaçlarını ve tamamlanmış RUN_ID’nin iki tekrarındaki SQLite durumunu karşılaştırır. Koşum çıktısı `proof.json` ve alt dizinlerde tutulur. [Canlı kabul sürücüsü](../tests/reference_analysis_live.py)

```bash
python3 -B tests/reference_analysis_live.py \
  --profile "$LAB_CLIENT" --target "$TARGET" --engine "$REA_ENGINE" \
  --python "$WINDOWS_OPERATOR_PYTHON" --work "$NEW_PROOF_DIRECTORY"
```

Sürücü varsayılan olarak önce kesintisiz bir referans koşusu açar. `--skip-fresh`, kesinti ve devam kabulüne doğrudan geçer. Her PE için kendi profili ve ayrı çıktı dizini kullanılır.

## Yerel modeller ve buluta geçiş

Mevcut ajan CLI’sinde yerel model adı yapılandırmadır. `LocalModelAdapter`, LM Studio ve Ollama üzerinde uygun yapılandırılmış yanıt üretebilen modeli aynı arayüzle kullanır. Model ve transport kimliği kalıcı görevin yapılandırmasına yazılır. Model karşılaştırmaları ayrı RUN_ID’lerle yapılabilir. Aynı RUN_ID’nin devamı sabit yapılandırmayı kullanır. [Yerel adapter](../app/rea_model_adapter.py) · [Kalıcı yapılandırma](../app/rea_durable_analysis.py)

Genel ajan CLI’sinin isteğe bağlı bulut yolu, bağlı ChatGPT hesabının OAuth oturumuyla şemaya uyan tek karar alabilir. Mevcut geçiş koşulu yerel çağrı hatasıdır. Başarıyla dönen ancak kanıtı yetersiz bir karar için kaliteye dayalı geçiş yol haritasındadır. Debug ve hybrid fixture modları yerel inference ile sınırlı. Tarihsel canlı OAuth doğrulaması genel ajan akışına aittir. [Cloud adapter](../app/rea_cloud_adapter.py) · [Ajan CLI seçenekleri](../app/rea_llm_orchestration.py) · [Önceki OAuth doğrulaması](ORCHESTRATION-PHASE2-COMPLETION.md)

Kaliteye dayalı geçişi bütçesi belirlenmiş tek bir bulut incelemesiyle sınırlandırabiliriz. Bağımsız denetim eksik veya çelişkili kanıt saptadığında ve işe yarayan yerel seçenekler tükendiğinde bu inceleme devreye girebilir. Görev için yetkilendirilmiş hesap ve model, hedef SHA256’sı, paylaşılabilecek alanlar ve bütçe sabitlenir. Bulut adapteri yalnız bu alanları ve gerekli kanıt referanslarını iletir. Yapılandırılmış yanıt, hipotez veya izinli eylem önerisi olarak kaydedilir. Çalıştırma kararı yine yerel kayıt ve yetki denetiminden geçer. Fixture yolları için bulut aktarım şemasına karar kısıtlarının da eklenmesi gerekir. [Model seçimi yol haritası](ROADMAP.md)

## Canlı kabul sonuçları

10 Kasım 2026'da Ghidra 12.1.4, Frida 17.5.1 ve x64dbg headless 2026.04.20 ile iki ayrı PE canlı çalıştırıldı. Her örnek için kesintisiz koşu ve kesinti sonrası devam `verified` sonucuna ulaştı. Yanlış hipoteze ait ayrı sentetik negatif kontrol iki örnekte de `conflict` verdi. [Kanıt manifesti](REFERENCE-ANALYSIS-EVIDENCE.json)

| Örnek | Kesintisiz RUN_ID | Kesilip sürdürülen RUN_ID | Canlı gözlem |
| --- | --- | --- | --- |
| Dallanma | `6aa4a9705ba943f98253832687089e19` | `8daf16bcc75741e8bf97b47682b1f986` | İki girdi, iki ayrı branch yönü ve sonuçlar `-1`, `24`. |
| Davranış | `99faff1b15f046eb9616b5d84c296b9c` | `9a031328636e49b7958908ca24dde2f2` | Üç girdi ve sonuçlar `-1`, `24`, `35`. 272 instruction, üç doğrulanmış stack frame ve birer write/readwrite hit. |

Dal koşusunda Windows test Control’ü gerçek INT3 breakpoint’inde kesildi. Davranış koşusunda kesinti gerçek read/write watchpoint’ine bağlandı. İki deneyde de test sürücüsü yerel CLI sürecini receipt içe aktarılmadan önce SIGKILL ile sonlandırdı. Ghidra ve Frida’nın önceki kayıtları korundu. Resume aynı RUN_ID, OPERATION_ID ve Executor oturumundan x64dbg receipt’ini aldı.

Tamamlanan her RUN_ID iki kez daha açıldı. Her örnekte Ghidra denemesi, Frida attach ve x64dbg başlatma sayısı bir olarak kaldı. İki native dispatch toplamı, iki import, 15 kanıt, dört görev, dört deneme ve iki checkpoint’in içerik hash’leri değişmedi. Sürdürülen her koşuda Ghidra **#2**, Frida **#5**, x64dbg **#9**, korelasyon **#12** ve negatif kontrol **#13** olarak kayıtlı. Frida/x64dbg native receipt’leri **#4/#8**, referans raporu **#15**. Bu deney Control ve yerel istemci kaybını kapsar. Executor aynı native işi bitirdi.

İlk dal koşusu `554c1095845342d99bf11b1a2f88ee04` x64dbg’de breakpoint veya stack uyuşmazlığıyla durdu. Native journal bir dispatch, iki doğrulanmış sahipli süreç çıkışı ve receipt’siz `unknown` kaydetti. Dal adapter’ında stdin sonrasındaki fazladan `run` kaldırıldı ve breakpoint sonrası ölçüm sahipli ilk thread’e bağlandı. Düzeltilmiş dal koşuları ayrı Worker profilinde yapıldı. İlk belirsiz kayıt korundu. Davranış koşusu dal düzeltmesinden önce tamamlandı ve farklı Windows/controller kod kimlikleri manifestte ayrı tutuldu. Her resume kendi koşusunun sabit kaynak kimliğiyle yapıldı.

Son kaynakla **686/686 Linux testi** geçti. Sekiz yeni taşınabilir regresyon gerçek SQLite ve sentetik motor verisiyle profil seçimi, yanlış Worker reddi, kesinti sonrası içe aktarma, aynı sonucun tekrarsız okunması, kayıp rapor kanıtı ve `partial`/`conflict` ayrımını sınadı. Canlı koşularda model çağrısı ve token tüketimi sıfırdı. Ölçülen kapsam tablodaki iki onaylı PE ve gözlenen girdilerle sınırlı.

Bu görev için kurulan üç test servis çifti kaldırıldı. Altı SCM kaydının yokluğu ve kalıcı REA/SSH servislerinin durumu sorguyla doğrulandı. SQLite veritabanları ve ham kanıtlar `../orchestration-reference-analysis/` altında saklandı.
