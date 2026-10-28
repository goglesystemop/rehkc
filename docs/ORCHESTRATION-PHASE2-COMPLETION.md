# Faz 2 tamamlama — OAuth, Ollama bekleme ve bağlam sınırları

Rapor tarihi: 2026-10-28. Dal: `feat/local-orchestration-core`. Bu belge, ilk Faz 2 raporundaki bulut bağlantısı ve Ollama/bağlam eksiklerinin sonraki çalışmasını kaydeder. GitHub yayını veya kurulu 0.4.0 güncellemesi yapılmadı.

## Değişiklikler

- `app/rea_cloud_adapter.py`: mevcut `ChatGPTStore` ve `ResponsesTransport` üzerinden ChatGPT-plan model adapteri; yerel öncelikli yönlendirme; hedef SHA256'sına bağlı bulut aktarım izni.
- `app/rea_model_adapter.py`: aynı Ollama origin'i için tek çıkarım sırası, iptal edilebilir kuyruk, ayrı kuyruk/çıkarım süresi, CPU için 360 saniyelik sınırlı çıkarım bütçesi. Bağlantı beklenmedik kapanırsa ilk toplam çıkarım süresinden ve çağrı kotasından ücretlenen tek yeniden deneme. Timeout, HTTP hatası ve iptal otomatik tekrar başlatmaz.
- `app/rea_llm_orchestration.py`: isteğin süre sınırını adapterden alır; kuyruk süresi, server timing, yönlendirme ve aktarım digest'i karara eklenir. CLI'da açık bulut izinleri ve 1800 saniyelik toplam varsayılan bütçe.
- `app/rea_chatgpt.py`: tamamlanmış Responses olayından usage okumak için isteğe bağlı hook; mevcut GUI davranışı değişmez.
- `tests/test_model_completion.py`: 13 politika, iptal, kuyruk, gerçek HTTP bağlantı kopması ve bağlam sınırı testi.
- `tests/model_context_live_probe.py`: rastgele başlangıç/orta/son işaretleriyle gerçek sunucu bağlam deneyi. Beklenen cevap şema enum'una verilmez.
- `tests/ollama_queue_live_probe.py`: gerçek geçmiş review girdilerinin eşzamanlı yeniden sınanması; mock model yanıtı yok.
- `tests/llm_orchestration_live_probe.py`: toplam test süresi CLI'dan seçilebilir.
- `packaging/ci_release.py`: yeni otomatik test takımını gelecekteki normal CI'a ekler. Yayın çalıştırılmadı.

## OAuth ile gerçek bulut bağlantısı

Yeni adapter, uygulamanın mevcut OAuth deposundan token alıp mevcut Responses transportunu çağırır. Codex kimlik dosyası, ortam API anahtarı veya ChatGPT backend endpoint'i kullanılmaz. API anahtarı yolu eklenmedi. Bu ayrım [OpenAI Sign in with ChatGPT sözleşmesiyle](https://developers.openai.com/siwc/token-sharing-open-source/models-and-inference) uyumludur.

Gerçek testte `gpt-6.1-sol`, yerel test endpoint'inin bağlantı reddinden sonra **planner ve critic kararlarını** tamamladı. Kanıt: repo yanındaki `../orchestration-phase2-completion/cloud-live.json`. Bunlar gerçek Responses çağrılarıdır; native analiz işinin bulutta yürütüldüğü iddia edilmez.

İzinler:

- Varsayılan yerel çalışmadır. Cloud adapteri oluşturulmazsa bulut isteği yoktur.
- `--allow-cloud --cloud-model MODEL` yalnız seçili dosyanın digest'i kapsamında hedef metni, roller ve kanıt kimliklerini gönderir. Kanıt içeriği varsayılan olarak withheld olur.
- `--cloud-excerpts` ayrıca sınırlı araç/kod alıntılarını göndermeye izin verir. Bu alıntılar yerel dosya yolları içerebilir; otomatik kusursuz redaksiyon iddiası yoktur.
- İptal, değişmiş hedef ve eşleşmeyen digest buluta geçişi engeller. Geçerli yerel yanıt varken cloud çağrılmaz. Model/transport hatalarında deterministik bulgular korunur.
- Mevcut OAuth SSE protokolünde sunucu `max_output_tokens` parametresi kullanılmıyor. İstek sayısı, süre, istemci giriş boyutu, SSE/argüman boyutu ve tek karar şartı sınırlıdır. Yerel modellerdeki 1024 token üretim sınırını cloud için varmış gibi sunmuyoruz; kullanım gerçek Responses usage alanından kaydedilir.

İsteğe bağlı kullanım (repo kökünden, kullanıcı tarafından seçilmiş hedef/ayarlarla):

```bash
~/.local/share/rehkc/current/runtime/python/bin/python3 app/rea_llm_orchestration.py TARGET \
  --state /tmp/rea-new-evidence.sqlite --engine ~/.local/share/rehkc/current/app/rea-engine \
  --goal "Seçili fonksiyonu statik olarak incele" \
  --provider ollama --base http://127.0.0.1:11434 --model LOCAL_MODEL \
  --allow-cloud --cloud-model CHATGPT_PLAN_MODEL
```

## Ollama: doğrulanan nedenler ve düzeltme

Eski 120 saniyelik limit, gerçek CPU çıkarımı için çok dardı: önceki planner yanıtında 19,8 saniye yükleme, 37,8 saniye prompt işleme ve 61,4 saniye üretim ölçüldü; toplam yaklaşık 119 saniyeydi. Aynı sunucuya birden fazla review isteği göndermek de server kuyruğunu bu limite dahil ediyordu. İstekleri istemci tarafında sıraya almak ve iki süreyi ayrı ölçmek bu çakışmayı giderir.

Önceki tam Ollama döngüsünde 8 karardan 7'si kabul edildi; son critic bağlantısı kapanmıştı. Bağlantının neden kapandığı kayıttan kesin belirlenemiyor. Bunu yalnız timeout olarak etiketlemiyoruz. Yeni kodda bu tür kayıp üretim yanıtına en fazla bir, bütçeli tekrar var. İlk HTTP yanıtını gerçekten kapatan test sunucusunda bu dal doğrulandı; hiçbir native araç bu tekrar sırasında çalıştırılmaz.

Kalan gerçek review çifti tekrar çalıştırıldı:

| Rol | Kuyruk | Çıkarım | Sonuç |
|---|---:|---:|---|
| Critic | 0 sn | 112,059 sn | Geçerli karar ve kanıt referansları |
| Analysis review | 112,059 sn | 47,319 sn | Geçerli karar ve kanıt referansları |

**2/2 gerçek istek tamamlandı.** Kaynak: `ollama-review-replay.json`. Bu, önceki başarısız review çiftinin sınamasıdır; baştan yeni sekiz kararlı döngü çalıştırıldığı iddia edilmez.

Test devam ederken ana 11434 servisi kapalıydı. Bu nedenle mevcut model blob'larını salt okunur kullanan, manifestleri çalışma klasörüne kopyalanmış ayrı `127.0.0.1:11435` test sunucusu açıldı. Sistem servisi ve kullanıcının Ollama/REHKC ayarları değiştirilmedi. Testte kullanılan mevcut `gemma4:12b` digest'i raporda saklanır; daha eski rapordaki aynı isimli model digest'inden farklıdır. İsim eşitliği aynı ağırlıkların kullanıldığı anlamına gelmez.

Kuyruk kilidi aynı süreçte aynı origin'in adapterleri arasında paylaşılır; ayrı uygulama süreçlerinin veya başka istemcilerin Ollama sunucusuna verdiği yükü küresel olarak kontrol etmez. Ulaşılamayan sunucu, sürekli bağlantı kopması veya global bütçe aşımı hâlâ açık hata/kısmi sonuç üretir. Sınırsız bekleme eklenmedi.

## Bağlam sınırları

İki farklı sınır ayrı raporlanır:

1. Sunucunun gerçek token penceresi ve hatırlama davranışı.
2. Uygulamanın daha muhafazakâr giriş byte bütçesi. Bu bütçe, seçili context değerinden output ve framing rezervini çıkarır; tam tokenizer ölçümü veya pencerenin tamamını kullanma iddiası değildir.

LM Studio'da 16384 context ile gerçek ölçüm:

| Giriş tokenı | Başlangıç/orta/son hatırlama | Davranış |
|---:|---|---|
| 2128 | 3/3 doğru | Kabul |
| 8268 | 3/3 doğru | Kabul |
| 15877 | 3/3 doğru | Kabul |
| 17079 | Yanıt üretilmedi | HTTP 400: context 16384 aşıldı |

Kaynak: `lm-context.json`. Rastgele işaretlerin cevapları sunucu şemasına verilmedi. 4096/8192/16384 uygulama profillerinde sınırın tam üstündeki girişlerin ağ isteği yapılmadan reddedildiği de test edildi.

Ollama'nın 4096 token profilinde gerçek ölçüm:

| Gönderilen giriş | İşlenen token | Hatırlama | Davranış |
|---|---:|---|---|
| 3800 dolgu kelimesi + işaretler | 3874 | 3/3 doğru | 185,82 saniyede tamamlandı |
| 4400 dolgu kelimesi + işaretler | 2051 | 1/3 doğru | HTTP 200; başlangıç ve orta kayboldu |

İkinci istekte sunucu logu asıl prompt'u **4480 token** olarak sayıp 2051'e kırptığını gösteriyor (`truncating input prompt`). Yalnız HTTP 200 veya geçerli JSON görmek bağlamın korunmasını kanıtlamıyor. REHKC'nin uygulama giriş koruması bu büyüklükte bir isteği önceden reddeder; ayrı diagnostics testi bu korumayı bilerek atlayıp sunucunun davranışını gözledi. Kaynak: `ollama-context.json` ve `ollama-server.log`.

Geçici 11435 test sunucusu test sonunda yalnız ona ait port/komut/model dizini doğrulanarak kapatıldı; portun artık dinlemediği kontrol edildi.

Modelin ilan ettiği 262144 tokenlık teorik azami pencere bütünüyle test edilmedi. REHKC'nin bu deneysel adapteri en fazla 16384 context yapılandırmasına izin verir; daha büyük pencereyi destekliyormuş gibi sunmaz. Cloud modelinin azami penceresi de bu yerel testlerden çıkarılmaz.

## Testler ve kalan sınırlar

182 önceki otomatik test ve 13 yeni test: **195 test**, tamamı başarılı. Gerçek OAuth, Ollama review ve LM Studio/Ollama bağlam ölçümleri ayrıca yapılır; otomatik politika testleri gerçek inference sonucu yerine sayılmaz.

İlk Faz 2'nin kalan genel sınırları devam eder: güçlü bağımsız fonksiyon eşdeğerliği, cross-process model kuyruğu, izole Semantic trace hattı ve normal GUI'ye bağlantı sonraki aşamalardır. Bu görev kurulu 0.4.0'ı yeni akışa taşımıyor. Kararların şemaya uyması semantik olarak doğru oldukları anlamına gelmez.

Yerel kanıt dizini: repo yanındaki `../orchestration-phase2-completion/`. OAuth tokenları bu rapor dizinine yazılmaz.

Son doğrulama özeti: `completion-summary.json`; `installed_release=0.4.0`, geçici sunucu kapalı, iki gerçek review tamamlandı, giriş korumaları geçti.
