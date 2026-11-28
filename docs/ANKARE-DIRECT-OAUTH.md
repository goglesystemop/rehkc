# AnkaRe — doğrudan ChatGPT OAuth / Responses

2026-11-19, `feat/local-orchestration-core`, HEAD `4a328ed`.
Mevcut değiştirilmiş çalışma ağacı üzerinde çalışıldı. Commit/push yapılmadı.
Kanıt kökü reponun kardeşi `work/ankare-direct-oauth-20261119/`.
Makine okunur indeks: `ANKARE-DIRECT-OAUTH-EVIDENCE.json`.

## Kabul kararı

**Kısmi / canlı karar kabulü blocked.** Mevcut AnkaRe OAuth grant'ının
scope'ları uygun bulundu, süresi dolmuş access token mevcut kilitli refresh
yoluyla yenilendi. Seçili hesabın gerçek `GET /v1/models` cevabı 10 görünür
model bildirdi. Bu, bu modellerin hepsinde inference veya Thinking desteği
doğrulandığı anlamına gelmez.

Kullanıcının izin verdiği **tek** gerçek `POST /v1/responses` gerçekleştirildi.
HTTP 200 SSE akışı `error / invalid_function_parameters` döndürdü;
`response.completed`, geçerli karar, gerçek response ID veya usage alınmadı.
Bu nedenle istenen `gpt-6.1-sol` için bile başarılı generation iddiası yoktur.
HTTP request ID header'ı da gelmedi (`null`); kimlik uydurulmadı.
Bir daha inference gönderilmedi. Bu akış model turnuvası değildir.

## Uygulanan değişiklikler

- `app/rea_chatgpt.py`: public account/client/issuer/resource/host/subject-hash
  binding; seçili hesaba pin'li token ve katalog sorgusu. UI aktif hesabı
  değişse de pinned account kullanılır; kayıt kimliği değişirse durur.
  Yeni karar modu mevcut ResponsesTransport üzerinde çalışır. Dispatch öncesi
  bağlantı hatası, dispatch sonrası bilinmeyen sonuç ve açık provider reddi
  farklı tiplerdir. Gerçek terminal olay, response ID, HTTP request ID ve
  model metadata olayları gözlemlenebilir. Eski GUI transport yoluna yeni
  karar modunun davranışı zorla uygulanmadı.
- `app/rea_cloud_adapter.py`: `account_id=None` artık istek sırasında aktif
  hesap seçmez; adapter kurulurken binding dondurulur. Gerçek seçili hesap
  kataloğunda olmayan model çağrılmaz. Thinking ayarı kanıtlanmadığından
  non-null reasoning reddedilir. Model kimliği eksik/farklıysa istenen adla
  etiketlenmez. Yalnız namespaced `submit_decision` kabul edilir; bu işlev
  JSON kararını teslim eder, hiçbir araç yürütmez. Karar hâlâ yerelde aynı
  şema, TaskContract, admission ve verifier'dan geçer.
- `CloudConsent`: açık `allow_task_scope` izni eklendi. TaskContract belge/
  sürüm/hash/ref'i, fonksiyon/girdiler, primary/alternatif motorlar,
  critic_scope, operation_engines, observed_static_engines, izinli eylemler ve
  gerekli referanslar taşınır. Sözleşme mevcut TaskContract parser'ıyla
  doğrulanır. Excerpt izni ayrı kalır; kısıtlı çıktı şeması da veri aktarımı
  sayılır. Zorunlu scope yetkisi yoksa gönderimden önce ret vardır; kapsam
  sessizce düşürülmez. Aktarım digest'i mesajlarla birlikte şemayı kapsar.
- `app/rea_inference.py`: provider-neutral `InferenceNotSent`,
  `InferenceUnresolved` ve `ProviderRejected`. Son iki durum mevcut
  RecoveryRequired ailesindedir; model değiştirme onları gizleyemez.
- `app/rea_quality_routing.py`: mevcut MeteredAdapter ledger'ı kullanılır;
  provider olayları ve ret/belirsizlik mevcut SQLite evidence store'a yazılır.
  Plain timeout/OSError/MemoryError, sadece exception kaydı bulundu diye
  güvenli fallback sayılmaz. RecoveryRequired diğer adaylarla atlanmaz.
- `app/rea_llm_orchestration.py`: direct adapter olaylarının causal request
  referansları ve kabul edilmiş kararın provider provenance'ı kalıcılaşır.
  `--cloud-task-scope` açık aktarım bayrağı eklendi. Yeni scheduler/store yok.

Hesap referansı ve model/config kimliği RunCoordinator konfigürasyonuna
dahildir. Kod/config/authority değiştiğinde eski run'ı sessizce devam ettiren
bir migration eklenmedi. Tamamlanmış metered receipt yeni HTTP olmadan
okunur; eksik inference receipt'i reconciliation gerektirir.

HybridModelAdapter yalnız typed `InferenceNotSent` veya tamamlanmış geçersiz
model çıktısında izinli fallback kullanabilir. Genel timeout, OSError veya
çıktı/protokol hatası güvenli pre-dispatch kanıtı sayılmaz. Mevcut yerel
Ollama adapterinin kendi eski bounded transport retry politikası bu tur
yeniden yazılmadı; yeni cloud transport'un otomatik inference retry'si yoktur.

## Model kullanmayan testler

Başlangıçta dokuz ilgili suite: **230/230 passed**.
Yeni `tests/test_direct_oauth.py`: **27/27 passed**. Kapsam:

- hesap/client değişimi, eksik scope, seçili hesaba pin'li token;
- gerçek katalogda olmayan model, yanlış/eksik response model/ID;
- tam scope, hash, referans ve output-schema aktarım yetkisi;
- gerçek SSE parser üzerinden completed, incomplete, failed, bozuk JSON,
  EOF, DONE-only ve genel error;
- HTTP 429 / opaque 403 / konservatif 5xx ayrımı;
- ikinci çağrının engellenmesi, beklenmeyen shell çağrısının reddi;
- Planner/Analysis/Critic için aynı şema ve metered receipt replay;
- gerçek OS SIGKILL + scripted HTTP response kaybında doğrudan ve metered
  yolların tekrarsız resume'u. Bunlar gerçek cloud in-flight testi değildir.

Mevcut stage routing suite'ine bir raw-timeout negatif testi eklendi. Eski
testteki “timeout kaydı var, sonraki modele geç” varsayımı güvenli değildi.
Güvenli senaryo artık açık `InferenceNotSent` fixture'ıdır; ayrı raw timeout
testi aday değişiminin durduğunu ve inference task'ın unknown kaldığını
doğrular. Yanlış timeout'u başarılıya dönüştürme yapılmadı.

Eski cloud mock'larının `store=object()` kullanması artık gerçek hesap
doğrulama sözleşmesine uymuyordu. `tests/cloud_fixtures.py` açık account ve
catalogue doubles sağlar; transport mock'ları başarılı terminal/model/ID
metadata'sını da üretir. Üretim kontrolleri test için gevşetilmedi.

İlk denemeler saklandı: yeni suite'teki iki fixture/canonical tuple-list
hatası ve eski routing timeout varsayımının yakalandığı başarısız koşumlar.
Son kaynakla **73 suite, 1137 test: 1135 passed, 0 failed, 2 skipped**.
Atlananlar önceki blocked Codex native-tool probe'larının iki opt-in binary
testidir; bu tur CLI entegrasyonu yeniden denenmedi. `final-regression/`
sonuçları bütün pakete aittir; yalnız alt kümeden genellenmedi.

## Tek gerçek çağrı ve resume

`tests/direct_oauth_live.py` otomatik test keşfine girmez. Açık opt-in ve
auth-directory ister; kalıcı POST kaydı ikinci inference dispatch'ini ayrıca
reddeder. Zararsız text fixture kullanır; executable çalıştırmaz. Bilinmeyen
binary veya gerçek kullanıcı dosyası gönderilmedi. Sadece TaskContract,
metadata ve izinli karar şeması; excerpt izni false.

| Alan | Gerçek gözlem |
|---|---|
| RUN_ID | `e2417068339c48a3bf68f7646d0f63d2` |
| Mantıksal karar | `decision/critic/0` |
| Inference key | `routing-call/707fdedb8dd1db34e5c139f4df1430ea7f989d4ac3e3896355aa7603707ecbf1` |
| İstenen/katalogda olan model | `gpt-6.1-sol` |
| Gerçekte tamamlanan model | Bilinmiyor; completed yok |
| HTTP / SSE | 200 / error: `invalid_function_parameters` |
| POST toplamı | İlk koşu 1 → resume 1 → resume 1 |
| Kanıtlar | #1 TaskContract, #2 request, #3–5 provider olayları, #6–7 stop |
| Accepted decision / inference receipt | Yok; başarılı receipt üretilmedi |
| Son durum | `approval_required`, `goal_verified=false`, native dispatch 0 |
| SQLite | integrity_check `ok` |

Kanıt payload hash'i üç koşuda aynı:
`1c919ef6200ffb472682196ee3c4a35f874693cd70d586021724344b61eea240`.
Birinci gerçek resume, bir çağrılık reservation bütçesinde durdu. İkinci
resume outer task reconciliation kapısında durdu. Bunları, bu canlı koşuda
iç inference recovery adapter'ının başarıyla sonuç kurtardığı biçiminde
sunmuyoruz. Ayrı model-free metered SIGKILL testi yeterli bütçeyle unknown
ledger'ın yeniden dispatch'i engellediğini doğruluyor.

İlk iki resume komutu host filesystem sandbox'ında credential kilidine
erişemedi; bu dış yürütme kısıtıydı, uygulama/cloud başarısı değildir.
Mevcut OAuth kilidine erişimle yapılan sonraki iki resume yukarıdaki
sonuçları verdi. İlk loglar korunmuştur.

## Açık sorunlar ve kullanım sınırları

1. **Gerçek karar kabulü hâlâ blocked:** `invalid_function_parameters`
   hatasının şemadaki hangi alt özelliğe ait olduğu kaydedilen provider
   olayından kesin belirlenemiyor. Gönderilen özgün şema
   `live-rejected-schema.json` içinde korundu. Yerel parser'ın kabul etmesi
   provider JSON Schema alt kümesinin kabulünü kanıtlamaz. Yeni bir inference
   göndererek deneme yapılmadı; mevcut başarısız run değiştirilmedi.
2. Başarılı gerçek model, schema, terminal response ve receipt birlikte
   doğrulanana kadar bu yol production-verified diye işaretlenmemeli.
   OAuth ve katalog erişimi ayrı doğrulanmış durumlardır. Thinking desteği
   doğrulanmadı; UI/rol dağıtımı/tam müdahale modu bu tur eklenmedi.
3. Abonelik yolunda `max_output_tokens` yoktur. Adapterdeki 1024 değeri
   muhafazakâr istemci rezervasyon/giriş planlaması içindir; sunucu üretim
   tavanı değildir. Çağrı, süre ve byte sınırları korunur, başarılı cevapta
   gerçek usage kaydedilir. Kesin cloud token/ücret üst sınırı iddiası yoktur.
   Bu başarısız isteğin gerçek token tüketimi bilinmiyor.
4. Code/config pin'li resume korunur. Bu geliştirme önceki kaynak sürümüyle
   oluşturulmuş run'ları otomatik migrate etmez. Uzakta kaybolmuş cevap,
   `store=false` geçmişinden varmış gibi geri oluşturulmaz.

## Koruma ve sonraki adım

Codex credentials okunmadı/kopyalanmadı, normal API key yolu eklenmedi.
Kullanıcının açıkça izin verdiği mevcut **AnkaRe OAuth refresh** dışında
kurulu 0.4.0'a kurulum/kod/veri güncellemesi yapılmadı. Refresh, mevcut
`~/.config/rehkc/chatgpt` credential kaydını normal dönen-token akışıyla
yeniledi; bu yetkilendirilmiş kimlik işlemi gizlenmemektedir. LM Studio,
turnuva, VM/snapshot/ağ ve gerçek Procmon servislerine işlem yapılmadı.
2310 eski kanıt dosyasının SHA256'sı değişmedi.

Sonraki dar görev: provider'ın hata parametresiyle birlikte şema
uyumluluğunu teşhis etmek; host doğrulayıcısını ve görev sözleşmesini
gevşetmeden wire-schema uyumluluğunu modelsiz sınamak; ancak yeni açık
çağrı bütçesi verilirse tek kabul denemesi yapmak. Önerilen seviye:
GPT-6.1-Sol / High; kapsam yeniden auth/ledger değişimine açılırsa Extra High.

Resmî dayanaklar:
[Models and inference](https://developers.openai.com/siwc/token-sharing-open-source/models-and-inference),
[Preview limitations](https://developers.openai.com/siwc/token-sharing-open-source/preview-limitations),
[Errors and recovery](https://developers.openai.com/siwc/token-sharing-open-source/errors-and-recovery).
