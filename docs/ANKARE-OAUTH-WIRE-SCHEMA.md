# AnkaRe — OAuth function-schema uyumluluğu

2026-11-19; `feat/local-orchestration-core`, HEAD `4a328ed`. Commit/push yok.
Önceki `ANKARE-DIRECT-OAUTH.md` ve başarısız run değiştirilmedi. Yeni kanıt
kökü: `work/ankare-wire-schema-20261119/`; JSON indeks:
`ANKARE-OAUTH-WIRE-SCHEMA-EVIDENCE.json`.

## Sonuç ve kök nedenin sınırı

**Aynı AnkaRe OAuth hesabı ve aynı `gpt-6.1-sol` ile tek yeni karar kabulü
başarılı.** Bu, sadece aşağıda tanımlanan araçsız Critic bağlantı örneğini
doğrular; tüm modelleri, Thinking seçeneklerini veya genel analiz başarısını
doğrulamaz. Karar `insufficient`, `goal_verified=false` kaldı.

Önceki `invalid_function_parameters`, özgün parametre şemasının provider
tarafından kabul edilmediğini gösteriyordu. Önceki kayıtta message/param yoktu;
bu yüzden **tek bir keyword kesin neden olarak izole edilemiyor**. Aynı
endpoint/model/hesap/namespaced tool biçimiyle yeni konservatif parametre
şeması kabul edildi. Bu, sorunu OAuth kimliği, genel model erişimi veya
namespaced function biçimi diye açıklamayı desteklemiyor; şema uyumluluk
katmanındaki farkı doğruluyor. Birçok kısıt birlikte wire katmanından
taşındığından array enum, sıfır maxItems veya pattern tek başına suçlanmadı.

Gönderilen özgün parametre şeması eski checkpoint'ten alınmıştı; tool tanımı
mevcut `cloud_tools` ile yeniden oluşturuldu: namespace `rea_tools`, tek
`submit_decision`, explicit `strict:false`. Eski tam HTTP gövdesi tutulmamıştı;
bu yeniden oluşturma packet capture diye sunulmaz. Yeni gerçek HTTP gövdesi
Authorization header olmadan `wire-request.json` içinde saklandı.

## Özellik karşılaştırması

| Özellik | Eski şemadaki durum / değerlendirme | Yeni wire / yerel kabul |
|---|---|---|
| Root | object; root anyOf yok | Aynen korunur |
| anyOf | Nested action/claim dalları | Korunur; resmî alt küme nested anyOf destekler |
| array enum | `arguments.enum=[[3]]` | Wire'dan deferred constraints'e taşınır; tam array eşitliği yerelde zorunlu |
| maxItems:0 | No-actions Critic | Wire'da deferred; prompt allowed_actions=[] ve yerel admission aynen korunur |
| pattern | Fonksiyon/simge regex'i | Konservatif wire'da deferred; host regex doğrulaması aynen |
| min/max | String, integer ve array sınırları | Deferred, model girdisinde açık; host kabulünde aynen |
| required | claims/missing_requirements legacy olarak opsiyonel | Liste aynen korunur; alan eklenmez/null'a çevrilmez |
| additionalProperties | false | Aynen korunur |
| strict | Zaten explicit false | Aynen false; strict:true için gereken tüm alanları required yapma uygulanmadı |

Resmî dokümanlar pattern, sayısal sınırlar ve minItems/maxItems'in uygun
modellerde desteklendiğini söylüyor. Bunların taşınması “hepsi desteklenmiyor”
iddiası değildir; test edilen wire profili konservatiftir. `strict:false`
uzaktaki best-effort üretim ayarıdır; AnkaRe kabul doğrulamasını kapatmaz.

## Kaynak değişiklikleri

- **`app/rea_wire_schema.py`**: saf, deterministik, sürümlü wire projeksiyonu.
  Alan isimleri, türler, dallar, required ve object closure korunur. Taşınan
  her kısıt path/keyword/value ile listelenir. Bilinmeyen keyword'de fail-closed.
  Authoritative ve wire SHA256'ları ayrı tutulur; girdi mutate edilmez.
- **`app/rea_cloud_adapter.py`**: gönderilecek function parameters wire'dır;
  **`validate(value, schema)` hâlâ özgün authoritative schema'yı kullanır**.
  TaskContract/authority/admission/verifier yolunda değişiklik yoktur. Deferred
  kısıtlar yetkili aktarım zarfına eklenir; görev kapsamı tahmine bırakılmaz.
  JSON çıktısı düzeltilmez, eksik alan veya kanıt referansı üretilmez.
- **`app/rea_chatgpt.py`**: yeni SSE hatalarında provider message/type/param
  sınırlı boyutta, token redaksiyonuyla provenance'a eklenir. Önceki hata
  kaydını geriye dönük doldurma veya başarıya çevirme yoktur.
- **`tests/test_wire_schema.py`**, **`tests/fixtures/oauth-rejected-schema.json`**:
  eski gerçek şema immutable fixture; wire superset'in yerel kabulü
  genişletemediğini test eden yedi yeni deterministik test.
- **`tests/direct_oauth_live.py`**: yalnız yeni koşunun gerçek request gövdesi
  (headers hariç) ve provider olayları kaydedilir. Tek POST koruması sürer.

İlk projeksiyon, tekrarlanan uzun constraint path'leriyle 8K Critic profilinin
byte bütçesini aştı. Geniş regresyon bunu yakaladı. Aynı kısıtlar kompakt
`[JSON pointer, keyword, required value]` dizilerine çevrildi; hiçbir kısıt
kaldırılmadı ve context bütçesi artırılmadı. İlk başarısız log korunmuştur.

## Modelsiz kanıtlar

Yedi yeni test: kayıtlı şema/hash ve required/closure korunması, yanlış girdi
ve fonksiyon, zorunlu/alternatif motor politikası, no-actions kapanışı,
yetkisiz shell, eksik/bozuk/yanlış-ref çıktı ve gerçek SSE parser sonrasında
tam yerel şemayla ret. Planner/Analysis/Critic şema şekilleri korunur.

Mevcut `direct_oauth` suite'inin 27 testi; provider reddi, bozuk/incomplete
SSE, hesap/model pin'i, completed receipt replay ve SIGKILL unknown recovery
kontrollerini de yeniden çalıştırır. Mevcut claim-validation suite'i gerçek
ELF baytları/objdump üzerinde `checksum(3)=15` iddiasını refuted, 18'i verified
bulur; hedef executable çalıştırılmaz. Wire şemasını geçen bir sayı otomatik
doğrulanmış iddiaya dönüştürülmez.

Tam son regresyonun sayıları JSON indeksinde ve `final-regression/results.json`
içindedir. İlk pakette 8K Critic hatası vardı; yalnız ilgili alt kümeyi tekrar
çalıştırıp tüm paketi başarılı ilan etmek yerine tam paket yeniden çalıştırıldı.
İki eski Codex opt-in native probe'u atlanır; CLI blocked kararı değiştirilmedi.
Başlangıç kontrolü önceki 27 OAuth testini değiştirmeden geçti.

## Tek yeni gerçek bulut kararı

- RUN_ID: `242b84e67f5340c38106cb290f75a578`
- Hesap/client/resource: önceki kayıtla birebir eşleşti; yeni hesap veya model
  seçilmedi, gerçek seçili-hesap `/v1/models` kataloğu yeniden doğrulandı.
- Gerçek tamamlanan model: **`gpt-6.1-sol`**.
- Terminal: **response.completed**, karar evidence **#9**.
- Response ID: `resp_051ef11d6aebda39016afe51de68d487d2824aa4c4142a18e0`.
- Usage: input **1866**, output **155**, toplam **2021** token.
- HTTP request ID header yoktu; `null` korundu.
- Authoritative schema hash önceki başarısız koşuyla aynı:
  `273dad785938b337b81a541ef4c319e7741ea1fb4672905e86db7533d79b06a3`.
- Wire hash:
  `df9f74d7945e2f7a0f7d38cc53b8238205030fe7caec7a3316dba826609330b8`.
- `decision/critic/0` ve metered `routing-call/...` receipt'leri completed,
  attempts **1**. Çağrı rezervasyonu **1**; token rezervasyonu 34816 gerçek
  tüketim sayısı değildir. Sunucu token tavanı olduğu iddia edilmez.

Zararsız fixture'ın binary davranış kanıtı olmadığından Critic, Ghidra veya
izinli alternatiften gözlem ve checksum girdi kanıtının eksik olduğunu
söyledi: **insufficient, actions=[], claims=[]**. İşlem tamamlanması genel
analiz yeterliliğine çevrilmedi. Native araç çağrısı sıfırdır.

İki completed resume: toplam POST **1 → 1 → 1**, karar ID **9 → 9 → 9**,
aynı task attempts ve aynı kanıtlar. Kanıt hash'i üçünde de
`028ce7b35abdcd759b173e185f5f3cf662b2a919d98dd293182d9fdf598a578b`.
Yeni model çağrısı, observation veya receipt kopyası üretilmedi.

## Kalan sınırlar / koruma

Tek çağrı yalnız bu model/account/schema-profile birleşimini doğrular;
çoklu canlı rol akışı, her model ve reasoning seçenekleri doğrulanmadı.
Eski reddin tek keyword düzeyindeki nedeni izole edilmedi; bunun için ek
inference yapılmadı. Wire daha geniş olduğundan her kabulde authoritative
validator ve sonraki bağımsız claim verifier zorunludur.

Eski başarısız run, raporu ve kanıtları korunmuştur. Turnuva, kurulu 0.4.0,
LM Studio, VM'ler ve gerçek Procmon'a işlem yapılmadı. Codex credentials veya
normal API key kullanılmadı. Commit/push yoktur.

Resmî kaynaklar:
[Structured Outputs](https://developers.openai.com/api/docs/guides/structured-outputs),
[Function calling](https://developers.openai.com/api/docs/guides/function-calling),
[Sign in with ChatGPT sınırlamaları](https://developers.openai.com/siwc/token-sharing-open-source/preview-limitations).
