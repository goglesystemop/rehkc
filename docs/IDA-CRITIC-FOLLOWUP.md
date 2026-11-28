# IDA Critic xref önerisi — kontrollü yeniden planlama

2026-10-30. Başlangıç: temiz `613a6a2`, dal `feat/local-orchestration-core`.
Önceki commit ve kullanıcı dosyaları geri alınmadı. Bu çalışma statik analizdir;
Sandbox Manager veya Faz 3B yürütmesi başlatılmaz.

## Önceki yetersizlik

Önceki gerçek run `7af47c862220472e800ae08cc987e878` içinde Critic 59,
IDA sonucu 46, Ghidra sonucu 48 ve karşılaştırma 51'e atıf yapmıştı. WinMain /
FUN adlandırma ve tip çıkarımı farklarının açıklığa kavuşması için
`ida_xrefs(0x14000ad5c)` önermişti. İlk tur hatalı prosedür etiketlerinin
düzeltilmesine gitmiş, ikinci tur sonunda normal iki tur sınırı dolmuştu.
Xref aracı ayrı doğrudan testte çalışıyordu; gerçek ajan döngüsü öneriyi
uygulayamadan bitmişti. `insufficient` bir araç timeout'u değildi.

## Uygulanan kontrol

Normal tur sayısı hâlâ **en fazla iki**. En fazla dört normal araç görevine ek
olarak yalnız aşağıdaki koşullarda **bir statik takip görevi** kabul edilir:

1. Son kayıt gerçekten kabul edilmiş bir Critic kararı ve `insufficient` olmalı.
2. Critic, önceki değerlendirmeden sonra üretilmiş bir araç sonucuna atıf yapmalı.
3. Öneri izinli, statik ve henüz denenmemiş olmalı; sandbox işlemleri bu ek
   hakka dahil edilmez.
4. Model çağrı rezervi ve mevcut toplam deadline yeterli kalmalı. Yeni token
   limiti, ek timeout veya sınırsız tur verilmez.
5. Planning öneriyi değerlendirmeli; Analysis yalnız planın kabul ettiği tek
   görevi seçebilmeli. İki ajan da vazgeçebilir. Kod otomatik sabit fallback
   olarak xref çalıştırmaz.
6. Son Critic yeni sonuç/hataya atıf yaparak yeniden değerlendirmeli. Ek görev
   başarısızsa da bu değerlendirme yapılır ve döngü durur; ikinci takip hakkı yoktur.

Ek yol en fazla **üç model kararı** (Planning, Analysis, Critic) kullanır.
Yerel adapterin mevcut 12 çağrı sınırı korunur; normal sekiz karar + ek üç karar
bu sınır içinde kalır. Adapterin kendi token rezervi ve Master deadline'ı
ayrıca uygulanır. Normal turlarda da Planning → Analysis → araç ve önceki
Critic bağlantıları SQLite parents alanıyla açıkça kaydedilir.

Aynı hex adresinin sıfır dolgulu/büyük harfli yazımları tek deneme sayılır.
Başarılı IDA sonucundan öğrenilen fonksiyon adı/başlangıç adresi eşdeğerleri
tekrar hakkı sağlamaz. Tekrar, duraklama, bütçe reddi ve takip sonucu ayrı
kayıtlardır; Critic verdict'i `sufficient` olarak değiştirilmez.

## Kanıt bağlamının doğruluğu

- Xref özetlerinde adres, isim, scope, truncation, gelen/giden sayıları ve
  ilk dört referans korunur. Büyük listelerde excerpt sınırlaması belirtilir.
- Zorunlu neden/sonuç referansları bağlam kırpılırken korunur. Sığmazsa mevcut
  model bütçe kontrolü reddeder; kaynak sınırı yükseltilmez.
- Her model çağrısının ayrı JSON Schema'sında `evidence_refs` yalnız o çağrıda
  gösterilen kanıt ID'lerinden bir enum alır. Eski kararın içindeki bir ID'nin
  metinde geçmesi, görünmeyen kaydı geçerli bir atıf yapmaz.
- Şema her çağrıda kopyalanır; paralel Critic/analyst-review birbirinin
  atıf listesini değiştiremez.
- İşlem → gerçek motor tablosu ve gözlenmiş motorların sonuç sayıları model
  girdisindedir. `radare_decompile` radare2 pdc'dir; gerçek Ghidra sonucu yalnız
  `ghidra_decompile` ile elde edilir. Modelin yanlış motor beyanı kanıt sayılmaz.

IDA provider'ın hash/instance/provenance kontrolleri korunur. `tool_result`
artık provider observation ID'sini yalnız payload'da değil, SQLite parent
bağında da taşır. Ghidra/IDA karşılaştırması aynı hedef ve sanal adresi
eşleştirir; farklı fonksiyondaki karşılaştırma xref zincirinin doğrulaması
olarak kabul edilmez. Motor isimleri veya pseudocode benzerliği davranışsal
eşdeğerlik kanıtı değildir.

## Test yaklaşımı ve bulgular

**283 otomatik test geçti: 257 mevcut + 26 yeni.** Başlangıçta socket açamayan
HTTP testleri ortamın ağ kısıtı nedeniyle host loopback erişimiyle tekrar
çalıştırıldı ve geçti. Final regresyonu 20 suite'in tamamını aynı erişimle
çalıştırdı. `tests/test_critic_followup.py` açıkça simüle model/araç kullanır;
gerçek IDA/LLM yürütmesi olarak sunulmaz.

Yeni regresyonlar: pozitif ilerleme şartı, tek hak/araç/çağrı sınırı, planner ve
analyst'in reddedebilmesi, izin verilmeyen görev ikamesi, başarısız xref'in
yeniden denenmeden incelenmesi, zorunlu/görünür atıflar, bağlam kırpması,
motor kimliği, adres/sembol eşdeğerleri, aynı fonksiyon karşılaştırması ve
doğrudan çağrının ajan döngüsü diye sayılmaması.

Canlı test `tests/ida_live_probe.py --require-xref-replanning` ile ayrı yapılır.
Önceki private SQLite dosyasına `--state` ile **yeni run** eklenir; eski run'lar
ve raporlar değiştirilmez. Tarihsel satırların korunması ayrıca kontrol edilir.
Başarı denetimi yalnız `live_status` veya kontrolcü log'una dayanmaz:
Critic önerisi → atıflı Planning → atıflı Analysis → gerçek provider observation
→ xref tool result → bu sonucu kaynak gösteren yeni Critic kaydı aranır.
Aynı fonksiyon için gerçek Ghidra sonucu ve karşılaştırma da gerekir.

İki ara koşum başarı sayılmadı ve artefaktları korundu:

- İlkinde gerçek xref zinciri tamamlandı (100 → 106 → 108 → 112/113 → 122),
  fakat model radare2'yi Ghidra sanarak seçti. Gerçek Ghidra kanıtı olmadığı
  için birleşik test `partial` kaldı. Motor tablosu/coverage bilgisi eklendi.
- İkincisinde gerçek Ghidra 157 ve xref 179 üretildi; Critic 166 → Planning 172
  → Analysis 174 zinciri vardı. Son Critic, özet dışına düşmüş ID'lere atıf
  yaptığı için yanıt kabul edilmedi. Görünür ID enum'u ve bağlam koruması
  düzeltildi. Reddedilen yanıt nihai karar gibi sunulmadı.

Çalışma artefaktları repo yanında `../orchestration-ida-followup/` altındadır.
Gerçek model: mevcut Gemma4 12B Q4_K_M dosyası, LM Studio geçici
`rea-ida-followup` kimliği, `http://127.0.0.1:1234/v1/chat/completions`;
16384 context ve 1024 output token sınırı. API kapalı olduğu için mevcut
LM Studio servisi yalnız loopback'te başlatıldı; yeni model indirilmedi.
IDA mevcut SSH tüneli `http://127.0.0.1:18737/mcp` üzerinden kullanıldı.
Güncel GUI instance `c722de391b3f`, MCP `20261028.0.3`, Domain reference `0.5.1`.

## Son gerçek koşum — başarı kriteri karşılandı

Run `9959398a0f5d41d1b8141a16bdab88a0`, rapor
`../orchestration-ida-followup/live-citation-schema/report.json`.
Model yanıtları kayıttan düzeltilmedi veya başarıya çevrilmedi. Kabul edilmiş
sekiz gerçek model kararı, sıfır model hatası, iki normal tur ve üç araç görevi.
**Ek takip hakkı kullanılmadan** xref görevi ikinci normal turda tamamlandı.
`live_status=passed` bu kanıt/ajan zincirini ifade eder; analiz verdict'i ve
run hâlâ sırasıyla `insufficient` / `partial`, `goal_verified=false`.

| Kanıt ID | Gerçek olay |
|---|---|
| 220 | IDA WinMain pseudocode, `0x14000ad5c` |
| 222 | Aynı hedef/adreste gerçek Ghidra pseudocode |
| 225 | IDA/Ghidra karşılaştırma kaydı; davranış eşdeğerliği doğrulanmadı |
| 231 | Critic 220/222'ye atıf yaptı, `ida_xrefs` önerdi |
| 237 | Planning 231'e atıf yaparak xref önerisini göreve çevirdi |
| 239 | Analysis 231/237'ye atıf yaptı ve aynı xref görevini seçti |
| 243 | IDA provider observation; target hash, instance, API/reference/template provenance |
| 244 | Xref tool sonucu; parents içinde Planning/Analysis/Critic/provider bağlantıları |
| 247 | Xref sonrası aynı fonksiyonun IDA/Ghidra karşılaştırması korundu |
| 253 | Yeni Critic 244 ve 225'e yapılandırılmış atıf yaptı, sonucu `insufficient` bıraktı |
| 258 | Tekrarlanan pseudocode önerileri için ek hak reddi: `no_novel_static_action` |

Kaynak hedef Notepad SHA256'sı
`baefafd4c558e8ec66a5772b8ac8dc18d51789ccaf97be5fc66cd63a71caf75c`;
byte validator hedefin değişmediğini doğruladı. IDA'daki input hash/yol eşleşmesi
de doğrulandı. Xref kapsamı kesilmedi (`truncated=false`):

- `0x140023e11 → 0x14000ad5c`: `CALL_NEAR`.
- `0x1400335f4 → 0x14000ad5c`: `OFFSET`.
- `0x14000ad5c → 0x14000ad5f`: `ORDINARY_FLOW`.

Son satır bir fonksiyon çağrısı listesi değildir; ilk talimattan sonraki normal
akış referansıdır. Gövde içindeki tüm çağrılar bu API sorgusunun kapsamına girmez.
Xrefs tek başına WinMain adının hangi symbol/PDB/signature kaynağından geldiğini
kanıtlamaz. Critic'in “symbol table” açıklaması hâlâ doğrulanmamış model
hipotezidir. Bu nedenle `insufficient` kararı yapay olarak değiştirilmedi.
Serbest rationale içindeki köşeli ID metni ayrı doğrulanmış atıf sayılmaz;
kontrol edilen atıflar JSON `evidence_refs` ve SQLite parent bağlarıdır.

Gerçek Ghidra worker temizliği doğrulandı; ödünç alınan IDA GUI kapatılmadı.
`historical-integrity.json`, orijinal 67 satırın ve iki ara koşumun tam
payload/parent/zaman/digest verilerinin kendi kayıtlı raporlarıyla aynı kaldığını
doğrular. Eski kanıtlar korunarak aynı SQLite'a toplam dört bağımsız run yazıldı.

Final regresyon: `../orchestration-ida-followup/regression.json` ve
`final-*.log`; 20 suite, 283/283 başarılı. Son proof ayrıca
`live-citation-schema/proof.json` dosyasındadır. Ara iki koşum `partial` olarak
korundu; bunların sonuçları son koşumun kanıtı yerine kullanılmadı.

Normal tur sonundaki tek statik takip hakkı **birim/scheduler testlerinde**
doğrulandı. Son canlı koşumda gerekmediği için bu ek yolun Windows üzerinde
ayrıca kullanıldığı iddia edilmez. Canlı testte gerçekleşen yol gerçek
Critic → normal replanning → Analysis → xref → Critic zinciridir.

Yeniden çalıştırma (var olan private store'a yeni run ekler):

```bash
python3 -B tests/ida_live_probe.py \
  --target /absolute/local/notepad.exe \
  --database 'C:\Windows\System32\notepad.exe' \
  --procedure 0x14000ad5c \
  --endpoint http://127.0.0.1:18737/mcp \
  --package /absolute/verified/package \
  --work /absolute/new-probe-directory \
  --state /absolute/private/evidence.sqlite \
  --provider lmstudio --base http://127.0.0.1:1234 \
  --model YOUR_LOADED_MODEL --require-xref-replanning
```

Probe gerçek model serbestçe karar verdiği için her koşumun başarılı olacağı
varsayılmaz. Yanlış motor seçimi, eksik atıf, bağlantı hatası veya yeni kanıt
üretilememesi ayrı `partial`/hata olarak kaydedilir; sınırsız tekrar yapılmaz.

## Değişen dosyalar ve sınırlar

- `app/rea_llm_orchestration.py`: şartlı takip, bütçeler, tekrar önleme, görünür
  atıf şeması, daha faydalı xref bağlamı ve gerçek motor kimliği.
- `tests/ida_live_probe.py`: mevcut store'a yeni run, tarihsel koruma ve gerçek
  Critic/Planner/Analysis/provider/Critic bağlantısını doğrulayan proof.
- `tests/test_critic_followup.py`: 26 yeni otomatik regresyon.
- `packaging/ci_release.py`: yeni suite gelecekteki CI listesine eklendi;
  release veya build/push akışı çalıştırılmadı.

Xrefs yalnız fonksiyon **giriş adresine/ondan** gelir; tüm gövdenin call graph'ı,
dinamik davranış, unpacking veya semantik eşdeğerlik bu kapsamda doğrulanmaz.
Pseudocode bağlamda sınırlı excerpt olarak görülür; tam çıktı SQLite'tadır.
Nihai Critic hâlâ `insufficient` diyebilir; `goal_verified=false` korunur.
Mevcut 0.4.0 kurulumu, kullanıcı ayarları, Sandbox Manager'ın NIC'siz politikası,
Ghidra exclusive lease/fallback, VM ve ağ yapılandırmaları değiştirilmez.
