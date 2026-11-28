# W3-D — Aynı PE üzerinde Ghidra, Frida ve semantik doğrulama

W3-D, Kubuntu’daki Ghidra headless analizi ile Windows VM 116’daki sahipli
Frida gözlemini tek durable koşuda birleştirir. Akış `--hybrid-fixture` ile
açılır. Başlangıç commit’i `d4c52f4`. Klasik decompilation, unpacking ve
devirtualization bağımsız analiz yolları olarak kalır.

## Hedef ve yetki

W3-C fixture’ının v2 varyantı aynı `rea_fixture_eval` export’unu, üç keşif
çağrısını ve detach sonrası kontrolü korur. V2, bağımsız doğrulama için stdin
üzerinden iki little-endian 32 bit sözcük alabilen bir komut ve Windows
yükleyicisinin image base’i taşımasına izin veren bir relocation kaydı ekler.
Yerel analiz ve Windows test Worker’ı aynı sabit SHA256’yı arar.

| Derleme | PE SHA256 |
| --- | --- |
| W3-C v1 | `ef2693d70ad7521a957721aa4864d632849342c7e03d3fcfef6c72e23c1b76a1` |
| W3-D v2 | `b83449300a01f5b770fa494246c6d3958de92392882ad7eef5ca50396e2a977f` |

İzole `frida-semantic-v1` profili v2’yi onaylar. Worker’ın sahiplik, Job,
Session 0, servis kimliği ve hash kontrolleri [W3-C’deki](WINDOWS-LAB-W3C.md)
sınırları korur. Dinamik analiz yalnız Worker’ın başlattığı onaylı fixture
üzerinde çalışır. Model PID, JavaScript veya holdout girdisi gönderemez.
Bağımsız validator’ın parametresiz `analysis.fixture_holdout` işlemi aynı
PE’yi ayrı bir sahipli süreçte, instrumentation olmadan çalıştırır.

## Korelasyon ve doğrulama

- **Statik.** Ghidra’nın fonksiyon envanteri, image mapping, pseudocode ve
  assembly sonuçları aynı dosyanın SHA256’sına bağlanır. PE export tablosu
  yerel sabit kopyadan okunur. Export ordinal’ı, RVA’sı ve yürütülebilir
  bölümdeki giriş baytları ayrıca kaydedilir.
- **Dinamik.** Frida modül base’ini, hook adresini ve RVA’yı kaydeder.
  `runtime_address - runtime_base` ile elde edilen RVA, PE export RVA’sı
  ve `Ghidra_entry - Ghidra_base` ile eşleştirilir. Statik ve dinamik
  oturumlar farklı makinelerdedir. `rea.function-correlation/1`, her iki
  kanıtın referanslarını, oturum ve sürüm bilgisini, hash’leri, keşif
  gözlemlerini ve Frida receipt’ini mevcut SQLite kanıt deposunda ilişkilendirir.
- **Semantik.** Ghidra pseudocode’u `param_1 * 3 + param_2` gösterir.
  Girişteki `LEA EAX,[RCX+RCX*2]; ADD EAX,EDX; RET` baytları, Win64
  argümanlarının düşük 32 bitinin kullanıldığını ve sonucun mod (2^32)
  olduğunu gösterir. Negatif sayılar, aynı 32 bit sözcüklerin
  iki’nin tümleyeni gösterimidir. `rea.affine-u32/1` yalnız iki katsayı ve
  sabit terim kabul eder. Değerlendirici bu alanları tamsayı aritmetiğiyle
  yorumlar.
- **Bağımsız test.** Önce aday ifade, kökeni ve SHA256’sı kalıcı kanıta
  yazılır. Sonra onaylı fixture 12 yeni giriş çifti için stdin/stdout
  üzerinden çalıştırılır. Girdiler negatif sayıları, sıfırı, signed 32 bit
  sınırlarını ve wraparound vakalarını kapsar. Holdout satırları model
  görünümüne girmez. Son Critic karşılaştırmanın kapsamını ve özetini görür.
  `tested_equivalent` yalnız denenen giriş kümesinde uyumu ifade eder.

Hibrit planlama, Frida’yı ancak ilgili statik gözlem bulunduğunda yürütmeye
açar. Planlayıcı ve analiz ajanı kabul edilen eylemi seçebilir veya boş
eylem döndürebilir. Statik ve dinamik kanıt ilişkilendikten sonra semantik
rolünden sınırlı DSL adayı istenir. RunCoordinator, LabStore ve SQLite
EvidenceStore mevcut işlem receipt’leri ve kanıt zinciriyle kullanılır.

## Kullanım

Kubuntu’da MinGW x64 binutils ile sabit fixture’ı derleyin. Pinned Windows
SSH profili, mevcut Python ve W3-C’deki sabit Frida wheel’iyle izole Worker
enrollment’ını hazırlayın. Değişkenler ilgili mutlak dosya yollarını gösterir.

```bash
python3 tests/build_windows_frida_fixture.py "$fixture" --semantic
sha256sum "$fixture"
python3 tests/windows_frida_service_driver.py \
  --profile "$ssh_profile" --python "$windows_python" \
  --fixture "$fixture" --wheel "$frida_wheel" --work "$service_work"
```

### Modelsiz doğrulama

```bash
python3 tests/windows_hybrid_deterministic_live.py \
  --target "$fixture" --client "$service_work/client.json" \
  --engine "$rea_engine" --work "$verification_work"
```

### LM Studio ile ajan akışı

Modeli LM Studio’ya yükleyip yerel API’yi başlatın. `$lm_studio_base` örneğin
`http://127.0.0.1:1234`, `$model_id` ise sunucunun yayınladığı Gemma4
model kimliğidir.

```bash
python3 app/rea_llm_orchestration.py "$fixture" --hybrid-fixture \
  --engine "$rea_engine" --lab-config "$service_work/client.json" \
  --state "$evidence_db" --durable --provider lmstudio --base "$lm_studio_base" \
  --model "$model_id" --context 16384 --output-tokens 1024 --timeout 600 \
  --goal 'Assess the evidence for a bounded behavior hypothesis for the approved PE export.'
```

Devam ederken aynı yapılandırmaya `--resume RUN_ID` ekleyin. Tamamlanmış
Ghidra işlemi kayıtlı kanıtından, devam ederken tamamlanmış Frida işlemi ise
Worker receipt’inden alınır. Frida için receipt yoksa mevcut uzlaştırma ve
kaynak rezervasyonu geçerlidir.

## Doğrulama sonuçları

### Gerçek Ghidra, Frida ve modelsiz karşılaştırma

Modelsiz koşu `8dabf64ed2ed48a7984c2b6f3511ed30` başarılı oldu. Gerçek
Ghidra **12.1.4**, export ordinal **1** ve RVA **`0x1000`** için
`0x140001000` girişini buldu. Frida **17.5.1**, aynı binary’de Windows
runtime base’ini `0x7ff7e58a0000`, hook adresini `0x7ff7e58a1000`
olarak gözledi. İki adres hesabı `0x1000` verdi. Keşif çağrıları
`(1, 4) → 7`, `(7, 3) → 24` ve `(11, 2) → 35` olarak eşleşti.

| Kanıt | SQLite referansı |
| --- | --- |
| Ghidra sonucu | 3 |
| Frida receipt ve gözlem | 5, 6 |
| Fonksiyon korelasyonu | 9 |
| Dondurulmuş statik aday | 11 |
| Bağımsız fixture receipt ve gözlem | 13, 14 |
| Differential test | 17 |

Statik adayın **12/12** yeni girdideki çıktısı fixture stdout’uyla uyuştu.
Negatif kontrol, ilk katsayı ve sabit terime `2^31` ekledi. Keşif
girdilerinin ilk argümanı tek olduğu için bu yanlış ifade üç keşif çağrısının
tamamında doğru çıktı verdi. Bağımsız kümede **7 karşı örnek** bulundu.
Örneğin `(0, 0)` için gerçek sonuç `0`, yanlış adayın çıktısı
`-2147483648` oldu.

### Gerçek ajan ve Control kesintisi

LM Studio `gemma4-12b` ile gerçek koşu
`684ec1c1e39b4d1c8f53b719a3c1cbb5` tamamlandı. Planning **10** ve
Analysis **13**, Ghidra seçti. Critic **30**, statik sonuç **18** üzerine
dinamik inceleme önerdi. İkinci turda Ghidra ve Frida arasından Planning
**42** ve Analysis **45**, Frida’yı seçti. Frida sonucu **53**, korelasyon
**58**. Aday karar **79** ve dondurulmuş aday **81**, `3a + b` oldu.
Adaydan sonra alınan bağımsız fixture receipt **83**, differential
karşılaştırma **87** ve Critic **90**. Gerçek aday 12 yeni girdinin
tamamında eşleşti. Negatif kontrol yedi karşı örnek üretti.

Control kesintisi koşusu `a13ab1d695a349619683a224f72d5649`, Frida
işlemi `2292c146228da91040a3ab81ff9ef9b750e527a454fd723bbe9d78711b5834e9`.
Tamamlanan Ghidra kanıtı **3** korundu. Frida hedefi Control kapanırken
hayattaydı. Aynı Executor receipt’i tamamladı, resume tek dispatch ve
tek attach ile sonucu aldı. Korelasyon **9**, aday **11**, bağımsız receipt
**13** ve karşılaştırma **17** sonrasında `tested_equivalent` kaydedildi.
Tekrarlanan resume denemesi servis temizliğinden sonra yapıldığı için
bu koşuda doğrulanamadı.

### Regresyonlar

Başlangıç Linux paketi **542/542** geçti. İlk geniş regresyonda 553 test
sayıldı, Lab Executor başlangıcında bir bağlantı hatası görüldü. İlgili
16 testin yeniden koşusu geçti. Son değişikliklerden etkilenen ajan,
recovery, Windows Frida/TShark ve semantik testleri geçti. Son semantik
pakette **12/12** test var.

Windows foreground ve SCM regresyonları geçti. POSIX regresyonunda Ghidra
tamamlandı, mevcut IDA MCP bağlantısı kapandığı için IDA işlemi `unknown`
kaldı. IDA tarafında başarılı canlı regresyon iddia edilmiyor. W3-D test
servis kayıtları kaldırıldı, test kanıtları saklandı.

## Sonraki teknik adımlar

Korumalı hedeflerde bir dosya export’unu bir hook’a bağlamak tek başına
yetersiz kalabilir. Yükleme sonrası kodu ve dönüşümleri kanıtlamak için
modül nesli, runtime sayfa hash’leri ve dinamik üretilen kod bölgeleri
izlenmeli. Aday dili genişletilmeden önce dallar, bellek, çağrı etkileri
ve harici bağımlılıkların iz sözleşmesi kurulmalı. Daha geniş giriş kümeleri,
coverage ölçümü ve uygun durumlarda sembolik karşılaştırma gerekecek.
Riskli yürütme mevcut sandbox politikalarının ayrı bir konusu olarak kalır.

- **x64dbg** yürütme adresi, register ve bellek anlık görüntüsüyle
  obfuscated blokların açılışını ve hook adreslerinin gerçekten çalıştığını
  ayrı bir kaynaktan doğrulayabilir.
- **Procmon** dosya, registry, süreç ve yüklenen image olaylarını
  toplayarak adayın hesapladığı dönüş değerinin ötesindeki gözlenebilir
  yan etkileri doğrulamaya yardımcı olur.

[Kanıt manifesti](WINDOWS-LAB-W3D-EVIDENCE.json).

[Son doğrulama ve stabilizasyon](WINDOWS-LAB-W3D-STABILIZATION.md).
