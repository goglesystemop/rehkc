# İddia bazlı bağımsız doğrulama

11 Kasım 2026; başlangıç `bd7d5ca`, `feat/local-orchestration-core`.
[Kanıt manifesti](CLAIM-VALIDATION-EVIDENCE.json) source/artifact hash'lerini,
RUN_ID'leri, gerçek çağrı sayılarını ve önceki denemeleri içerir.

## Kapsam ve sonuçların anlamı

Model kararları artık opsiyonel `claims` alanıyla tekil, test edilebilir iddialar
üretebilir. İlk sözleşme `function_return`: fonksiyon adı/adresi, açıkça beyan
edilmiş `sysv_amd64_int32_1arg` ABI'si, bir int32 girdi, beklenen int32 dönüş
ve kaynak kanıt ID'leri. Her kararda en çok üç iddia vardır.
Eski modellerin/adapterlerin claims üretmemesi desteklenir; bu durumda bağımsız
iddia kapsamı sıfırdır. Serbest metinden otomatik ve genel bir iddia çıkarımı yoktur.

Sonuçlar:

- `verified`: bildirilen girdi için bağımsız statik hesap beklenen sonuçla eşleşti;
- `refuted`: bağımsız hesap başka değer üretti; karşı örnek kaydedildi;
- `unsupported`: gerekli makine/araç/veri/komut desteği veya bütçe yok; değer tahmin edilmedi.

`verified` tüm fonksiyonun eşdeğerliği, orijinal kaynak kodu, prototipin doğruluğu,
programın bütün davranışı veya gerçek yürütme gözlemi değildir. ABI açık bir
önvarsayımdır. `overall_goal_verified=false`, `unstructured_text_verified=false`
ve genel `partial` / `goal_verified=false` korunur. Ham model Critic değerlendirmesi
değiştirilmez; ayrı `effective_critic_assessment`, çürütülen son iddiada
`insufficient`, yalnız kapsamlı sayısal eşleşmede `scoped_claims_verified`, diğer
durumlarda `unverified` olur. Genel bir `sufficient` ispatına yükseltilmez.

## Bağımsız yöntem

`rea_claim_machine.py`, hedef ELF'in gerçek baytlarından section/symbol tablosunu
okur ve fonksiyonun tekil entry/file-offset/byte aralığını çıkarır. Hedef SHA256'sı
yeniden kontrol edilir. Ghidra pseudocode'u, modelin formülü veya bilinen örnek
adı doğruluk oracle'ı değildir.

`rea_claims.py`, SHA256 ile pinlenen yerel objdump'u sabit argv ile mevcut
StaticAnalysis native guard üzerinden çalıştırır. Decoder metnindeki bütün komut
adresleri ve baytları ELF gövdesiyle birebir eşleşmelidir; sıfır baytlar da
disassemble edilir. Sınırlı x86 yorumlayıcı yalnız izinli register/özel stack
işlemlerini, 32-bit aritmetiği, karşılaştırmayı ve doğrudan dalları hesaplar.
Modelden Python, shell, ifade kodu veya çalıştırılabilir script alınmaz.

İlk sınırlar: little-endian ELF64 x86-64 EXEC/DYN, 16 MiB hedef, 4096 bayt
fonksiyon, 512 decoded instruction, 4096 evaluation adımı, 512 bayt özel stack,
run başına 16 değerlendirme. Bilinmeyen register/stack, dış/global memory,
syscall/call, dolaylı kontrol akışı, desteklenmeyen komut, belirsiz/stripped
symbol veya loop sınırı `unsupported` olur. PE, ARM, çok parametreli/float
ABI ve genel kaynak eşdeğerliği bu dilimde uygulanmadı. Analiz hedefleri hiç
çalıştırılmadı; trace alanları **statik değerlendirme adımlarıdır**, guest/CPU trace değildir.

## Orkestrasyon, izin ve kalıcılık

Yeni bir scheduler/store yoktur. Mevcut registry'ye dar, read-only
`core.claim_verify` işlemi eklendi. Anahtar `claim/{source_decision_id}/{index}`;
source karar, iddia içeriği, causal referanslar ve target kimliği doğrulanır.
Claim referansları kararın görünür referanslarının alt kümesi olmalıdır.
Decoder dosya kimliği configuration/operation üzerinden sabitlenir; değişirse
resume/yürütme güvenli biçimde reddedilir.

`claim_verdict` SQLite kanıtında kaynak karar/rol, girdi/iddia/değer, durum,
target SHA, entry/file offset/code hash, decoder path/hash, disassembly/hash,
bounded step adresleri/hash ve sınırlamalar yer alır. Karar ve kaynak kanıtlar
provenance parent'larıdır. RunCoordinator receipt'i tamamlanmış kontrolü resume'da
yeniden yürütmez. Native Ghidra lease/fencing/unknown kuralları değişmedi.

Doğrulama kanıtları sonraki model snapshot'larına girer. İlk karşı örnekten sonra
Critic'e **run başına en fazla bir** ek değerlendirme verilir; mevcut çağrı/token/
süre bütçesinden review ve bir olası format düzeltmesi karşılanamıyorsa atlanır.
Tekrarlanan yanlış iddia yeni sonsuz döngü başlatmaz. Deterministik karşı örnek
modelin kabul etmesine bağlı değildir ve raporda korunur.

Şema genişlemesinin açığa çıkardığı 8192 bağlam regresyonu da giderildi:
Critic/analyst-review için son gerçek tool result, zorunlu causal kayıtlarla
birlikte trimming sırasında korunur. Input bütçesi artırılmadı.

## Otomatik testler

Başlangıç **739/739**. İlk geniş koşum **757/758** idi: IDA mock Critic'inin
tool result'u küçük bağlamdan düşüyordu. Bu fixture'ı gevşetmek yerine context
seçimi düzeltildi ve ayrı regresyon eklendi. Final **53 pakette 759/759** geçti.

20 yeni test; gerçek derlenmiş ELF/objdump, **O0 ve O2'de 48 ayrı input/formül
karşılaştırması** (signed sınırlar dahil), 15/18 karşı örneği, yanlış ABI/tip/
shell alanı, foreign/tampered referans, decoder değişimi, missing symbol/decoder,
syscall, bilinmeyen veri/flag, bozuk ELF/decode, loop/bütçe/cancel ve receipt
idempotency'yi kapsar. Bu testler derlenen hedefleri çalıştırmaz. Ayrıca gerçek
test-worker SIGKILL sonrası decoder dispatch'i ve verdict satırı bir kez kaldı.
Bu otomatik ajan testi scripted model kullanır; canlı LLM kabulünden ayrıdır.

## Son kaynakla canlı kabul

LM Studio **gemma4-12b**, context 16384, output 1024, reasoning off;
`/v1/chat/completions`. Ghidra **12.1.4**, independent GNU objdump **2.46**.
Mevcut adapterlerle üç gerçek ELF işlendi:

| Örnek | RUN_ID | Ghidra kanıtı | verified / refuted | Model / decoder çağrısı |
|---|---|---|---|---|
| arithmetic | `1a5e3a74a249482fb4422bc911781b3e` | #38 | 3 / 2 | 6 / 5 |
| branch | `9ca2a142e84a45b8a497de2fbb6e595c` | #38 | 6 / 4 | 5 / 10 |
| loop | `f3a83c010cff479dbf21bbcec8e77f42` | #34 | 2 / 4 | 6 / 6 |

Arithmetic'te modelin 0 iddiaları #43/#45 ile çürütüldü, `transform(4)=19`
#65/#67/#76 ile doğrulandı. Branch'te 0/1 iddiaları #43/#45/#47/#49 ile çürütüldü;
`classify(2)=-1`, `classify(8)=17` bağımsız olarak doğrulandı. Yeni model
yanıtları değiştirilmedi; bu yanlış typed sonuçlar gerçekten modelden geldi.

Loop'ta önceki gerçek `d7541ac1ae394a81a9f1e218ff990e32` Critic #55'in
`checksum(3)=15` cümlesi, **aynı orijinal ELF SHA256'sı** doğrulandıktan sonra
açıkça etiketlenmiş historical import ile typed claim'e aktarıldı. Bu genel
prose extraction veya yeni kendiliğinden model çıktısı diye sunulmaz. Özgün
rationale, kaynak run/evidence ve rapor hash'i import kanıtında korundu.

Yeni bağımsız verdict **#39**, 15'i çürüttü ve **18** buldu (receipt **#40**).
Planner/Analyst'in 15 tekrarları #41/#43 ve analyst-review tekrarı #67 ile ayrıca
çürütüldü. Gerçek Critic'in typed 18 iddiaları #69/#74 ile doğrulandı; Critic
karşı örnek kanıtlarına atıf yaptı.

**Kalan gerçek hata:** Son loop Critic'i sayısal claim'i 18'e düzeltmesine rağmen
serbest rationale içinde hâlâ “toplam 15; decompiler hatası” açıklamasını üretti.
Bu yorum doğru/bağımsız doğrulanmış sayılmaz. Ghidra'nın gösterdiği döngü ile
18 hesabı uyumludur; modelin hatalı yorumu bir Ghidra kusuruna kanıt değildir.
Sistem doğru 18 değerini ayrı bağımsız kanıt olarak sunar; tüm prose'u düzeltmiş
veya doğrulamış olduğu iddia edilmez. Sonraki genişleme typed claim kapsamı/
metin tutarlılığı olabilir; bu görevde kırılgan doğal dil heuristiği eklenmedi.

Loop'ta #39 verdict/#40 receipt tamamlandıktan sonra yalnız test REA worker'ı
SIGKILL aldı. Önceden tamamlanan Ghidra ve claim görevleri aynı RUN_ID ile
tekrar çalışmadı; önceki kanıt satırları birebir korundu. Her üç tamamlanmış run
iki kez daha resume edildi: evidence/tasks/attempts/checkpoints/imports ve
bütçe hash'leri, gerçek model/araç/decoder çağrı sayıları değişmedi. Her örnekte
tek Ghidra çağrısı ve pozitif test-owned native cleanup vardır. Önce kendi Ghidra
havuzu drain edildi; sürmekte olan Ghidra çağrısı kesildiği iddia edilmez.

Bağlam düzeltmesinden önceki üç başarılı canlı koşu da `live/` altında korunur;
final kanıt yerine yukarıdaki `live-final/` kullanılır.

## Kullanım ve korunmuş sınırlar

Özellik geliştirme goal/LLM akışında otomatik çalışır; raporda `claim_validation`
ve kanıt listesinde `claim_verdict` görülür. GUI'nin mevcut JSON/provenance
okuyucusu bu alanları gösterir; bu turda yeni canlı KDE GUI kabulü yapılmadı.
Yeni doğrulayıcı belirli model veya örnek ismine bağlı değildir.

```bash
python3 -B tests/test_claim_validation.py
python3 -B tests/claim_validation_live.py --work /absolute/new/private-test \
  --engine /absolute/development/rea-engine --ghidra-install /absolute/existing/ghidra \
  --model gemma4-12b --archive-report /absolute/original-loop/final.json \
  --archive-target /absolute/original-loop/sample.elf
```

Tarihsel rapor/target çifti, explicit import testine ait, aynı SHA256'lı bilinen
zararsız örnek olmalıdır. Ürün akışı bu arşive ihtiyaç duymaz. Mevcut eski
RUN_ID'lerin source/config pin'i gevşetilmedi; offline eski raporlar korunur.
Canlı bulut/Windows/VM testi bu kapsamda yapılmadı. 0.4.0, VM/Proxmox/ağ/snapshot,
IDA/SSH servisleri ve Procmon değiştirilmedi; GitHub push/release yapılmadı.
