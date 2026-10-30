# Resmî IDA MCP — statik sağlayıcı entegrasyonu

Takip geliştirmesi: [Critic xref önerisi, kontrollü yeniden planlama ve güncel testler](IDA-CRITIC-FOLLOWUP.md).

2026-10-30. Başlangıç: `feat/local-orchestration-core`, temiz HEAD `fb29d3e`.
Faz 3A raporu ve mevcut kaynaklar incelendi; önceki commit'ler korundu.
Bu geliştirme Faz 3B dinamik yürütmesini başlatmaz.

## Mimari ve sınırlar

Mevcut Ghidra bağlantısı `rea_mcp.py` içindeki stdio MCP ve
`rea_analysis_session.py` içindeki exclusive session lease üzerinden çalışıyor.
`AgentTools`, radare2/RetDec ve Ghidra işlemlerini mevcut scheduler'a sunuyor.
`LlmAnalysis` planlayıcı, analist ve bağımsız eleştirmen kararlarını JSON Schema
ile doğruluyor; kararlar ve sonuçlar run/target kapsamlı SQLite kanıt deposunda.

Yeni `rea_mcp_http.py`, resmî Hex-Rays sunucusuna Streamable HTTP ile bağlanır:
initialize/initialized, oturum header'ı, JSON ve POST SSE yanıtı, request ID
doğrulama, süre/byte sınırı, iptal bildirimi ve DELETE ile oturum bırakma.
Redirect/proxy veya otomatik istek tekrarı yoktur. Session 404 halinde eski
kimlik geçersizleşir; tamamlanmamış araç otomatik tekrar çalıştırılmaz.
Varsayılan yalnız loopback; uzak bağlantı ayrıca açıkça izin verilmiş ve TLS
doğrulamalı HTTPS olmalıdır. SSH tüneli kurma/değiştirme bu istemcinin işi değildir.

`rea_ida.py` operatörün hash → uzak veritabanı yolu kaydını kullanır. Model
endpoint, veritabanı yolu/kimliği, Python, import veya komut seçemez. İzinli işlemler:

| İşlem | procedure | Kapsam |
|---|---|---|
| `ida_functions` | boş string | En fazla 1000 fonksiyon; açık truncation bayrağı |
| `ida_disassemble` | tam sembol veya hex adres | Bir fonksiyon; en fazla 32768 karakter |
| `ida_pseudocode` | tam sembol veya hex adres | Hex-Rays metni; en fazla 32768 karakter |
| `ida_xrefs` | tam sembol veya hex adres | Fonksiyon giriş adresine/ondan en fazla 256'şar referans |

Her sorgu öncesinde `db.sha256` yerel hedef hash'iyle karşılaştırılır. Sonuçta
hash ve normalize Windows yolu yeniden kontrol edilir. Fonksiyon nesnesi aynı
`execute_python` çağrısında alınır; `get_name/get_disassembly/get_pseudocode`
metotlarına adres yerine **func_t** verilir. Xref sorguları adres alır. Canlı
0.5.1 sunucusunda doğrulanan alanlar `XrefInfo.from_ea/to_ea`dır; reference
örneklerindeki `frm/to` bu sürümde geçerli değildir.

Uç nokta başına `flock`, seçim ve sorgu boyunca tutulur; scheduler ayrıca `ida`
kaynak anahtarıyla aynı run'daki çakışmaları sıralar. Bağımsız Ghidra/radare2
işleri paralel kalabilir. Tüm REA süreçleri aynı private `state_dir` kullanmalıdır.
REA dışındaki IDA istemcileri bu yerel lease'e tabi değildir; her execution'da
explicit `instance_id` ve hash kontrolü bu nedenle ayrıca korunur.

Varsayılan yalnız mevcut attached/current veritabanı ödünç alınır, kapatılmaz.
`allow_open=true` yalnız operatörün kayıtlı yolu için yeni handle/worker açmaya
izin verir; `set_current=false`, `gui=false`. REA yalnız kendisinin açtığı handle'ı
bırakır. `save_database`, patch/rename/comment/type değişiklikleri sunulmaz.
Resmî sunucunun autoanalysis/decompiler/cache/flush davranışı nedeniyle analiz
okuması IDA'nın tüm iç durumunun bit düzeyinde değişmezliği anlamına gelmez.

Uzak open/execute/close öncesinde fsync edilmiş uncertain işareti bırakılır.
Başarılı final yanıt veya sıradan final API hatası işareti kaldırır. Bağlantı
kopması, timeout/cancel veya belirsiz yanıt işareti korur ve yeniden kullanım
reddedilir. Best-effort MCP iptal bildirimi remote native işlemin durduğunun
kanıtı değildir. REA dışarıdaki IDA GUI sürecini öldürmez. Operatör uzak işlemin
tamamlandığını doğrulamadan bu işaret temizlenmemelidir.

## Ajanlar, kanıt ve karşılaştırma

`AgentTools(..., ida_provider=provider)` opt-in'dir. Normal masaüstü başlatıcısı,
mevcut fallback, Ghidra exclusive lease ve Sandbox Manager NIC'siz politikası
değiştirilmedi. IDA yapılandırılmadığında varsayılan karar şeması aynı kalır.

IDA sonuçları `static_provider_observation` olarak SQLite'a yazılır; ebeveyn,
analistin gerçek model kararına bağlanır. Kaynak/endpoint/server sürümü, Domain
reference sürümü/hash'i, sorgu şablonu hash'i, hedef hash'i, veritabanı instance
kimliği, adres, truncation ve sınırlı doğrulama bilgileri saklanır. Sonraki
`tool_result` bu kanıt ID'sini taşır. Critic bu bulguları ve provenance'ı görür.
Araç metni güvenilmeyen veri, model yorumu doğrulanmamış hipotez olarak kalır.

`compare_static_findings` aynı hedef ve aynı sanal adresteki IDA/Ghidra pseudocode
bulgularını kanıt ID'leriyle eşleştirir. Adresin sağlayıcı raporundan mı, istekten
mi geldiği açıkça kaydedilir. Farklı image base için otomatik eşleme yoktur.
Metin benzerliği veya iki decompiler'ın anlaşması davranışsal eşdeğerlik ispatı
olarak sunulmaz; bağımsız doğrulama hâlâ gereklidir.

## Kullanım

Normal 0.4.0 kurulumuna dosya kopyalamadan, repo kaynaklarından çalıştırılır.
Önceden hazırlanmış tünel ve IDA veritabanı gerekir. Örnek operatör JSON'u:

```json
{
  "endpoint": "http://127.0.0.1:18737/mcp",
  "targets": {
    "baefafd4c558e8ec66a5772b8ac8dc18d51789ccaf97be5fc66cd63a71caf75c": "C:\\Windows\\System32\\notepad.exe"
  },
  "state_dir": "/absolute/private/rea-ida-state",
  "allow_open": false,
  "timeout": 45
}
```

Hash yalnız bu testteki Notepad sürümüne aittir; başka binary için gerçek SHA256
ve doğru uzak yol kaydedilmelidir. Registry kayıtlı hash ile eşleşmeyen hedef
ağ isteği gönderilmeden reddedilir. Varsayılan native Python süresi 30 saniye,
HTTP bütçesi 45 saniyedir; yeni veritabanı için operatör toplam HTTP bütçesini
en fazla 360 saniyeye ayarlayabilir. Master deadline/cancel ayrıca uygulanır.

```bash
python3 app/rea_llm_orchestration.py /absolute/local/notepad.exe \
  --state /absolute/private/analysis.sqlite \
  --engine /absolute/verified/package/app/rea-engine \
  --ida-config /absolute/private/ida.json \
  --provider lmstudio --base http://127.0.0.1:1234 --model YOUR_LOADED_MODEL \
  --goal 'Inspect the observed function at 0x14000ad5c using IDA; compare Ghidra evidence.'
```

Native Ghidra araç ortamı önceden hazırlanmış olmalıdır; canlı probe mevcut
paketin tool_environment'ını yalnız okuyup çalışma verisini ayrı dizine yönlendirir.
Bulut/OAuth taşıması değiştirilmedi; bu test yalnız yerel modeli kullanır.

## Doğrulama ve gerçek sonuçlar

**226 eski + 31 yeni = 257 otomatik test başarılı.** Başlangıç turunda iki
loopback HTTP testi Codex ağ izni verilmeden socket açamadı; izin sonrasında
yeniden ve final regresyonunda geçti. Bu ortam kısıtı kod regresyonu sayılmadı.
Yeni testler JSON/SSE/session/404/redirect, kopma/timeout/iptal ve monitor
temizliği, hedef/veritabanı seçimi, malformed çıktı, eşzamanlı lease,
quarantine, güvenilir şablonlar, opt-in şema ve SQLite ebeveyn bağlarını kapsar.
Standart kütüphane kullanılır; yeni paket veya global bağımlılık kurulmadı.

Gerçek Kubuntu → SSH tüneli → Windows statik IDA laboratuvarı sonucu:

| Test | Doğrulanmış sonuç |
|---|---|
| MCP initialize / tools/list | Sunucu `ida`, MCP sürümü `20261028.0.3`, protokol `2025-03-26` |
| Domain reference | Canlı sunucu `0.5.1` bildirdi; sorgu ve reference hash'leri saklandı |
| Database | Notepad, instance `78b69c1f90a3`; mevcut GUI attach aynı ID, recovery `none`, yeni worker yok |
| Hedef kimliği | SHA256 `baefafd4c558e8ec66a5772b8ac8dc18d51789ccaf97be5fc66cd63a71caf75c`, 201216 byte |
| Fonksiyon envanteri | 505, truncation false |
| WinMain `0x14000ad5c` | 7627 karakter disassembly; 4588 karakter Hex-Rays pseudocode; ikisi de kesilmedi |
| Xrefs | Fonksiyon girişine 2 gelen, girişten 1 giden; yalnız giriş adresi kapsamı |
| Ghidra | Aynı yerel hash/adreste gerçek Ghidra 12.1.4 pseudocode okundu |
| Temizlik / immutable kaynak | Yeni Ghidra süreçlerinin kapanması doğrulandı; yerel hedef hash'i değişmedi; IDA GUI açık bırakıldı |

IDA Pro 9.5, XRefer 1.0.4 ve özel Python 3.13 ortamı kullanıcının önceden
doğruladığı laboratuvar envanteridir; bu görev bunları yeniden kurmadı veya
ayrı ayrı sürüm sorgusuyla doğrulamadı. XRefer'a özel bir araç bu adaptöre eklenmedi.
HTTP yanıtının Python server banner'ı IDA'nın gömülü Python sürümü yerine geçmez.

Gerçek ajan akışı: **LM Studio `gemma4-12b`**, loopback
`http://127.0.0.1:1234/v1/chat/completions`; yerel kimliksiz taşıma, 16384
context budget, 1024 output token sınırı. Planning/Analysis/analyst-review/Critic
aynı model sunucusunu kullandı; toplam 8 kabul edilmiş model kararı.

İlk planlayıcı ve analist prosedür alanına operation adı içeren uydurma etiket
yerleştirdi. IDA/Ghidra bunları gerçek API hatasıyla reddetti (evidence 21/23).
Critic bu hatalara atıf yaptı (34); ikinci plan ve analist gerçek
`0x14000ad5c` adresine geçti (38/40). IDA provider kanıtı 45, tool sonucu 46;
Ghidra sonucu 48; karşılaştırma 51. Son Critic kararı 59 doğrudan **46/48/51**
kanıtlarına atıf yaptı. Bu, **hatalı parametrenin gerçek LLM tarafından
düzeltilmesidir**; farklı motor/analiz stratejisi icat edilmiş gibi sunulmaz.
IDA ve Ghidra görevleri aynı scheduler turunda bağımsız başlatıldı; IDA
tamamlanırken Ghidra çalışmaya devam etti.

Model verdict'i hâlâ `insufficient`, `goal_verified=false` ve run `partial`:
iki tur bütçesi sonunda Critic ek xref önerdi; üçüncü tur açılmadı. Xrefs ayrı
doğrudan canlı adaptör testiyle doğrulandı, bu son model önerisinin scheduler
tarafından çalıştırıldığı iddia edilmez. Modelin WinMain davranışı hakkındaki
yorumu bağımsız dinamik doğrulama değildir.

Canlı koşumun son proof raporlaması önce transport objesini string varsaydığı
için TypeError verdi. Analiz ve SQLite kayıtları tamamlanmıştı; rapor üretimi
düzeltildi, regresyon testi eklendi ve proof **aynı kaydedilmiş gerçek kanıtlardan**
yeniden çıkarıldı. Bu işlem yeni model kararı veya yeni analiz gibi sayılmadı.
Artefaktta ilk raporlama hatası ve düzeltme bilgisi korunur.

Canlı yeni headless worker oluşturma ve onun son lease'ini kapatma denenmedi;
mevcut kullanıcı veritabanına gereksiz yaşam döngüsü mutasyonu yapılmadı. Bu
yolların testleri mock sözleşme testidir. Canlı tünel koparma/remote timeout da
özellikle tetiklenmedi; bunlar yerel simüle HTTP sunucusu ve unit testlerle
doğrulandı. Uzak native timeout'unda GUI'yi öldürmeden completion kanıtı elde
etme sınırlaması quarantine ile açık bırakılır.

Eklenen kaynaklar: `app/rea_mcp_http.py`, `app/rea_ida.py`.
Entegrasyon: `app/rea_agent_tools.py`, `app/rea_llm_orchestration.py`.
Testler: `tests/test_ida.py`, `tests/ida_live_probe.py`; yeni unit suite gelecekteki
CI test listesine eklendi. Bu görevde release/build/push akışı çalıştırılmadı.

Regresyon ve canlı test sonuçları görev çalışma dizinindeki
`../orchestration-ida/` altında ayrı saklanır. `tests/test_ida.py` simüle MCP/IDA
verileriyle sözleşme testidir; Windows veya gerçek LLM başarısı değildir.
`tests/ida_live_probe.py` ise opt-in gerçek HTTP/model/SQLite/scheduler testidir;
ağ/model başarısızlığı ayrı `live_status` olarak raporlanır.

Resmî kaynaklar: [Hex-Rays MCP kaynak sözleşmesi](https://github.com/HexRaysSA/ida-mcp/blob/main/ida_mcp/mcp.py),
[Streamable HTTP protokolü](https://modelcontextprotocol.io/specification/2025-03-26/basic/transports).
Canlı sunucunun `tools/list` ve `reference` yanıtları sürüm için birincil kanıttır;
upstream main içeriği kurulu sürümün aynısı varsayılmadı.

## Sonraki aşama

Faz 3B ayrı disposable Linux konuğu, güvenilir GuestChannel ve gerçek trace
toplama işidir. Proxmox VM 116 statik IDA laboratuvarıdır; sandbox registry'ye
kaydedilmez. Bu görevde executable çalıştırma, VM/ağ/SSH yapılandırması,
Proxmox API değişikliği, masaüstü kurulum güncellemesi veya GitHub push yapılmaz.
