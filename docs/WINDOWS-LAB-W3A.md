# W3-A — Windows servislerinden IDA MCP analizi ve recovery

2026-11-03. Başlangıç `31a7ac3`, dal `feat/local-orchestration-core`, temiz ağaç.
W2b-B'nin kalıcı `REA-Lab-*` çiftine veya REHKC 0.4.0'a kurulum yapılmadı.
Bu dilim ayrı demand-start `REA-Test-*` çiftlerinde doğrulanan `ida-read-v1`
profilidir. İşletim sistemi, SSH, IDA MCP, IDA GUI, Scheduled Task, tünel ve
Proxmox yapılandırması değiştirilmedi. [Makinece okunabilir kanıt](WINDOWS-LAB-W3A-EVIDENCE.json).

## Uygulama ve sınırlar

`rea_lab_windows_backend.py` mevcut `IdaProvider` ve `registry_for` üzerinden
`analysis.ida_functions`, `analysis.ida_disassemble`, `analysis.ida_pseudocode`
ve `analysis.ida_xrefs` işlemlerini kaydeder. Mevcut hash işlemi kalır.
LLM şeması seçili Worker'ın kayıtlı analiz işlemlerine daraltılır. Aynı
Operation/Authority, scheduler, LabStore, EvidenceStore ve TaskStore kullanılır.

Operatör yalnız loopback MCP endpoint'i, onaylı hedef SHA256'sı, literal
Windows database yolu ve mevcut instance kimliğini seçer. SHA'dan instance'a
pin işlemden önce `list_databases` ile kontrol edilir. `execute_python` sadece
`rea.ida-read/1` incelenmiş şablonu ve doğrulanan literal prosedür ile çağrılır.
Şablon içinde `db.sha256` tekrar kontrol edilir, cevap yolu ve tipleri
doğrulanır. Model endpoint, path, database, Python veya komut seçemez.
Op'lar read API kullanır; engine cache ve belirsiz uzak tamamlanma nedeniyle
mevcut native `temporary` recovery sınıflandırması korunur.

IDA endpoint `http://127.0.0.1:8737/mcp` Windows servisinin kendi loopback'idir.
Kubuntu `:18737` tüneli bu Windows analiz yolunda kullanılmaz. Servis hesabı
Session 0'da gerçek initialize, tools/list, reference, list_databases ve
sınırlandırılmış execute_python çalıştırdı. Bir TCP/405 cevabı başarı sayılmaz.
IDA/MCP/GUI süreçleri borrowed'dur, Job Object'e alınmaz. REA database açmaz,
kapatmaz, kaydetmez, patch etmez. Sadece kendi Streamable HTTP MCP session'ını
kapatabilir. Ayrı REA profilleri veya başka IDA istemcileri için dağıtık kaynak
broker'ı yoktur; bu testler ortak database üzerinde eşzamanlı çalıştırılmadı.

Özel Python 3.11.9 runtime, `-I -S -B`, manifest hash'i ve mevcut NTFS ACL
kurallarıyla kullanılır. Yeni Python paketi gerekmedi; stdlib `http.client`
ve mevcut bounded Streamable MCP kullanıldı. SeChangeNotifyPrivilege dışında
yeni token yetkisi gerekmedi. Global Python ve IDAPython değişmedi.

## Kubuntu yolu ve kimlik

`rea_lab_ssh_transport.py` seçili özel W1 operatör kaydından mevcut SSH
kimliği/host key pin'ini alır. W1 PowerShell inventory sözleşmesi değişmedi;
metadata durumları runtime başarısı olarak yükseltilmedi. Ayrı `rea.lab-ssh-client/1`
enrollment, yeni service root, SCM manifest SHA, relay kaynak SHA, yerel
Windows client profil SHA, Worker UUID, machine UUID ve Worker manifest SHA
pin'lerini tutar. W1 lab/machine kimliğiyle Worker'ın kendi kimliği ayrı alanlardır.

Yol: **Kubuntu RunCoordinator → pinned SSH → sabit Windows relay → HMAC/nonce/fence
ile Control named pipe → Executor → Windows loopback IDA MCP**. Relay yalnız
Lab RPC veri şemalarını geçirir; shell, Python, servis kontrolü ve serbest
path RPC'si yoktur. Sabit Windows bootstrap kendi profili/manifest'i ve kod
hash'lerini kontrol eder. Windows tarafında reply MAC doğrulanır; SSH hop'u
host key ile doğrulanır. HMAC anahtarı Windows özel istemci profilinden
çıkmaz. Yeni ağ listener'ı, firewall veya port kuralı yoktur. SSH kesilmesi
uzak işin durduğunun kanıtı değildir; otomatik native replay yapılmaz.

## Kanıt ve gerçek sonuçlar

Her tamamlanmış sonuç Worker/machine/run/task/operation/session, giriş ve
artefakt SHA256, servis SID ve installation fingerprint'i taşır. IDA observation
ayrıca borrowed instance, template sürümü/işleme özgü hash, kaynak hash'i,
server/protocol/reference ve target/path doğrulamasını taşır. `ida_mcp_call`
journal olayı reviewed çağrının başlangıcını ve cevap alındıysa tamamlanmasını
ayrı kaydeder; server tarafından imzalı bağımsız completion receipt değildir.
İstemci kaynak/oturum, template, database ve result/observation bağını
doğruladıktan sonra mevcut atomik receipt → provider observation → tool result
import'unu kullanır. Aynı Operation ID yeniden dispatch edilmez.

Bilinen Notepad SHA256 `baefafd4c558e8ec66a5772b8ac8dc18d51789ccaf97be5fc66cd63a71caf75c`,
instance `d5f62e1e51f5`, adres `0x14000ad5c` ile:

| Windows Executor okuması | Gerçek çıktı |
|---|---|
| Functions | 505 fonksiyon |
| Disassembly | 7627 karakter |
| Hex-Rays pseudocode | 4588 karakter |
| Entry xrefs | 2 gelen, 1 giden |

Her okuma bir dispatch ve bir tamamlanmış execute_python içerdi. Windows
servis Worker'ının gerçek sonucu Kubuntu SQLite'da ayrı receipt, observation
ve tool_result olarak kaydedildi. Binary çalıştırılmadı. IDA iç analiz/cache'i
salt okunur API çağrılarıyla güncellenebilir; kullanıcı database'i kaydedilmedi.

Gerçek Gemma4 (`gemma4-12b`, LM Studio `/v1/chat/completions`, local/no credentials)
Planning/Analysis/Critic çalıştı. İlk promptta model araç adını sembole ekledi;
IDA bu sorguyu reddetti. Critic başarısızlığa atıf yaptı ve Planner gerçek
fonksiyon envanteriyle farklı yol denedi. İkinci koşumda tam literal JSON
adres örneği verildi; gerçek pseudocode, xref ve disassembly sonuçları
üretildi. Bu iki koşum `insufficient` kaldı. İkinci koşumun Critic'i kısa
model alıntılarını native truncation ile karıştırdı; ham provider
`truncated=false` döndürmüştü. Son kaynakla, alıntı ile native çıktı sınırını
ayırt eden prompt kullanıldı. Run `aba2b0b8106845269a4979eda83193e5` içinde
pseudocode receipt/observation/result **32/33/34**, xref **40/41/42**.
Critic **34 ve 42**'ye dayanarak bu dar incelemeyi `sufficient` değerlendirdi.
Karar değiştirilmedi ve statik çıktı işlevsel eşdeğerlik kanıtı sayılmadı.

Kontrollü Control kesintisinde gerçek native iş `running/native_dispatch`
sonrasında Control durdu, Executor'ın doğum kimliği aynı kaldı. Receipt
Control process exit'inden sonra tamamlandı. Yalnız kendi Kubuntu client'ı
SIGKILL edildi; aynı RUN_ID/OPERATION_ID ile resume mevcut sonucu getirdi.
Önceki SQLite kanıtları korundu, native dispatch/TaskStore attempt **1**.
Tekrarlanan resume mevcut evidence, task ve import satırlarını değiştirmedi.
Son Control recovery run `47dde3e454e5492a9226feff5e228633`; resume'da
receipt **2**, provider observation **3**, tool result **4**.

Executor kesintisi run `76c9fee6e840414fa4ec45f476a9d68e`: gerçek IDA görevi
`running` ve `execute_python` başlangıç audit'i görüldükten sonra yalnız
test Executor'ı kesildi. Yeni Executor aynı operation'ı `unknown` buldu;
final receipt yoktu ve tekrar submit ikinci dispatch üretmedi. Kubuntu
`--resume` reconciliation bekledi; SQLite task `unknown`, attempts **1**.
Başlangıç audit'i uzak sunucunun isteği ne ölçüde işlediğini kanıtlamaz.
Belirsiz işlem tamamlanmış sayılmadı; shared IDA'ya durdurma uygulanmadı.

Gerçek yanlış target SHA, stale fence ve yanlış pipe SID reddedildi. Bozuk
receipt kopyası mevcut gerçek paketten test edildi; asıl kayıt değişmedi.
Farklı instance pin'i gerçek MCP listesinde, mevcut Kubuntu tünelinden
`execute_python` çağrısından önce reddedildi; bu son negatif vaka ayrı
olarak raporlanır ve Windows service-context testi sayılmaz.

Linux baseline **482**, son koşum **505 / 34 suite**: 23 yeni sözleşme ve
simülasyon testi. Gerçek Windows foreground **18 native/API + 1 açık hata
enjeksiyonu**, mevcut Windows SCM regresyonu **12** senaryo ve ikinci SSH
doğrulaması olarak ayrı sayılır. Foreground test harness'ında bir ara koşumda
çocuk kimliği JSON dosyasını yazım tamamlanmadan okuma yarışı görüldü;
test artık geçerli JSON'u sınırlı bekler, ürün kodu değiştirilmedi.
Gerçek POSIX IDA/Ghidra run `1d67ef6d62d3439ba83d9ed559441306`, aynı Executor,
iki doğrulanmış receipt, motor başına bir dispatch ve yalnız test Executor'ının
normal drain ile kapanmasıyla geçti. Windows ve POSIX testleri aynı borrowed
IDA üzerinde çakışan analiz işlemleri başlatmadı.

## Kullanım ve üretime geçiş

Yeni test profili için `tests/windows_ida_service_driver.py --help`, gerçek
kanıt/çalıştırma adımları için `tests/windows_ida_client_live.py --help`,
yalnız kendi test kayıtlarını kaldırmak için `tests/windows_ida_recovery_driver.py
... cleanup`. Araçlar mevcut pinned SSH profili ve onaylı Windows Python
yolunu ister; IP, kullanıcı ve anahtar yolu koda yazılmaz. `client.json`
0600 ile oluşturulur; bu, HMAC key dışa aktarma dosyası değildir.

```bash
python3 app/rea_llm_orchestration.py "$approved_input" --state "$evidence_db" \
  --lab-config "$enrolled_w3_profile" --durable --provider lmstudio \
  --base "$lm_studio_base" --model gemma4-12b --context 16384 \
  --goal 'Inspect the approved exact IDA function and cite native evidence.'
```

Devam etmek için aynı yapılandırma ve goal ile `--resume RUN_ID`. Bu komutlar
çalışan ve açıkça enrolled yeni W3 profili gerektirir; kalıcı W2b-B çifti
hash-only kalır. Test servislerini kaldırmak journal/runtime/artefaktı silmez.

Üretim migration'ı bu fazda uygulanmaz. Ayrı bakım adımında önce eski
configuration/code/receipt pin'leri ve client enrollment envanteri alınır;
drain ve belirsiz işlemler ayrı kaydedilir. Tutarlı offline SQLite/artefakt
yedeği ve ACL/secret korunumu doğrulanır. Yeni runtime farklı root'ta staging
edilir, eski receipt ve resume uyumu kopyada doğrulanır; aynı journal'a iki
writer bağlanmaz. Eski durable run'lar yeni code/manifest altında otomatik
replay edilmez. Açık cutover ve geri dönüş planı olmadan ImagePath/hesap/
enrollment değişmez; doğrulanmış yeni kanıtlar rollback'te silinmez.

## W3-B

İlk hedef TShark offline: önce gerçek metadata ve sürüm/CLI uyumu, sonra onaylı
pcap için hash, sabit `-r`/fields şeması, exit/output limiti, Job cleanup ve
receipt/resume. Araç yoksa `unavailable`; live capture, driver ve GUI ayrı
yetki gerektirir. Windows stdio MCP ve Ghidra/Java süreç yönetimi ayrıca
test edilmelidir. Bu faz Windows Ghidra veya genel uzaktan komut yüzeyi sunmaz.

İzole W3 servis kayıtları kaldırıldı; yeni özel journal/receipt/artefaktlar
korundu. Salt okunur son kontrolde mevcut beş Python/IDA süreç kimliği,
kalıcı REA servis ayarları/PID'leri, SSH metadata'sı ve borrowed IDA instance'ı
aynı kaldı. Kalıcı journal'a yazılmadı. Reboot, interaktif logoff veya güç
kaybı testi yapılmadı; GitHub'a push/release yok.
