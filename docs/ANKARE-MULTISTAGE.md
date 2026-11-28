# AnkaRe — Çok fonksiyonlu bütünleşik analiz kabulü

2026-11-20. Dal `feat/local-orchestration-core`, HEAD `4a328ed`.
Çalışma ağacındaki önceki değişiklikler korundu. Commit/push yapılmadı.
Önceki rapor: ANKARE-CONTEXT-LIFECYCLE.md.
Kanıt kökü: `work/ankare-multistage-20261120/`.
Makine tarafından okunabilir manifest: ANKARE-MULTISTAGE-EVIDENCE.json.

## Karar

**Altyapı modelsiz kabulü geçti; gerçek uçtan uca kabul tamamlanmadı.**
Tek canlı RUN_ID: `ebd90ab7133b4e4faef8979912865b03`.

Gerçek sıra: Planner → altı Ghidra decompile → Analysis → **admission reddi**.
Analysis Review, Critic ve canlı binary claim doğrulaması başlatılmadı.
Workflow `paused`; `goal_verified=false`. Sonuç başarıya çevrilmedi.
İki inference kullanıldı; kalan iki çağrı hakkı retry/repair amacıyla harcanmadı.

## Uygulanan tek paket

- `rea_task_contract.py`: opt-in `rea.analysis-task-contract/2` ile altı
  `observation_procedures`, üç sayısal `functions` yükümlülüğünden ayrıldı.
  /1 oluşturma ve doğrulama davranışı korunur. Diğer görevlerin motor seçimi
  Ghidra'ya sabitlenmedi. Yeni workflow açıkça Ghidra ve boş alternatif listesi ister.
- `rea_multistage.py` ve `LlmAnalysis._run`: yalnız `ankare.interprocedural/1`
  için Planner → mevcut scheduler ile Ghidra → Analysis → mevcut bağımsız
  verifier → Analyst Review → Critic sırası. Kararlar yine `LlmAnalysis.decide`,
  RoleModels, MeteredAdapter ve RunCoordinator üzerinden geçer.
  Her rol bir kez; repair, followup, closure veya model fallback yoktur.
  Deterministik narrative audit ve kanıta dayalı rapor korunur; metin hatası
  fazladan model çağrısı oluşturmadan sonraki role aktarılır.
- `rea_role_policy.py`: yalnız bu opt-in workflow'da altı native admission;
  normal sınır değişmedi. Her öneri ayrıca TaskContract, Operation/Authority ve
  mevcut Ghidra exclusive lease kontrolünden geçer.
- `rea_claim_machine.py`: eski `evaluate()` değiştirilmeden, ayrı sürümlü
  `elf-objdump-bounded-direct-call/2`. En fazla altı kayıtlı fonksiyon, sekiz
  call depth, 8192 step ve 4096 byte özel stack. Doğrudan call/return PC,
  SysV hizalama ve callee-saved register kontrolü, 32-bit wrap/signed sonuç,
  dal ve döngü desteklenir. Recursion, indirect call, syscall, global/heap
  memory ve bilinmeyen değerler tahmin edilmez; `unsupported` kalır.
- `rea_claims.py` / `rea_durable_analysis.py`: decoder kimliği ve fonksiyon
  listesi immutable konfigürasyonda. Her fonksiyon mevcut coordinator'da tek
  `core.claim_decode/2` task/receipt'iyle saklanır; diğer girdiler ve roller
  aynı decode receipt'lerini kullanır. Belirsiz decoder işlemi otomatik tekrarlanmaz.
  Yeni claim-verdict /2, inference receipt /2 ile aynı sözleşme değildir.
  Eski inference /1–/3 kayıtları yeniden yorumlanmadı.
- `rea_narrative.py`: yeni verifier yöntemini kendi sürüm/scope kontrolleriyle
  okur. Yeni claim-verdict'ler eski yöntem etiketiyle özetlenmez.
- `rea_context.py` / snapshot: context-policy /2 sıralaması ve lifecycle filtresi
  korunur. Yalnız yeni workflow'da `interprocedural-handoff/1` projeksiyonu ve
  açık `compact-json/1` serialization kullanılır. Pseudocode ve kararlar tamdır;
  aynı iddia, seçili kaynak karar/index üzerinden `claim_ref` ile; aynı verifier
  metadata'sı `shared_fields_ref` ile kayıpsız referanslanabilir. Karşılıkları
  seçili kaynaklarda bulunmuyorsa tam değer korunur. Kaynak SHA, parent ilişkileri,
  seçim sırası, watermark ve gerçek serialized input hash'i manifestte kalır.
  Eski projector ve /1–/2 frozen girdiler yeni biçime sessizce çevrilmez.

Yeni router, scheduler, store, model yönetimi veya ikinci metering sistemi yok.
Normal role factory ve `/v1/chat/completions` kullanıldı; transport değiştirilmedi.
Child routing kapalıdır. SDK üretim engeli, Responses yolu ve GUI kilidi korunur.

## Benchmark ve holdout

Bu **kontrollü interprocedural ücret benchmark'ıdır**; gerçek dünyadan karmaşık
bir yazılım diye sunulmaz. Altı anlamlı fonksiyon ve boş giriş noktası içerir:
`normalize_units`, `base_charge`, `discount_charge`, `delivery_charge`,
`loop_charge`, `quote_total`. Ghidra #41, aggregate fonksiyonun diğer beşine
çağrısını gösterir. ELF metadata'sında altı ayrı entry ve gövde doğrulandı.

| Fonksiyon | ELF entry | Boyut | Gerçek Ghidra kanıtı |
| --- | --- | ---: | ---: |
| normalize_units | 0x401106 | 42 | #11 |
| base_charge | 0x401130 | 26 | #17 |
| discount_charge | 0x40114a | 31 | #23 |
| delivery_charge | 0x401169 | 31 | #29 |
| loop_charge | 0x401188 | 53 | #35 |
| quote_total | 0x4011bd | 100 | #41 |

Bu canlı call graph gözlemi Ghidra pseudocode'una dayanır. Canlı objdump
doğrulaması admission sonrasına ulaşılmadığı için çalışmadı. Modelsiz derlenmiş
fixture'da bağımsız binary call/return grafiği ve üç sonuç ayrıca sınandı;
başka RUN_ID/target hash'inin verdict'i canlı koşuya aktarılmadı.

Derleme: `-O0 -fno-inline -fno-ipa-stack-alignment -fno-pie -no-pie -fwrapv
-fno-stack-protector`. GCC'nin internal leaf stack-alignment optimizasyonu
kapatılarak normal SysV hizalaması istendi; verifier hizalama kontrolü gevşetilmedi.
Compiler yolu, sürümü, executable hash'i, kaynak, oracle ve binary hash'leri
`live/case.json` ve evidence manifestinde kayıtlıdır.

Canlı binary SHA256:
`69053581fb5a514424c27162dcfb5556a747595453642e1a990edd8c122512b4`.
Kaynak ve kapalı form matematiksel oracle holdout'ta tutuldu. Gerçek model
mesajlarına veya model araçlarına kaynak/oracle/beklenen sayılar verilmedi.
Hedef executable hiç çalıştırılmadı.

## Canlı reddin kök nedeni ve üç sayı

Planner #6, henüz kod görülmediği için doğru biçimde `insufficient` dedi ve altı
ayrı Ghidra eylemi üretti. Hepsi Ghidra **12.1.4** ile gözlendi. Tek sahipli
native süreç (PID 521886), altı sorgu sonunda exit 0 ile kapandı; cleanup teyitli.

Analysis'in gerçek terminali `finish_reason=stop`; JSON ve generation schema
kabul edildi. Fakat görev devri şu referansları zorunlu kılıyordu:
`[11,17,23,29,35,41,6]`. Model yalnız altı engine kanıtını döndürdü; **Planner
#6 eksikti**. `validate_decision()` bunu `missing_required_causal_refs` ile
reddetti. Rejection #49, request #46 ve routing receipt #47 kalıcıdır.
Analysis için `agent_decision` oluşturulmadı. Provider terminalinin tamamlanması,
AnkaRe karar admission başarısı olarak yorumlanmadı.

| İstenen görev | Reddedilen ham model iddiası | Kaynak oracle tanısı | Canlı binary verdict |
| --- | ---: | ---: | --- |
| quote_total(-2) | 30 | 45 | çalıştırılmadı |
| quote_total(6) | 54 | 93 | çalıştırılmadı |
| quote_total(12) | 114 | 129 | çalıştırılmadı |

Oracle sütunu postmortem kaynak kontrolüdür; bu sayılar canlı `claim_verdict`
veya kabul edilmiş model iddiası diye kaydedilmedi. Yanlış iddia içeren reddedilmiş
yanıt değiştirilmedi veya yeniden kabul edilmedi. Verifier'ı çalıştırabilmek için
sahte accepted agent_decision üretilmedi.

Bu bir token truncation veya eksik pseudocode vakası değildir: Analysis 520
output token kullandı, terminal `stop` oldu ve altı tam pseudocode mesajda vardı.
Model doğru birleştirme formülünü hypothesis'te yazmasına rağmen sayısal alanları
oracle ile uyuşmuyor. Bu, modelin karar/hesap kalitesi sorunudur. Admission
kontrolünün reddi koruma mekanizmasının doğru çalışmasıdır. Ghidra'ya hesap
hatası atfetmek için kanıt yoktur.

## Kaynaklar ve gerçek kullanım

| Ölçüm | Sabit üst sınır | Canlı gözlem |
| --- | ---: | ---: |
| Planner inference | 1 | 1 |
| Analysis inference | 1 | 1 — admission reddi |
| Analyst Review / Critic | 1 / 1 | 0 / 0 |
| Yerel toplam / cloud | 4 / 0 | 2 / 0 |
| Ghidra dispatch | 6 | 6 |
| Ayrı objdump fonksiyon decode | 6 | 0 |
| İhtiyatlı token rezervasyonu | 139264 | 69632 |
| Provider input / output / total | telemetri | 4515 / 818 / 5333 |
| Provider reasoning sayımı | output'tan ayrı gözlem | 0 raporlandı; tekrar eklenmedi |
| Attempt | 64 | 10 |
| active_ms rezervasyonu | 3600000 | 1800000 |

Planner usage 747 input + 298 output; Analysis 3768 + 520. Gerçek model her iki
terminalde **gemma4-12b**, LM Studio `/v1/chat/completions`; Q4_K_M ve yüklü
47360 context snapshot'ı korundu. Client 16384/output 1024 kaldı. Eski
`reasoning_requested=off` metadata'sı bağımsız Thinking enforcement kanıtına
yükseltilmedi. Raw provider response ID'leri ve usage dosyalarda kayıtlıdır.

İlk window 1800 saniye, wall deadline 7200 saniye; uzatılmadı. Yaklaşık gerçek
wall süre 40.88 saniye. Worker maxrss 271512 KiB, child maxrss 564436 KiB;
bunlar tüm sistem/LM Studio GPU peak telemetry'si değildir. Disk 4 GiB,
evidence 1024 kayıt/32 MiB sınırları; preflight ve faz sınırlarında disk/RAM
kontrolü yapıldı. Disk limiti OS filesystem quota attestation'ı değildir.
Yeni canlı SQLite: 52 evidence, 10 task/attempt, 22 checkpoint, 0 import.

## Context ve eski kanıt geri çağırma

| Rol | Watermark | Serialized byte | Limit | Truncation |
| --- | ---: | ---: | ---: | --- |
| Planner | 2 | 4670 | 14848 | yok |
| Analysis | 45 | 14703 | 14848 | yok |

Analysis seçim sırası:
`[3,2,1,41,35,29,23,17,11,6,7,5,4,43,37,31,25]`.
Doğal task/receipt akışı içinde son 10 kaydın dışına düşen **#11, #17, #23,
#29, #35** gerçekten seçildi. Bu başarı **açık required-ref/provenance closure**
yoludur; relevance ranking'in tek başına otonom keşfi diye sunulmaz. Sahte
analitik filler üretilmedi.

Planner manifest SHA:
`9f262f4409dba6666772e289357f4f64632ae9a05f88126a193e4faaebe101a0`.
Analysis manifest SHA:
`4a8747b392193911f58b57267f784e5e367385b53f618830acdfa27d605334bb`.
İki serialized input hash'i, kaynaklar ve gerçek gönderilen request eşitliği
evidence manifestinde bulunur. Sonraki role ulaşan gerçek yeni kanıt gösterildi;
Review/Critic'e canlı kanıt aktarımı henüz gösterilemedi.

## Regresyon, kesinti ve replay

Son değişmez kaynakla **93 paket / 1510 test: 1508 başarılı, 0 başarısız,
2 mevcut Codex probe skip**. Kayıt: `acceptance-regression/summary.json`.
Yeni `test_multistage.py`: 29 test. Testler gerçek SQLite/coordinator,
derlenmiş zararsız ELF ve scripted model/engine kullanır; gerçek LLM/Ghidra
başarısı diye sunulmaz.

ABI/return PC, callee-saved/caller-saved davranışı, stack hizalaması, signed
overflow, shift/dal/döngü, unknown memory, syscall, indirect/invalid call,
recursion ve kaynak limitleri sınandı. Yanlış motor/planner kapsamı native
dispatch'ten önce reddedildi. Metindeki yanlış sayı deterministik audit ile
yakalandı; dört çağrı dışına correction inference açılmadı. Lossless claim ve
metadata referansları özgün alanlarla birebir karşılaştırıldı.

Gerçek SIGKILL, yalnız scripted-provider test worker'ına üç sınırda uygulandı:
tamamlanmış karar receipt'i, in-flight cevabı bilinmeyen çağrı ve verdict
checkpoint'i commit olduktan sonra operation receipt'inden önce. Tamamlanan
model/native işler tekrar etmedi; unknown çağrı reconciliation bekledi.

Bu testler iki uygulama kusurunu görünür kıldı:

1. Resume yeni verdict'i eski fazın required_refs listesine katınca operation
   kimliği değişiyordu. Faz admission referansları mevcut `once()` ile
   önceden sabitlendi; code/config pin gevşetilmedi.
2. Yeni verifier verdict'i ile dış operation receipt'i arasındaki kesinti
   publication tekrarına yol açabilirdi. Yeni /2 publication mevcut SQLite
   checkpoint transaction'ına alındı. Eski /1 kayıtları değiştirilmedi.

İlk context-overflow/negatif kesinti denemelerinin kayıtları korundu.
Son başarılı kaynakla tam paket yeniden çalıştırıldı; kaynak hash'leri sabittir.

Ek olarak `offline-processes-models-free/` içinde tamamlanmış scripted workflow
iki **ayrı süreçte** yeniden açıldı: 0 yeni model/native dispatch, 0 ek rezervasyon,
0 duplicate evidence/receipt; beş tablonun hash'leri ve consumed değerleri aynı.

**Canlı completed replay yapılmadı:** gerçek workflow tamamlanmadı.
Canlı başarısız receipt iki ayrı read-only süreçte incelendi; konfigürasyon,
evidence/receipt hash'leri, manifest ve gerçekten gönderilen JSON eşitliği
kontrol edildi. Bağlantı/yazıcı/lease/yeni rezervasyon yoktu; snapshot değişmedi.
Bu iki okuma, completed workflow replay başarısı değildir.
Canlı inference uçuşta kasıtlı kesilmedi.

## Dosyalar ve koruma

Kaynaklar: `rea_task_contract.py`, `rea_claim_machine.py`, `rea_claims.py`,
`rea_narrative.py`, `rea_durable_analysis.py`, `rea_role_policy.py`,
`rea_llm_orchestration.py`, `rea_context.py`; yeni `rea_multistage.py`.
Yeni test/driver/holdout: `test_multistage.py`, `multistage_live.py`,
`fixtures/quote_benchmark.c`, `quote_oracle.py`.

Tarihsel rapor hash'leri ve son app/test kaynak pin'i kontrol edildi.
Eski run/receipt/kanıtlar ve önceki dirty çalışma ağacı korunur. Turnuva,
REHKC 0.4.0, OAuth, LM Studio ayarları/yüklü model, VM/snapshot/ağ ve Procmon
üzerinde işlem yapılmadı. Normal Responses yolu, GUI Thinking kilidi ve SDK
production block değişmedi. Commit/push yok.

## Kalan gerçek engel ve teknik değerlendirme

İlk canlı uçtan uca kabulün güncel engeli **modelin zorunlu causal atıfları
uygulaması ve sayısal karar kalitesi**. Context, disk veya 1024 output sınırı
bu başarısızlığın nedeni olarak gösterilemez. Planner ID'sini sonradan eklemek,
atıf şartını kaldırmak veya bu reddi accepted yapmak doğru çözüm değildir.

Sonraki ayrı çalışmada önce zorunlu atıfları daha açık ifade eden karar talimatı
değerlendirilebilir; sayılar yine mevcut bağımsız verifier tarafından sınanmalı.
Yetersizlik sürerse kullanıcıca izin verilmiş daha uygun yerel/bulut model
ataması ayrı immutable koşuda denenebilir. Bu görevde alternatif model/transport
denenmedi ve yeni inference önerisini uygulamaya çevirmedim.

Büyük programlara ilişkin daha uzun vadeli sınırlar: bounded ISA, tek int32 ABI,
aggregate context kapasitesi, geniş artefakt geri çağırma ve child-routing
entegrasyonu. Bu benchmark için yeni router veya embedding servisi gerekli
değildi; bunlar bu pakette uygulanmış sayılmaz. Aynı Gemma'nın Critic olması
modelden bağımsız doğrulama değildir. Genel program ispatı hâlâ yoktur.
