# AnkaRe — Kanıta dayalı capability ve role-policy güvencesi

2026-11-20; feat/local-orchestration-core, HEAD 4a328ed. Commit/push yok.
Kanıt kökü: work/ankare-assurances-20261120/.
Manifest: ANKARE-ASSURANCES-EVIDENCE.json.

## Uygulanan kapsam

Mevcut rea_model_capabilities.py içine sürümlü, salt okunur güvence scope'u,
receipt incelemesi ve gereksinim eşleştirmesi eklendi. rea_role_policy.py içine
opt-in inceleme sözleşmesi ve mevcut RunCoordinator.once checkpoint'ini kullanan
admission guard eklendi. İkinci catalogue/router/scheduler, ledger, evidence
store, inference adapter veya UI oluşturulmadı.

**Bu aşama inceleme ve admission sözleşmesidir.** Normal /1–/2 role-policy,
factory ve GUI aynı çalışır. Yeni /3 inceleme belgesi normal UI/factory tarafından
reddedilir; anlamadığı guarantee alanlarını sessizce düşürüp çalıştırmaz.
SDK transport normal rollere açılmadı, production_admission=blocked gevşetilmedi.
Gerçek inference, model keşfi/yükleme/ayar değişikliği, OAuth refresh ve native
analiz çağrısı **0**.

## Tek sözleşme, ayrı kanıt katmanları

| Kavram | Yeni sözleşmede karşılığı |
| --- | --- |
| Provider/model ilanı | layers.declared: metadata_only; enforcement değildir |
| İstenen inference konfigürasyonu | Immutable run, adapter identity, messages/schema/admission hash'leri |
| SDK'ya teslim | Causal submission/invocation/terminal zinciri ve arguments eşitliği |
| Terminal gözlemi | Provider-observed terminal ve usage; sampler ispatı değil |
| Bağımsız enforcement | Kayıtlı doğrulayıcı yok: not_verified |
| Yerel karar kabulü | Mevcut authoritative schema/citation/TaskContract/admission yeniden kontrolü |

rea.assurance-scope/1; target SHA256, TaskContract hash'i, rol, tam model/transport
identity'si, environment ve inference configuration hash'lerini taşır. SDK
identity'sinde instance, quantization, load/default config, SDK sürüm/artefakt
hash'leri ve runtime sürüm/artefakt hash'leri bulunur. SDK dışındaki kaynaklar
eşdeğer explicit assurance_environment kaydı gerektirir. Eksik sürüm/artefakt
bilgisi model adına bakılarak tamamlanmaz. Scope eşitliği tam eşitliktir;
model/transport/instance/runtime/SDK/config/target/rol değişikliği eski proof'u
otomatik devralmaz.

Scope, geçmiş kaydın sınırını ifade eder; mevcut uzak kaynağın hazır olduğunu
kanıtlamaz. Yeni bir yürütmenin beklenen scope'u yeni görevin trusted immutable
konfigürasyonundan ve güncel resource discovery'den üretilmelidir. Proof'un kendi
scope'unu kopyalamak, farklı yeni göreve yetki verme yöntemi değildir.

## Kanıt okuma ve garanti eşleştirmesi

read_assurance({state,run,receipt}) mevcut read-only SQLite reader'ını kullanır.
Caller'ın yazdığı verified etiketi kabul edilmez. Gerçek tablo tipleri, evidence
payload hash'leri, parent/target/run bağlantıları, task spec digest'i, immutable
run config hash'i, inference binding, terminal/outcome/operation receipt eşitliği
ve causal sıralama kontrol edilir. Usage tutarsızlığı da reddedilir.

SDK handoff; istenen/supplied options ve messages/schema hash'lerini karşılaştırır.
Thinking ve reasoning bütçesi yalnız konfigürasyonun teslimi olarak doğrulanır.
Authoritative JSON Schema, citation ve TaskContract kontrolü mevcut saf
validate_decision ile tekrar yürütülür; eski sonucun kendisi değiştirilmez.
Kullanılan yerel validator kaynak hash'i proof snapshot'ına girer.

assess_guarantees(expected_scope,requires,pinned_proofs) yalnız istenen
garantileri zorunlu tutar. Proof selector ve rapor hash'i birlikte pin'lenir.
Seçilmiş kanıt bozuk/çelişkiliyse başka yeterli proof olsa da sessizce atlanmaz.
Eşleşme programın hedefini ispat etmez: goal_verified=false.

Desteklenen gereksinimler:

- structured_decision: authoritative schema/citation/TaskContract/admission.
- thinking_delivery: explicit Thinking ayarının SDK handoff kapsamı.
- reasoning_budget_delivery: ayrı budget değerinin handoff kapsamı.
- thinking_enforcement, hard_reasoning_cap: bağımsız doğrulayıcı olmadığı için
  mevcut kaynaklarla not_verified; JSON veya provider flag'i bu sonucu yükseltmez.
- durable_receipt: hash ve kaynak bağları doğrulanmış tamamlanmış /2 operation.
- receipt_reuse: seçilen tamamlanmış /2 receipt'in mevcut max_attempts=1,
  recover/cache sözleşmesi ve trusted operation implementation'ıyla uyumu.

receipt_reuse belirli completed operation protokolüdür; yeni run, bütün workflow,
VM reboot veya gözlenmemiş iki replay için başarı iddiası değildir. Gerçek
geçmiş replay'ler önceki raporlarında kalır. SQLite hash bütünlüğü bağımsız
provider/sampler attestation'ı yerine geçmez.

## Role-policy ve immutable admission

rea.role-policy/3, /2 tabanını ve bir guarantees bölümünü içerir. Bu bölüm
rea.role-guarantees/1 şemasında rol -> {scope,requires,proofs} şeklindedir.
validate_assured_policy yalnız explicit inceleme API'sidir; eski validate_policy,
make_roles ve normal GUI bu sürümü açmaz. Böylece bilinmeyen şartlar /2'ye
dönüştürülerek kaybedilmez.

admit_guarantees(contract,production=...) eksik garanti veya geçersiz kanıtta
RecoveryRequired üretir; yapılandırılmış assurance sonucu exception üzerinde
bulunur. SDK'nın mevcut production block'u ayrı kontroldür: daha zayıf
gereksinimler matched=true olsa bile production=True reddedilir. İnceleme için
production=False kullanılması model routing veya authority vermez.

admit_pinned_guarantees(coordinator,role,scope) sözleşmeyi mevcut immutable run'daki
role-policy'den okur; target, TaskContract ve scope değişimini reddeder. Başarılı
inceleme mevcut once checkpoint'inde saklanır. Aynı tamamlanmış workflow'da
tekrar okuma proof dosyasına, catalogue veya modele bağlanmaz; yeni rezervasyon
ve checkpoint/evidence üretmez. Farklı scope ile cache kullanılamaz.

Henüz yeni per-inference yürütme yolu açılmadı. /3 yalnız inceleme/admission
kontratıdır; mevcut /1–/2 çalıştırma yollarına sonradan farklı garanti şartları
yüklenmedi. Bu, üretim davranışını koruma sınırıdır, tamamlanmış SDK role-routing
özelliği olarak sunulmaz.

## Gerçek tarihsel public SDK kanıtının değerlendirilmesi

Kaynak RUN_ID 66df19db6fd14ad0b9c24399d9c1a027, receipt #8; yalnız salt okunur
incelendi, yeni inference yapılmadı. Eski server_configuration ve
budget_enforcement not_verified kayıtları aynen kaldı.

| Garanti | Aynı kayıt/scope için sonuç |
| --- | --- |
| Structured decision + yerel kabul | verified |
| Explicit Thinking konfigürasyon teslimi | verified |
| Reasoning budget konfigürasyon teslimi | verified |
| Thinking etkisinin bağımsız enforcement'ı | not_verified |
| Sert reasoning sınırı | not_verified |
| /2 durable receipt ve seçili receipt reuse protokolü | verified |
| SDK production admission | blocked |

Yalnız structured/delivery/durable gerektiren inceleme eşleşti. Aynı contract'a
hard_reasoning_cap eklenince missing=[hard_reasoning_cap] ile eşleşme reddedildi.
Daha zayıf eşleşme production block'u kaldırmadı. Bu değerlendirme geçmiş
kanıta yeni metadata ekler; eski modele, receipt'e veya sonucu sufficient'a
çeviren bir işlem yapmaz.

## Testler, ilk başarısız fixture'lar ve koruma

Yeni modelsiz paket: **18/18**. Yeterli scoped proof, eksik/bozuk/düşük düzey
kanıt, istem dışı güçlü şartın zorlanmaması, JSON/provider verified flag'inin
hard-cap'e yükselmemesi, model/transport/runtime/SDK/instance/quantization/
config/task/rol değişiklikleri, profile binding ve cached inceleme kontrol edilir.
Normal UI/factory'nin yeni belgeyi reddetmesi ve eski yolu koruması da sınanır.

İlk fixture yalnız checkpoint oluşturduğu için run paused kaldı; testin completed
workflow varsayımı yanlıştı. Mevcut harmless routing.seal işlemi fixture'a
eklenerek gerçek tamamlanmış workflow test edildi; coordinator/bütçe kuralları
değiştirilmedi. Runtime artefakt kimliği olmayan eski test double'ları da yeni
fail-closed sözleşmesine uygun, var olan test dosyasının hash'iyle tamamlandı.
İlk hata logları korunur; validator gevşetilmedi ve gerçek başarısız sonuçlar
değiştirilmedi.

Sabit kaynakla tam Linux/offscreen paket: **88 suite, 1406 test; 1404 passed,
0 failed, 2 skipped**. Skip'ler önceki blocked Codex native-probe testleridir.
Yeni paket ve tarihsel receipt incelemesinin strace kayıtlarında 0 connect.
Mevcut /1–/2 ve completed/unknown recovery regresyonları tam pakette geçti.
Eski iki başarılı SDK ve negatif Native /2 receipt kopyalarda üç kez aynı
snapshot/usage ile okundu; orijinaller değişmedi. Bunlar yeni canlı kabul değildir.

1379 önceki dosya karşılaştırıldı. Yalnız iki izinli kaynak dosyası değişti;
tarihsel dosyalar aynı. AST karşılaştırması mevcut capability ve role-policy
fonksiyonlarının değişmediğini doğrular; yalnız yeni sözleşme fonksiyonları
eklendi. Yeni kaynak dosyası tests/test_assurances.py'dır. UI, factory davranışı,
Responses varsayılanı, GUI Thinking kilidi, receipt/metering/core modelleri aynı.

## Kalan gerçek mimari sınırlar

1. Normal yürütmeye bağlama henüz yapılmadı. Sonraki aşamada mevcut RoleModels /
   admission sınırına phase-aware gereksinimler bağlanmalı: konfigürasyon şartları
   inference öncesinde, o generation'ın karar doğruluğu terminalden sonra
   değerlendirilmelidir. Gelecekte oluşacak doğrulamayı çağrı öncesi zorunlu tutup
   döngüsel admission yaratmamak gerekir. Bu tur /3 yürütmeye açılmadı.
2. Yeni bir görevde beklenen scope güncel model/resource identity'sinden
   oluşturulmalıdır; bu inceleme canlı kaynak keşfi veya genel TTL sistemi değildir.
   Mevcut immutable run ve discovery mekanizmaları yeniden kullanılmalıdır.
3. Bağımsız enforcement doğrulayıcısı ve güvenilir request-scoped provider
   telemetrisi yoktur. Daha fazla benzer inference veya yaklaşık token sayısı bu
   eksikliği çözmez; yeni araştırma/inference döngüsü başlatılmadı.

Tercih edilen yön mevcut modülleri bu sınırlı kanıt sözlüğüyle genişletmektir;
yeni router/store gerekmez. Phase-aware bağlama orta-yüksek zorlukta,
GPT-6.1 Sol / High ile ayrı kapsam olarak ele alınabilir. Bu rapor bir uygulama
yetkisi değildir ve bu tur kapsam dışı entegrasyon yapılmadı.

LM Studio, model yükleme/ayarları, turnuva, REHKC 0.4.0, OAuth, VM'ler, Procmon
ve eski kanıtlar korundu. Commit/push yapılmadı.
