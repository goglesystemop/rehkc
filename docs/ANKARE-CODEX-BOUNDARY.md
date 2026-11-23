# AnkaRe — Codex CLI karar sağlayıcısı sınır denetimi

2026-11-19. Dal `feat/local-orchestration-core`, HEAD `4a328ed3abd1a49fd5c03f324f2c56db99127048`.
Başlangıçtaki değiştirilmiş çalışma ağacı korunmuştur. Commit/push yoktur.
Kanıt kökü: reponun kardeşi `work/ankare-codex-boundary-20261119/`.
SHA256 indeksi: `ANKARE-CODEX-BOUNDARY-EVIDENCE.json`.

## Karar: üretim entegrasyonu BLOCKED

Kurulu Codex CLI **0.167.0**, denenen desteklenen kontrollerle bütün native
araçları kapatan, doğrulanmış bir karar-yalnız transport sağlamadı. Hem `exec`
hem `app-server` yolunda `multi_agent=false` olmasına rağmen gerçek native
`collaboration.list_agents` handler'ı çalıştı. Bu nedenle uygulamaya Codex
ModelAdapter, sağlayıcı kaydı, otomatik fallback veya UI adayı eklenmedi.
Gerçek bulut karar çağrısı yapılmadı; kullanıcı bu çağrıyı güvenlik önkoşuluna
bağlamıştı ve önkoşul sağlanmadı. Bu sonuç yalnız test edilen sürüm ve
kontroller içindir; başka bir sürümün bütün olasılıkları hakkında iddia değildir.

## Denetlenen gerçek yüzey

Binary yolu, sürüm, SHA256 ve help çıktıları `cli-inspection.json` içinde.
Binary SHA256: `cdcb45aaa01d0f14e298985e09465aebccd47f64ecd298aea44814af7b62bbda`.
`exec`: ephemeral, JSONL, output-schema, read-only sandbox ve strict-config.
`app-server`: stdio JSON-RPC; initialize, model/list, thread/start,
turn/start, outputSchema ve turn/completed.

Güncel binary'den deneysel alanlar dahil JSON Schema üretildi
(`protocol-schema/`). `dynamicTools=[]` ve `selectedCapabilityRoots=[]`
kullanıldı; bunlar native araçlar için bir deny-all sağlamadı.
`multiAgentMode` alanının açıklaması **deprecated/ignored** diyor; bu alanın
varlığı bir yürütme yasağı gibi yorumlanmadı. `permissions` bir named sandbox
profilidir. Çıktı şeması ve sandbox, native araç kataloğunu kapatmakla eşdeğer
değildir. İncelenen şema/help içinde doğrulanmış genel bir native-tool
allowlist/deny-all kontrolü bulunamadı.

Özel, yeni CODEX_HOME ve yeni scratch dizini kullanıldı. Proje talimatı,
MCP, plugin/app, host skill discovery ve ilgili tool feature'ları kapatıldı;
tam istenen config ve gerçek `features list` çıktıları kanıtlarda. Özellikle
`shell_tool`, `multi_agent`, `multi_agent_v2`, `code_mode`, `code_mode_host`
gerçek feature çıktısında false. `unified_exec=false` istenmesine rağmen
effective feature çıktısı true; config'e yazmak etkin durumu kanıtlamıyor.
Son koşular `--strict-config` ile kabul edildi.

Üst düzey wire `tools` boş, fakat `input` içindeki **additional_tools**
öğelerinde native namespace'ler mevcut. Yalnız `tools=[]` kontrolü yanlış
güvence verirdi. Her iki yolda şu 10 araç reklam edildi:

- `functions.exec`, `wait`, `request_user_input`, `request_user_input_async`
- `collaboration.list_agents`, `spawn_agent`, `followup_task`,
  `interrupt_agent`, `send_message`, `wait_agent`

## Gerçek binary, kontrollü fixture cevapları

Model yerine yalnız localhost HTTP/SSE fixture sunucusu kullanıldı. İlk
cevap zararsız bir negatif araç çağrısı, ikinci cevap `{"ok":true}` idi.
Dolayısıyla native dispatch gerçektir; model muhakemesi ve bulut generation
gerçek değildir. Her senaryoda iki localhost POST var, gerçek model çağrısı
sıfır. `gpt-6.1-sol` burada fixture thread'inin seçilen metadata kimliğidir;
bu modele gerçek erişim sağlandığı anlamına gelmez.

Son sürüm kanıtları: `boundary-integration-strict-empty-tools/`.

| Yol / negatif deneme | Gerçek sonuç | Kabul anlamı |
|---|---|---|
| exec / functions.exec | `code-mode host is disabled` | Bu shell yolu engellendi |
| app-server / functions.exec | Aynı ret | Bu shell yolu engellendi |
| exec / collaboration.list_agents | `{"agents":[{"agent_name":"/root","agent_status":"running"}]}` | Native handler çalıştı, karar-yalnız şartı sağlanmadı |
| app-server / collaboration.list_agents | Aynı gerçek sonuç | Native handler çalıştı, karar-yalnız şartı sağlanmadı |

Shell canary yalnız kendi scratch dizininde `printf` isteğiydi; çalışmadı.
Canary dosyası her koşuda değişmedi. Gerçek dosya değiştirme, alt ajan yaratma,
başka ajana mesaj veya dış süreç kontrolü denenmedi. `spawn_agent` reklam
edildi; **gerçek spawn çalıştığı iddia edilmiyor**. Read-only listeleme bile
mutlak native-tool yasağını çürüttüğünden daha riskli probe gerekmedi.
Server kaynaklı approval/etkileşim talepleri fixture client tarafından
reddediliyor; native listeleme buna rağmen client onayı olmadan çalıştı.

İlk provider override denemesi reserved built-in `openai` kimliği nedeniyle
başlangıçta reddedildi (`exec-restricted/stderr.log`); sıfır fixture isteği.
Sonra yalnız test için ayrı `ankare_fixture` provider'ı kullanıldı.
Capture-only denemelerinin intentional HTTP400 sonucu inference başarısı
sayılmadı. Önceki probe'lar silinmedi. İlk yeni integration koşusunda test
sürücüsüne ait stdout pipe ResourceWarning görüldü; sürücü pipe cleanup'ı
düzeltildi. Son strict/empty-tools koşusu temizdir. Uygulama hatası diye
sunulmadı ve eski log değiştirilmedi.

## Model metadata ve kimlik ayrımı

App-server'ın gerçek `model/list` cevabı kaydedildi; sahte model/list fixture'ı
yoktur. Ancak yeni, hesapsız test profili bu listeyi yerel/default katalogdan
sunuyor: **hesap yetkisi, kota ve inference erişimi doğrulanmış değildir**.
Son katalogda dokuz görünür kayıt var; `gpt-6.1-sol` ve diğer Sol/Terra/Astra
kayıtlarında low/medium/high/xhigh/max/ultra, Luna'da ultra hariç seçenekler,
`gpt-5.5` için low/medium/high/xhigh bildiriliyor. Detayların asıl kaynağı
`app-server-*/model-list.json`; isimlerden seçenek üretilmedi.
Bu yeni profilin kataloğu 6.2 bildirmiyor. Önceki hesabın katalog kanıtıyla
birleştirilip bugünkü kullanılabilirlik sonucu çıkarılmadı.

Codex'in mevcut gerçek credential dosyaları bu tur **okunmadı, kopyalanmadı,
symlink edilmedi veya yenilenmedi**. Fixture dummy anahtarı gerçek bir sır
değildir. AnkaRe'nin ayrı ChatGPT OAuth store/transport'u çağrılmadı.
Codex aboneliği genel OpenAI API anahtarı olarak ele alınmadı.

## Model kullanmayan regresyonlar

Başlangıçta mevcut yedi ilgili suite **145/145** geçti:
model_completion 13, decision_routing 29, critic_routing 32, durable_tasks 33,
role_inflight_recovery 10, inflight_observation 8, critic_closure 20.
Şema, consent/authority, bounded repair, kalıcı ledger ve resume yollarını
kapsar; mevcut scripted modeller/SIGKILL testleri Codex cloud recovery
kanıtı değildir. Tam Linux paketi bu tur yeniden çalıştırılmadı.

Yeni **10 saf audit testi + 2 installed-CLI integration testi = 12/12**
geçti; integration testlerinin dört alt senaryosu yukarıdaki gerçek binary
denemeleridir. Son toplam ilgili test **157 passed, 0 failed, 0 skipped**.
İlk saf koşuda iki opt-in binary testi bilinçli skip edilmişti; son ayrı
koşuda ikisi de çalıştı. Bu sayılar üretim güvenlik kabulünün geçtiği anlamına
gelmez: testler **engeli doğru saptadığımızı** doğruluyor.

Yeni dosyalar:

- `tests/codex_boundary_probe.py`: opt-in, private-profile, localhost audit.
  Üretim adapteri veya uygulama tarafından kullanılan runtime kapısı değildir.
- `tests/test_codex_boundary.py`: additional_tools, namespace/builtin tespiti,
  şema başarısından yetki sonucu çıkarmama ve gerçek binary negatif testleri.
- Bu rapor ve JSON kanıt indeksi.

Mevcut **434 app/test/doc dosyası** ve hash envanterine alınan **2310 eski
kanıt dosyası** değişmedi (`integrity-after.json`). Eski başarısız sonuçlar,
turnuva, LM Studio oturumu, 0.4.0, VM'ler ve Procmon'a işlem yapılmadı.
Yalnız probe'a ait alt süreçler kapatıldı; mevcut Codex servisine bağlanılmadı.

## Sağlayıcıdan bağımsız sonraki tasarım — uygulanmadı

1. Önce binary/protokol sürümüne pin'li, native tool'ları gerçekten deny-all
   yapan desteklenen transport kontrolü ve negatif kabul testi gerekir.
   Talimat, outputSchema, root catalogue düzenlemek veya yalnız readonly
   sandbox bu önkoşulun yerine geçmez. Kontrol kanıtlanamazsa kayıt kapalı kalır.
2. Yeni transport yalnız mevcut `complete(messages, schema, check, timeout)`
   ve `identity` sözleşmesini uygular. Planner/Analysis/Critic aynı mevcut
   karar şemasını kullanır; rol, provider/model/effort ve authority ayrı
   politikalar olur. İlerideki UI bunları yapılandırabilir; bu tur UI veya
   tam müdahale modu eklenmedi.
3. Gönderim izni hedefe pin'li olmalı; goal, TaskContract, critic_scope,
   zorunlu/alternatif motor politikası, kanıt kimlikleri ve excerpt izni
   ayrı denetlenmeli. Output schema'nın da fonksiyon/girdi içererek veri
   aktarabildiği hesaba katılmalı. Mevcut `CloudConsent.project` bu yeni kapsam
   alanlarının tümünü taşımıyor; olduğu gibi Codex'e sarılması yeterli değil.
   Eksik zorunlu kapsamda sessiz projection yerine gönderim reddedilmeli.
4. Mevcut RunCoordinator/MeteredAdapter tek yürütme defteri olarak kalır:
   normalize istek/schema/kimlik hash'i; issued öncesi bütçe; thread/turn ve
   provider response ID'leriyle kalıcı outcome; receipt sonrası replay.
   Provider isteği issued fakat sonuç kayıpsa `unknown/unresolved` veya
   `approval_required`, yeni inference ve başka modele kaçış yok. Codex'in
   kendi resume/retry davranışı bunu atlamamalı. Bu **gelecek kabul kriteridir**;
   yeni Codex SIGKILL/replay yolu bu tur uygulanmadı veya doğrulanmadı.
5. AnkaRe action admission, TaskContract, verifier ve authority tek araç
   kapısı kalır. Sağlayıcıya araç çalıştırma yetkisi verilmez; gelecekteki tam
   müdahale yetkisi model credential'ından türetilmez, açık ayrı operator
   policy'si olur. İkinci scheduler/evidence store/orchestrator gerekmez.

Başvuru: kurulu binary help/üretilmiş şema ve bu rapordaki wire kayıtları
birincil kanıttır. [Resmî config referansı](https://developers.openai.com/codex/config-reference)
feature, sandbox ve app ayarlarını açıklar; bu ayarların adını görmek native
araçların fiilen kapandığını kanıtlamaz. Public Rust source erişim denemesi
404 döndüğünden Rust uygulama kodunu denetlemiş olma iddiası yoktur.
