# AnkaRe — gerçek LM Studio isteği sırasında worker kesintisi

2026-11-18; `feat/local-orchestration-core`, HEAD `4a328ed` ve mevcut çalışma
ağacı. Üretim uygulama kodu değiştirilmedi; commit/push yoktur.
Kanıt kökü: reponun kardeşi `work/ankare-inflight-20261118/`.
İndeks: `ANKARE-INFLIGHT-RECOVERY-EVIDENCE.json`.

## Kapsam

Bu, **tek gerçek Critic kapanış isteğinin** in-flight kurtarma testidir.
Yeni bir tam Planning/Analysis/Ghidra analizi veya model karşılaştırması
yapılmadı. Ön koşullar açıkça test fixture'ıdır: önceki Critic belirsizliği
ve Analysis'in `checksum(3)=18` iddiası `controlled_precondition_not_a_model_response`
etiketiyle ayrı kaydedildi. Bu ön koşullar gerçek eski model kararları gibi
sunulmadı. Zararsız, kaynak kodu bilinen ELF derlendi; iddia mevcut bağımsız
ELF/objdump doğrulayıcısıyla gerçekten kontrol edildi. Hedef çalıştırılmadı.
Ardından mevcut `close_no_actions → decide → LocalModelAdapter` yolu,
RunCoordinator ve mevcut operation/checkpoint/receipt mekanizması çalıştı.

Yalnız zaten yüklü LM Studio API kimliği `gemma4-12b` kullanıldı.
Model yükleme/boşaltma, GUI/ayar değişikliği, bulut çağrısı, VM veya native
analiz motoru çağrısı yapılmadı. Testin bağımsız objdump adımı Ghidra/IDA
çalıştırmak değildir. Test fixture'ı genel analiz başarısı iddiasında bulunmaz.

## Önce model kullanmayan testler

109 mevcut test geçti: Critic closure 20, decision repair 26, durable tasks
33, task-contract recovery 4, model completion 13 ve LLM orchestration 13.
Yeni gözlem sürücüsünün 7 unit testi de geçti: toplam **116/116**, sıfır
başarısız/atlanan. Model çağrısı yoktur. Son kaynak uygulama modülleri önceki
1079 testlik kaynağın aynısı olduğundan, tüm paketi gereksiz yere yeniden
çalıştırmak yerine bu ilgili alt küme çalıştırıldı.

## İlk canlı deneme: kesinti uygulanmadı

`live/`, RUN_ID `ec657d66839343d4885d6cd0e6dbe6c0`:
tek gerçek POST ve tek tam yanıt oluştu. Fakat LM Studio, günlüklerde her
mesajın ortasını `<Truncated in logs>` ile kestiği için hedefe konmuş benzersiz
korelasyon işareti sunucu kaydında görünmedi. Sunucunun token üretimini bu
isteğe yeterli kesinlikle bağlamadan worker kesilmedi. İşlem doğal tamamlandı;
`proof.status=not_exercised` olarak korundu. Bu **in-flight recovery başarısı
değildir**; kesinti/resume uygulanmadı ve kayıt sonradan değiştirilmedi.

Yalnız test sürücüsü düzeltildi: inert korelasyon işareti, loglarda görünen
system mesajı başına kondu ve özel operatör test yapılandırmasına pin'lendi.
Bu, model yanıtı değiştirme, inference'ı bekletme veya üretim kodu değişikliği
değildir. Log kısaltmasına karşı prefix sınırı model kullanmayan testle
doğrulandı. Bu nedenle bir ayrı canlı deneme daha gerekti; iki deneme farklı
RUN_ID/veritabanları kullanır, performans karşılaştırması yapılmaz.

## Gerçek in-flight kesinti

`live-correlated/`, RUN_ID **`64d3385c4ddd42f2b3e3efba6af9d1a5`**.
Mantıksal görev: **`decision/critic/0`**.
İstek kanıtı #7, kapanış admission #6, önceki bağımsız verdict #4.

Birbirinden bağımsız gözlemler:

1. Gerçek socket syscall izi, `127.0.0.1:1234` bağlantısında POST başlığının
   ve **10188 byte gövdenin tamamının** `sendto` ile gönderildiğini gösterir.
   Gövde SHA256:
   `850dd32287874fee1ebe6fa58a8b7ca24ac4af37e6ffaa15cc7da6bf42f90df5`.
   İstemci socket'i `127.0.0.1:57222 → 127.0.0.1:1234`.
2. Sunucu logu aynı POST'ta benzersiz
   `ANKARE_INFLIGHT_be2d9d98c38c49f4b08e424083a86232` işaretini gösterir.
   İzleme aralığında başka POST yoktur. Sırf bir istemci "sent" kaydı yeterli
   kabul edilmedi.
3. LM Studio `gemma4-12b` chat completion'ını başlatır, slot task
   **13913**'ü çalıştırır ve kesintiden önce **`n_gen = 129`** bildirir.
   Bu, yalnız sıraya alınma veya prompt işleme değil, gerçek token üretimidir.
   129 son toplam token sayısı olarak değil, kesinti öncesi gözlenen ilerleme
   olarak raporlanır.
4. İstemci orijinal `HTTPConnection.getresponse()` çağrısına girmiştir.
   Yanıt başlığı veya `LocalModelAdapter.complete()` dönüşü görülmemiştir.
   `stream=false`; `strace` kesintiye kadar yanıt `recvfrom` kaydı içermez.
   Test sürücüsü yanıtı yapay bir gate'te tutmamıştır.
5. Salt okunur SQLite snapshot'ında `issued-closure` checkpoint'i vardır;
   `outcome-0`, kapanış sonucu ve karar receipt'i yoktur. Gerçek isteğe ait
   `agent_decision` yoktur. #2/#3 daha önce açıkça etiketlenmiş fixture
   kararlarıdır; model yanıtı gibi sayılmamıştır.

Bu şartlar hemen tekrar kontrol edilerek yalnız **worker PID 223440**'a
SIGKILL gönderildi. Sürücü, worker'ın kendi başlattığı tracer'ın çocuğu
olduğunu doğruladı. Sinyal zamanı Unix ns **1795025470888629956**.
Network trace worker'ın ve onun thread'lerinin SIGKILL ile bittiğini gösterir;
process group veya servis hedeflenmedi.

Kesinti sonrasında LM Studio günlüğü **"Client disconnected. Stopping
generation..."** ve task 13913'ün bırakılmasını kaydetti. Dolayısıyla gerçek
üretim istemci bağlantısı kaybolunca durdu. Sunucunun bağlantı kopunca kendi
isteğini durdurması, modelin unload edilmesi veya LM Studio servisinin
kapatılması değildir. Doğrudan cancel/stop API çağrısı yapılmadı.
Sunucuda kesinti sonrasında bir `Generated prediction` log başlığı da vardır;
bu, AnkaRe'ye teslim edilmiş/kalıcı kayda alınmış tam yanıt değildir ve
başarılı ajan kararı olarak içeri aktarılmadı.

## Aynı RUN_ID ile resume ve bütünlük

İki resume yapıldı. Gerçek model POST sayısı **1 → 1 → 1** kaldı. Test
sürücüsünün yeni inference/POST tripwire'ı tetiklenmedi. Sonuç mevcut
issued-without-outcome kontrolüyle belirsiz kabul edildi:

- #8 `model_failure.reason=closing_response_unknown`, retry/repair kapalı.
- #9 operation receipt: `result=[null,7]`; bu başarılı LLM yanıtı değildir.
- #10 kapanış sonucu: `state=unresolved`, `decision=null`,
  `goal_verified=false`. Önceki ham Critic korunur.
- Run durumu `paused` tutuldu; belirsiz cevap analiz başarısı sayılmadı.

| Ölçüm | Kesinti öncesi | İlk resume | İkinci resume |
|---|---:|---:|---:|
| Gerçek model POST | 1 | 1 | 1 |
| Model çağrı rezervasyonu | 1 | 1 | 1 |
| Token rezervasyonu | 34816 | 34816 | 34816 |
| `claim/3/0` deneme / receipt | 1 / #5 | 1 / #5 | 1 / #5 |
| `decision/critic/0` yerel işlem denemesi | 1, running | 2, receipt #9 | 2, aynı receipt |
| Evidence satırı | 7 | 10 | 10 |
| Checkpoint satırı | 5 | 7 | 7 |

Karar görevinin ikinci **yerel compute denemesi**, journal'da yarım kalmış
işlemin uzlaştırılması ve kalıcı bilinmeyen-sonuç receipt'inin yazılmasıdır;
ikinci HTTP inference değildir. Bu ayrım sayaçlarda açıkça gösterilmiştir.
Resume pencereleri nedeniyle active_ms 120000'den 360000'e, toplam yerel
işlem attempt rezervasyonu 2'den 3'e çıktı. Model/token rezervasyonu veya
orijinal wall deadline genişletilmedi.

Kesinti öncesindeki #1–#7 evidence payload/digest'leri, beş eski checkpoint,
tamamlanmış claim görevi ve receipt #5 byte düzeyinde aynıdır. İlk resume
yalnız unknown çözümleme kanıtlarını ekledi. İkinci resume'da evidence,
durable_tasks, durable_attempts, durable_checkpoints ve durable_imports
içerikleri ilk resume ile aynı kaldı. Hedef SHA256, RUN_ID ve görev kimlikleri
korundu; SQLite integrity kontrolü `ok`. Journal'ın owner/fence/heartbeat
ve resume olaylarının değişmesi beklenen yaşam döngüsüdür.

## Önceki kesinti senaryosundan farkı ve riskler

Önceki `ANKARE-CRITIC-CLOSURE.md` canlı testinde model yanıtı, kapanış
outcome'u ve final checkpoint zaten kayıtlıydı; native cleanup sonrasında
worker kesilmişti. Orada doğru davranış tamamlanmış kararı yeniden okumaktı.
Burada sunucu token üretirken HTTP yanıtı henüz gelmemişti; doğru davranış
**tamamlanmış bir cevap varmış gibi davranmamak ve isteği tekrar etmemektir**.

Doğrulanan garanti Critic'in özel kapanış çağrısı ve mevcut immutable
issued/outcome mekanizması içindir. Tüm Planner/Analysis ilk transport
çağrılarının retry politikası bu testle doğrulanmış sayılmaz. Sunucunun
bağlantı kesildikten sonra ürettiği tam/yarım cevabı geri getirme veya
server-side idempotency özelliği eklenmedi. Gerçek token tüketim toplamı
yanıt olmadığından kesin bilinmiyor; mevcut muhafazakâr rezervasyon korunur.
Sunucu logları okunamıyor, korelasyon belirsiz veya yanıt önce tamamlanmış
olsaydı test `passed` sayılmayacaktı.

Gerçek üretim kusuru bulunmadığı için uygulama kodu değiştirilmedi.
Eklenenler yalnız opt-in `tests/critic_inflight_live.py`, yedi model kullanmayan
gözlem testi, bu rapor ve JSON manifestidir. Turnuva, eski kanıtlar,
REA Desktop 0.4.0, VM'ler ve Procmon'a dokunulmadı. Model ayarları/yüklü
instance metadata'sı değişmedi. Commit/push yapılmadı.
