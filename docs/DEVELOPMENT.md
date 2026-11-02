# Yerel geliştirme ve toplu yayın

Geliştirmeler yerelde uygulanır ve test edilir. Normal yerel kurulum test edilen
geliştirme paketiyle güncellenebilir. GitHub'a birleştirme ve resmî sürüm yayını
her küçük düzeltmede yapılmaz: yaklaşık 3–5 anlamlı geliştirme bir grupta
toplanır; grubun sonunda yayın yapılır. Yerel bir paket oluşturmak GitHub'a
yükleme, birleştirme veya yayın başlatmaz.

## Yerel paket

Resmî sürümle aynı değişmez kurulum dizinini paylaşmamak için benzersiz bir
yerel etiket kullanılır. Örnek:

```bash
python3 packaging/build_release.py \
  --engine "$HOME/.local/share/rehkc/current/app/rea.bin" \
  --assets "$HOME/.local/share/rehkc/current/app" \
  --stage work/local-package --output work/local-dist \
  --local-build dev.20261027.1
```

Bu paket `0.3.0-dev.20261027.1` gibi ayrı bir sürüm taşır. Kaynak sürümü,
`packaging/release.json` ve GitHub sürümleri değiştirilmez. Kaynak kod değişince
etiket de artırılır (`dev.20261027.2` gibi). Yerel paket de aynı pinned motor,
Python ve dosya manifesti doğrulamalarından geçer. Uygulama dizinine hesap,
ayar veya kullanıcı oturumu eklenmez.

Kurulumdan önce ilgili testler ve paketin kurulum/motor/GUI kontrolleri yapılır.
Ardından aynı kullanıcı kurucusu kullanılır:

```bash
./work/local-package/install.sh
rehkc --version
```

Hesaplar, modeller ve mevcut oturumlar korunur. Sonraki resmî `0.3.0` paketi,
yerel `0.3.0-dev...` diziniyle çakışmadan normal kurucuyla yüklenebilir.
Çalışmakta olan eski pencere yüklenmiş eski kodu kullanır; güncel sürüm yeni
başlatılan pencerede çalışır.

## Deneysel orkestrasyon

Güncel bütüncül envanter: [REA/REHKC mimarisi, doğrulanmış yetenekler ve eksikler](ARCHITECTURE-CURRENT.md).
Ana hedef ve uygulama sırası: [Geliştirme yol haritası](ROADMAP.md).
Kalıcı görev/izin sözleşmesi, checkpoint ve resume: [DURABLE-TASKS.md](DURABLE-TASKS.md).
Gerçek çok motorlu kesinti doğrulaması: [DURABLE-ENGINES-LIVE.md](DURABLE-ENGINES-LIVE.md).
Kalıcı ürün Worker'ı ve native sonuç kurtarma: [LAB-WORKER.md](LAB-WORKER.md).
Gerçek model/motor/kesinti sonuçları: [LAB-WORKER-LIVE.md](LAB-WORKER-LIVE.md).
Worker kontrol çökmesi ve native execution ownership: [WORKER-CRASH-RECOVERY.md](WORKER-CRASH-RECOVERY.md).
Windows Lab Manager: [mimari/portability planı](WINDOWS-LAB-ARCHITECTURE.md),
[araç öncelikleri](WINDOWS-LAB-TOOLS.md), [ilk uygulama görevi W1](WINDOWS-LAB-PHASE1.md).
W1 uygulama/kullanım ve gerçek metadata/TTL kanıtı: [WINDOWS-LAB-W1.md](WINDOWS-LAB-W1.md).
W2a platform sözleşmeleri, gerçek Windows import ve POSIX native recovery:
[PLATFORM-W2A.md](PLATFORM-W2A.md); bu rapor W2a'nın tarihsel backend sınırını açıklar.
W2b-A gerçek Windows foreground Worker, NTFS/Job/named-pipe ve canlı doğrulama:
[WINDOWS-LAB-W2BA.md](WINDOWS-LAB-W2BA.md). Kalıcı servis kurulumu W2b-B'dedir.
W2b-B gerçek ayrı Windows SCM Control/Executor servisleri, özel runtime,
kurulum/yönetim/rollback ve crash/restart sınırları:
[WINDOWS-LAB-W2BB.md](WINDOWS-LAB-W2BB.md). Bu opt-in laboratuvar kurulumu
normal REHKC masaüstü sürümünü güncellemez.
W3-A ayrı Windows servislerinden mevcut borrowed IDA MCP read operasyonları,
Kubuntu pinned SSH relay ve gerçek model/receipt recovery kanıtı:
[WINDOWS-LAB-W3A.md](WINDOWS-LAB-W3A.md). Kalıcı servis upgrade'i değildir.

Yerel, opt-in çok ajanlı ilk aşamanın doğrulanmış envanteri, sınırları ve çalıştırma komutları: [ORCHESTRATION-PHASE1.md](ORCHESTRATION-PHASE1.md). Normal GUI akışı değiştirilmedi.

Faz 2 gerçek yerel model, motor entegrasyonu ve doğrulanmış yeniden planlama: [ORCHESTRATION-PHASE2.md](ORCHESTRATION-PHASE2.md).

Faz 2 tamamlama: [OAuth, Ollama kuyruk/timeout ve gerçek bağlam sınırları](ORCHESTRATION-PHASE2-COMPLETION.md).

Faz 3A: [Sandbox Manager, gerçek envanter, güvenlik kapıları ve kalan guest/API engelleri](SANDBOX-PHASE3A.md).

Resmî IDA MCP: [Statik sağlayıcı, ajan kanıtları, kullanım ve gerçek test sınırları](IDA-MCP.md).

IDA Critic takibi: [Kanıta bağlı xref yeniden planlama, bütçe ve atıf kontrolleri](IDA-CRITIC-FOLLOWUP.md).
