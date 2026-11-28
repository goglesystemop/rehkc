# W3-D son doğrulama

Başlangıç HEAD'i `b03f261`, dal `feat/local-orchestration-core`, çalışma ağacı
temizdi. Önceki Gemma4 koşusu ve ilk W3-D kanıtları
[W3-D raporunda](WINDOWS-LAB-W3D.md) duruyor. Bu tur modelsiz recovery
provasını ve son kaynak regresyonlarını kapsıyor.

## Linux Control başlangıcı

İlk tam koşu 554/554 geçti. Ek resume testleriyle sonraki tam koşuda
Lab Execution 16 testten birinde ilk `capabilities` yanıtı boş geldi.
Hata önceki W3-D koşusundaki JSON çözümleme hatasıyla aynıydı. Bu senaryo
yerel geçici bir Unix soketi ve inert fixture kullanır.

Gateway kabul iş parçacığını başlattıktan sonra hazır işaretini açıyordu.
İlk istek araya girdiğinde handler bağlantıyı yanıt vermeden kapatıyordu.
Yeni regresyon hazır bildirimini bekletip ilk RPC'yi bu aralıkta gönderdi
ve eski kodda aynı hatayı üretti. Düzeltme gateway'i, Executor kimliği
doğrulandıktan ve durdurma handler'ları kurulduktan sonra, kabul iş
parçacığından önce hazır işaretliyor. Kimlik ve fencing kontrolleri aynı.

Düzeltme sonrası **37 pakette 557/557** test temiz geçti. Buna
Lab Execution 17/17 ve semantik 14/14 dahil. Windows foreground
Worker regresyonu da son kaynakla geçti.

## IDA MCP teşhisi

Kubuntu systemd tüneli aktif ve `127.0.0.1:18737` üzerinde dinliyordu.
Tünelden MCP initialize yanıtı gelmeden bağlantı kapanıyordu. Windows'ta
`127.0.0.1:8737` listener sayısı sıfırdı ve doğrudan initialize
`WinError 10061` aldı. VM boot kaydı, son MCP görev başlangıcından daha
yeniydi. Mevcut `REA-IDA-MCP` görevi `rea-lab` için Interactive
logon kullanıyor. Masaüstü oturumu yokken mevcut görevi tetikleme
girişimi yeni bir başlangıç üretmedi.

Operatör `rea-lab` oturumunu açınca Windows loopback ve Kubuntu tüneli
ayrı ayrı initialize yanıtı verdi. Tünelde MCP `2025-03-26`, IDA MCP
`20261028.0.3` ve altı araç `tools/list` ile doğrulandı.
`list_databases` boş döndüğü için önceki instance bu VM boot'unda
kullanılamadı. Canlı test daha önce onaylanmış Notepad SHA256'sıyla
eşleşen ayrı bir Windows kopyası kullandı. IDA, `0x14000ad5c` adresinin
pseudocode'unu döndürdü. POSIX Worker bu kopyanın `f07b8cbdb175`
instance'ına sabitlendi ve sonuçta dosya yolu, SHA256 ve instance pin'i
eşleşti. Test sonunda yalnız bu veritabanının MCP lease'i bırakıldı.

İlk W3-D POSIX koşusu IDA bağlantısında kesilmişti. Son kaynakla gerçek
POSIX koşusu `a3e5bf24293546ecbe8fb3e2fa60191b` geçti. Control
`SIGKILL` aldığında IDA tamamlanmış, Ghidra headless işlemi çalışıyordu.
Yeniden başlayan Control aynı Executor'a bağlandı. IDA ve Ghidra
receipt'leri tekrar istekte aynı kaldı ve iki işlem de birer native
dispatch yaptı. Yalnız test Executor'ı düzgün biçimde durduruldu.

## Aynı run üzerinde tekrarlı resume

İlk stabilizasyon koşusu `bcb9b8433bc24b7c9cbbf5ec62f42fcd` ve Frida
operation `857bb2202aa39cb074d3574f3dda894e1f80545108949af5422bbd9a6f23eb87`.
Control kesilirken Frida hedefi çalışıyordu. Aynı Executor, Control çıkışı
sonrasında receipt'i tamamladı. İlk resume, Ghidra kanıtı **3** ile Frida
receipt **5**, gözlem **6** ve sonuç **7** bağlarını korudu.

İkinci resume geçti. İlk üçüncü resume girişimi test sürücüsünün aynı
`repeat-report.json` dosyasını tekrar oluşturmaya çalışmasıyla durdu.
Çıkış dosyası her denemeye özgü hale getirildikten sonra üçüncü resume
aynı RUN_ID, OPERATION_ID ve servis kaydıyla başarıyla tamamlandı.
Yerelde 18 kanıt, 7 görev, 7 attempt, 2 import ve bütçe tüketimi
değişmedi. Ghidra bir kez çalıştı. Windows'ta Frida ve holdout için birer
dispatch, toplam bir attach ve iki observation vardı. Korelasyon **9**,
aday **11**, validator receipt **13**, gözlem **14** ve differential
**17** içerikleri aynı kaldı. Bağımsız test **12/12** eşleşti.
Yanlış aday keşifte **3/3** eşleşti, holdout'ta **7** karşı örnek verdi.
İzole servis çiftinin kayıtları kaldırıldı, kanıtlar saklandı.

Başlangıç yarışı düzeltmesinden sonra gerçek Windows SCM hibrit koşusu
`a951c52265a84155b27a9892d238ce65` geçti. Frida operation kimliği
`2c01ddf64b5508361f6fb53f9a93ddec04e2fdf6db46100fe9a03378b8db64f0`.
Aynı Executor Control çıkışından sonra receipt'i tamamladı ve aynı
kimliklerle üç resume geçti. İki tekrar boyunca 18 kanıt, 7 görev,
7 attempt, 2 import, 2 uzak observation ve bütçe tüketimi değişmedi.
Frida ve holdout birer native dispatch yaptı. Frida attach sayısı 1,
Ghidra görev denemesi 1 kaldı. SQLite kanıtları Ghidra **3**, Frida
receipt/gözlem **5/6**, korelasyon **9**, aday **11**, bağımsız
receipt/gözlem **13/14**, differential **17**. Son SCM koşusunda da
**12/12** eşleşme ve yanlış aday için **7** karşı örnek alındı.
Her iki izole test servis çifti kaldırıldı ve kalıcı servis durumları
önceki kayıtla eşleşti.

## Tamamlanmış sonuçlara erişim

`--resume` giriş noktası uzak Worker capabilities bilgisinden sabit
yapılandırmayı kurduktan sonra kalıcı run'ı açıyor. Bu yüzden tamamlanmış
run'da yeniden yürütme gerekmese de canlı Worker'a ulaşılması gerekiyor.
Salt okunur SQLite incelemesi yerelde yapılabilir. Bu tur resume
admission'ındaki kod, yetki, hedef ve yapılandırma pinleri korundu.
İleride doğrulanmış çevrimdışı sonuç görüntüleme ayrı bir komut olarak
ele alınabilir.

Yeni geliştirmeyi engelleyen bir W3-D regresyonu kalmadı. IDA canlı
analizi için mevcut Windows oturumunda MCP'nin ve onaylı hedef
instance'ının hazır olması gerekiyor. Önceki boot'un IDA instance'ı bu
koşuda yeniden kullanılmadı.

[Stabilizasyon kanıt manifesti](WINDOWS-LAB-W3D-STABILIZATION-EVIDENCE.json) ·
[Önceki W3-D kanıt manifesti](WINDOWS-LAB-W3D-EVIDENCE.json).
