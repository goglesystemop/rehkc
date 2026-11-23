# Rol paneli açıklama yenileme düzeltmesi

2026-11-19, HEAD `4a328ed`, commit/push yok.

Kök neden: bilgi notu katalog/varsayılan kural işlemi sırasında seçimlerin
anlık kopyasını içeriyordu. Manuel mod/model/sabitleme sinyalleri bu kopyayı
yenilemiyordu. Sağlayıcı değişimi tabloyu güncellese de not eski kalabiliyordu.

`app/rehkc_role_panel.py` içinde tek `_update_notice` metodu durum mesajını
güncel tablo açıklamasından ayırır. Mod, model, sağlayıcı sonrası tablo yenileme
ve pin değişimlerinde açıklama yeniden üretilir; sağlayıcı ve sabitleme durumu
da gösterilir. Katalog ve kayıt açma yolları aynı metodu kullanır. Kullanılamayan
seçimin placeholder'ı eski model adı yerine görünür. Immutable belge, backend,
Critic, inference, yetki ve rol politikası kodları değiştirilmedi.

Testler:

- Başlangıç rol paneli: 15/15.
- Son modelsiz ilgili regresyon: rol paneli 18, goal UI 8, task form 23,
  routing UI 9: **58 passed, 0 failed, 0 skipped**. Tam geniş paket yeniden
  çalıştırılmış gibi sunulmaz.
- Üç yeni regresyon: manuel/model/sağlayıcı/pin değişimi; immutable kaydın
  kilitli yeniden açılması; katalogda kaybolan modelin nottan kaldırılması.
- `tests/role_notice_kde.py`: gerçek exposed KDE/Wayland Qt pencerelerinde
  QTest klavye olayları; fixture katalogla seçim/katalog yenileme, yeni UI
  kaydını saklama/açma ve önceki gerçek kabul kaydını offline açma doğrulandı.
  Yeni fixture kaydı için worker launch intercept edilir; gerçek analiz kabulü
  iddia edilmez. Python socket bağlantısı test boyunca yasaktır: inference,
  OAuth refresh, model listeleme/yükleme/boşaltma **0**.

Kanıt: `work/ankare-role-notice-20261119/`, `kde-final/proof.json`,
`kde-final/notice-and-table.png`, ilgili test logları ve `preservation.json`.
Önceki gerçek GUI kabul manifestindeki 26 artefaktın hash'i aynıdır.
Eski RUN_ID yürütülmedi veya resume edilmedi; yalnız mevcut offline reader ile
açıldı. Kaynak değişiminde mevcut code-pin güvenliği korunur; migration yapılmadı.

Değişen dosyalar: panel modülü, `tests/test_role_panel.py`, yeni
`tests/role_notice_kde.py` ve bu rapor. Turnuva, 0.4.0, LM Studio ayarları,
VM'ler, Procmon ve önceki kanıtlar korunur. Yeni altyapı veya model çağrısı yok.
