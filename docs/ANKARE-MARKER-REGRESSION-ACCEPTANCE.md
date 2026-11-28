# AnkaRe marker kapasite regresyon kabulü

**Modelsiz kabul tamamlandı.** Son sabit kaynakla 96 paket ve 1582 test baştan çalıştırıldı. 1.580 geçti, 2 mevcut test atlandı, 0 başarısızlık ve 0 hata. Önceki yedi sonuç ayrı çalıştırmada **7/7** doğrulandı. Atlanan iki mevcut test, opt-in kurulu Codex CLI + localhost fixture testleridir. Önceki başarısızlık logları ve beklenen test sonuçları korundu.

| Önceki sonuç | Doğrulanan neden | Gerçek fixture decoder |
|---|---|---|
| `test_claim_collection_idempotent_and_final_summary_not_global_proof` | checksum çözümü unsupported kaldığı için refuted sayısı 0 oldu. | Geçti |
| `test_critic_rechecks_refutation_once_with_real_verifier_scripted_model` | Refuted verdict oluşmadığı için scripted Critic düzeltmesi çağrılmadı. | Geçti |
| `test_real_loop_15_refuted_18_verified_and_provenance_saved` | Checksum aralığı arşivde yoktu. 18 sonucu ve 15 refutation kaydı üretilemedi. | Geçti |
| `test_real_o0_o2_binaries_match_separate_formula_oracles` | İlk O0 transform aralığında offline sürücü PermissionError verdi. | Geçti |
| `test_real_unsupported_syscall_does_not_run_target_or_guess_result` | Unsupported sonucu oluştu. Gerekçesi syscall yerine arşiv eşleşmemesiydi. | Geçti |
| `test_target_hash_is_streamed_not_read_whole_into_ram` | Offline sürücü fixture hash’ini Path.read_bytes() ile alırken testin unbounded-read denetimine takıldı. | Geçti |
| `test_ordered_loop_critic_cites_cloud_review_and_independent_verdict` | Transform aralığı arşivde yoktu. Bağımsız verdict verified yerine unsupported oldu. | Geçti |

Quality routing hatası önceki offline sürücüye aitti. Bu koşunun fixture sürücüsü hash'i dosya akışından hesapladı ve aynı testin kendi `Path.read_bytes()` koruması yerinde kaldı. İlk tam denemede çalıştırıcının verdiği `-v` seçeneği beş test betiğinde worker modu olarak yorumlandı. İlk loglar korundu. Çalıştırıcı repo testlerini argümansız çağıracak şekilde düzeltildi, ardından 96 paketin tamamı baştan çalıştırıldı. Repo `app/` ve `tests/` source pin'i bu tur boyunca aynı kaldı.

## Decoder kimliği ve eksik arşiv eşleşmeleri

AnkaRe'nin decoder kimliği `204cde35b326790687e09e2d5dc6cb1f304455fce9277f98fd912cb2108f84a0` SHA256 değerli mevcut `objdump` sarmalayıcısı. Çağırdığı GNU binary'nin SHA256 değeri `44f07f8da860b15bd4dec909f229dec536595fb170a616fe3ab29c7b21c9736f`. Eşleşmede hedef ELF'nin tam SHA256 değeri ve yarı açık adres aralığı kullanıldı.

| Hedef ELF SHA256 | Başlangıç | Bitiş hariç | Gerçek decoder olayları |
|---|---|---|---|
| `4d8f74f0acaf6b31eabaeacc11bccc45ffae73baeb4e8b8e7db82b1806ccea4b` | `0x401106` | `0x40111b` | test_real_o0_o2_binaries_match_separate_formula_oracles ×1, claim_validation ×1 |
| `4d8f74f0acaf6b31eabaeacc11bccc45ffae73baeb4e8b8e7db82b1806ccea4b` | `0x401137` | `0x401168` | test_claim_collection_idempotent_and_final_summary_not_global_proof ×1, test_critic_rechecks_refutation_once_with_real_verifier_scripted_model ×2, test_real_loop_15_refuted_18_verified_and_provenance_saved ×2, test_real_o0_o2_binaries_match_separate_formula_oracles ×1, claim_validation ×6 |
| `4d8f74f0acaf6b31eabaeacc11bccc45ffae73baeb4e8b8e7db82b1806ccea4b` | `0x401168` | `0x401176` | test_real_unsupported_syscall_does_not_run_target_or_guess_result ×1, claim_validation ×1 |
| `da5095a83878e91e7593580f48e31d3fc17375eb608f5ef4777f20e700dfe751` | `0x401106` | `0x40111f` | test_ordered_loop_critic_cites_cloud_review_and_independent_verdict ×2, quality_routing ×1, role_models ×2 |
| `da5095a83878e91e7593580f48e31d3fc17375eb608f5ef4777f20e700dfe751` | `0x401174` | `0x401186` | critic_routing ×1 |

Tam pakette 655 decoder çağrısı, 160 doğrulanmış fixture derlemesi ve 0 guard reddi kaydedildi. Decoder yalnız üç gözden geçirilmiş C kaynağının taze geçici derlemelerine, derleme kaydı ve dosya hash'i eşleştikten sonra uygulandı. Keyfi ELF hedefi yürütülmedi. Model sağlayıcısı ve Ghidra davranışları mevcut test taklitleri ile sınandı.

## Kapasite ve bütünlük

29 context capacity testi tam regresyonun içinde yer aldı. Negatif admission, SIGKILL, unknown recovery, 17. citation reddi, provenance ve iki ayrı süreçte tamamlanmış scripted replay kontrolleri çalıştırıldı. Sertifika `/2` mevcut case'ten yeniden hesaplandı. Safety 512 bayt ve Critic predictive değeri **14.729 / 14.848 bayt**.

- Case SHA256 `c7784d0969762bfc8a8e0a035df771c6236e757ef6aac3cf7728d0ee4e840d55`
- Source pin SHA256 `a5062c24091afe1d2bcb27e9e00879c38dc7f51dfc2337f264fd0abc75e1f640`
- Sertifika SHA256 `c94e0c0be0780da9e511ae437970d0d9dd1dbd24e7fa19cd58bab5f47933a46c`
- Implementation SHA256 `44f09246332cccbba39b3a98384891cb687e0ff9919b8e5d88d0947ecb40c95b`

Önceki 745 tarihsel dosya ve marker paketinin 219 artefaktı aynı SHA256 değerini verdi. Buna 23 tarihsel SQLite dosyası ve eski frozen RUN verisi dahil. Bu kabul fixture tabanlıdır. Canlı uçtan uca kabul yapılmadı. Commit/push yok.

[Kanıt manifesti](/home/poyrazhkc/Documents/Codex/2026-10-26/kanka-imdi-bizim-githubda-rehkc-adl/work/ankare-marker-regression-20261121/evidence-manifest.json) · [Tam regresyon özeti](/home/poyrazhkc/Documents/Codex/2026-10-26/kanka-imdi-bizim-githubda-rehkc-adl/work/ankare-marker-regression-20261121/full-clean/summary.json) · [Önceki kapasite raporu](/home/poyrazhkc/Documents/Codex/2026-10-26/kanka-imdi-bizim-githubda-rehkc-adl/work/rehkc/docs/ANKARE-MARKER-CAPACITY.md)
