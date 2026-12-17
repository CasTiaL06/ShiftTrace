# FAZ 01A.3.1: PowerShell Paketleme Hotfix (kısa rapor)

**Durum:** hata yerelde gerçek PowerShell ile yeniden üretildi, düzeltildi ve sınandı; **Windows CI'da henüz doğrulanmadı.** FAZ 01B'ye geçilmedi; Actions sonucunuz bekleniyor.

## Kök neden (yeniden üretildi)
`package.ps1` içinde `$extra = if (...) { @('-p:UseAppHost=false') } else { @() }` yazılıydı. Tek elemanlı bir `if` ifadesinin sonucu **diziye değil string'e** dönüşür; `dotnet publish ... @extra` ise bu string'i **karakter karakter** ayrı argüman olarak geçirdi (`-`, `p`, `:`, `U`, `s`, ...). MSBuild yalnız `-` argümanını görüp `MSB1001: Unknown switch ... Switch: -` verdi. Aynı davranış PowerShell 7.7.0'da, argümanları yazdıran sahte bir `dotnet` ile birebir görüldü (`test-results/powershell-argument-check.txt`). A.1/A.2'de `-NoAppHost` kullanılmadığı için `$extra` boştu ve sorun görünmedi.

## Düzeltme
- `package.ps1`: tüm `dotnet` çağrıları açık `[string[]]` dizileriyle (`$publishArgs`, `$hashArgs`) ve `& dotnet @dizi` ile yapılıyor; `-p:UseAppHost=false` ayrı, tek argüman olarak ekleniyor. `UseAppHost=false` + `-r win-x64` + `--self-contained false` modeli aynen korundu. **Çalıştırılan komut satırı `Write-Host` ile günlüğe yazılıyor**; hata olursa komut ve çıkış kodu stderr'e basılıyor.
- `audit.ps1`: aynı güvenlik için `dotnet run` argümanları açık `[string[]]` dizisine (`$runArgs`) alındı ve günlüğe yazılıyor. `build.ps1`/`test.ps1`'de splat yok; değişiklik gerekmedi.
- Güvenlik politikası, denetimler, apphost mekanizması: **değişmedi.** Apphost tabanlı paketlemeye dönülmedi. Yeni özellik yok.

## Sonuçlar (yerel)
- **109 birim testi** (geçici xUnit-uyumlu koşturucu, gerçek xUnit değil): **109 geçti, 0 başarısız**. Önceki 107 aynen duruyor; 2 yeni regresyon: tüm `scripts/*.ps1` için "splat edilen değişken açık dizi olmalı, `if` ifadesinden atanmamalı" denetimi (eski kalıp bu testte **başarısız olurdu**) ve `package.ps1` sözleşmesi (açık dizi, günlüğe yazma, `-p:UseAppHost=false`, `-r win-x64 --self-contained false`).
- **Gerçek PowerShell 7.7.0 (Linux) + argüman yazdıran sahte `dotnet`:** `package.ps1` üç kipte (`-NoAppHost`, varsayılan, `-WithAppHost`) doğru ve ayrı argümanlar geçirdi: `-NoAppHost`/varsayılan → `publish <proje> -c Release -r win-x64 --self-contained false -o <klasör> -p:UseAppHost=false` (11 argüman; `-p:...` tek argüman), `-WithAppHost` → 10 argüman (`-p` yok); `hash` çağrısı `run ... -- hash --dir ... --out ...` doğru. `audit.ps1` (`-ExpectNoNative` ve şablon-keşif kipi), `build.ps1`, `test.ps1 -Integration` argümanları doğru; çıkış kodları 0.

## Doğrulanamayanlar
1. **Windows'ta gerçek `dotnet publish`/CI koşusu**, runner'daki PowerShell sürümü (burada 7.7.0; hata aynı mekanizmayla üretildi ama sürümler özdeş olmayabilir), WPF paketinin gerçek yayını.
2. Bu PowerShell derlemesinde `Archive` modülü yoktu: `Compress-Archive` testte taklitle değiştirildi (gerçek davranış CI'da görülecek). Sahte `dotnet` gerçek derleme/yayın yapmaz.
3. Gerçek xUnit/analizörler. Anti-cheat uyumluluğu hakkında iddia yok.

CI yine hata verirse yeni günlük, çalıştırılan tam `dotnet publish ...` komutunu gösterecek; lütfen o satırla birlikte iletin.

## Değişen dosyalar
`scripts/package.ps1`, `scripts/audit.ps1`, `tests/ShiftTrace.Tests/PackagingTests.cs`, `docs/PHASE-01A.3.1-REPORT.md`, `test-results/{local-shim-run,powershell-argument-check}.txt`.
