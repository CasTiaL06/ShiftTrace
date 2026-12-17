# Simülatör kılavuzu (yalnızca izole ortam)

> Simülatör yalnızca **kendi test pencerelerini** yönetir. Gerçek oyun davranışını taklit ettiğini iddia etmez. Otomatik klavye/fare girdisi üretmez. Windows'un foreground kurallarını aşmaya çalışmaz: `Activate()` reddedilirse bu sonuç olarak kaydedilir.

## Adımlar
1. **Simulator**'ı açın, senaryoyu seçin (varsayılanlar otomatik dolar), **Başlat**'a basın. "Probe onayını bekle" açıkken Simülatör 45 sn bekler ve ekranda **probe komutunu** gösterir.
2. Ayrı bir terminalde komutu çalıştırın: `dotnet ShiftTrace.EventProbe.dll watch --manifest "<yol>\session.json"`. Probe, manifestteki PID'ler için hook kaydeder ve `probe-ack.json` yazar; senaryo bundan sonra başlar.
3. Senaryo bitince Probe'a Ctrl+C yapın (manifest "Finished" olunca da kendiliğinden biter). `probe-recording.json` yazılır.
4. Simülatörde **Probe çıktısıyla karşılaştır** veya: `dotnet ShiftTrace.EventProbe.dll compare --session-dir "<oturum klasörü>"` → `report.json`, `report.csv`.

## Olay kaybı deneyleri (Probe seçenekleri)
| Deney | Komut/Senaryo |
|---|---|
| Normal yoğunluk | `NormalCreate`, `ShowHide` |
| Hızlı geçişler | `RapidSwitching` |
| Kısa ömürlü pencereler | `ShortLivedPopups` |
| Yoğun akış | `EventStorm` |
| Yavaş tüketici | `watch ... --consumer-delay-ms 20` |
| Sınırlı kuyruk / taşma | `watch ... --queue-capacity 8` (isteğe bağlı `--drop-oldest`) |
| Kapanış sırasında | `ControlledShutdown`, ya da simülatörü çalışırken **Durdur** |

## Raporu okuma
- **Required eşleşmeyen**: simülatör üretti; probe callback'e hiç teslim edilmediğini görüyor (ve uygulama kuyruğunda düşmedi) → Windows tarafı teslim etmedi VEYA hook o anda kayıtlı değildi VEYA eşleştirme toleransı dışında kaldı. Kesin hüküm değildir.
- **Uygulamada düşen**: Windows teslim etti, kuyruk taştı. Ayrı sayılır.
- **BestEffort eşleşmeyen**: beklenen (ör. odak, konsol penceresi). Hata sayılmaz.
- **Eşleşmeyen gözlem / yinelenen / sıra ihlali**: bilgi amaçlıdır; sezgisel eşleştirmenin sınırlarını gösterir.
- **Eşleştirme toleransı:** önce -20 ms, sonra +1500 ms; yinelenen penceresi 50 ms (`--pre-ms`, `--max-latency-ms`).

## Bilinen sınırlamalar
- Konsol senaryosunun sonucu "varsayılan terminal uygulaması" ayarına bağlıdır (Windows Terminal ise pencere başka süreçte olabilir): olaylar BestEffort.
- Çoklu monitör senaryosu tek monitörde **ATLANIR** (başarılı sayılmaz). Farklı DPI'lı monitörlerde yerleşim yaklaşık olabilir.
- Manuel Alt-Tab: yalnızca gözlem; geçişleri siz yaparsınız, sonuçta "eşleşmeyen gözlem" olarak listelenir.

## Çalıştırma modeli (FAZ 01A.3): DLL tabanlı, framework-dependent
Test paketlerinde **yerel `.exe` yoktur**; araçlar `dotnet` ile çalışır (`UseAppHost=false`, .NET 10 Desktop Runtime gerekir):
```
dotnet ShiftTrace.Simulator.dll
dotnet ShiftTrace.EventProbe.dll watch --manifest "<yol>\session.json"
```
Simülatör açılırken `dotnet.exe` nedeniyle bir konsol penceresi görünür; bu beklenen ve zararsızdır (kapatmayın). Simülatör alt süreçleri de `dotnet <ShiftTrace.Simulator.dll> --child ...` biçiminde başlatır (`ChildLaunch`). Her komutu ilgili paket klasöründe çalıştırın; Sandbox'ta `dotnet` yeni açılan kabukta PATH'te olmayabilir, tam yolu kullanın: `& "C:\Program Files\dotnet\dotnet.exe" ...`. Bu yol Windows'ta henüz denenmedi (CI sonucu bekleniyor).
