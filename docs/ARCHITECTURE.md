# Mimari (FAZ 01A)

Tek bir hedef: **simülatörün ürettiği gerçek Windows olaylarını kontrollü ortamda üretmek ve ölçmek.** Nihai takip motoru, SQLite, oyun algılama ve arayüz bu fazda YOKTUR. Windows Service, IPC, sürücü yoktur.

```
Simulator (WPF) ──yazar──► session.json (PID listesi)        ──okur──► EventProbe
   │ kendi test pencereleri + alt süreçler                          │ SetWinEventHook(OUTOFCONTEXT) yalnızca bu PID'ler için
   │ ◄──── probe-ack.json (hook kaydı onayı) ◄──────────────────────┤ özel mesaj döngülü iş parçacığı
   ▼                                                                ▼ callback → sınırlı kuyruk → tüketici
simulator-recording.json (BEKLENEN olaylar)            probe-recording.json (GÖZLENEN olaylar + düşenler)
                          └──────────► Core.RunEvaluator (eşleştirme, metrikler) ──► report.json / report.csv
```

## Projeler ve bağımlılıklar
`Core` (bağımlılık yok) ← `Platform.Windows` ← `EventProbe`; `Core` ← `Simulator`; `Core` ← `SecurityAudit`'ten bağımsız. Üretim/araç projelerinde NuGet paketi yoktur.

## Temel kararlar
- **Beklenen ve gözlenen olaylar ayrı türlerdir** (`ExpectedEvent`, `ObservedEvent`); kanıt seviyeleri ayrıdır.
- **Handshake:** Simülatör, probe hook kaydını onaylamadan pencere oluşturmaz (aksi halde ilk olaylar kaçar ve bu bir "Windows teslim etmedi" gibi görünürdü).
- **Kuyruk:** `BoundedEventQueue` callback'i asla bloklamaz; düşen olaylar `onDropped` ile saklanır ve **Windows teslim etmedi** sonucundan ayrı raporlanır.
- **Eşleştirme sezgiseldir:** tür + HWND (veya HWND bilinmiyorsa PID) + zaman penceresi; HWND yeniden kullanımı PID çelişkisiyle engellenir.
- **Zaman:** monotonik saat (QPC tabanlı `Stopwatch`) süreçler arası karşılaştırma için kullanılır (varsayım, bkz. PHASE-01A-REPORT); `dwmsEventTime` 32 bit taşma güvenli işlenir ama eşleştirmede kullanılmaz.
- **Hook yaşam döngüsü:** kayıt ve kaldırma aynı (mesaj döngülü) iş parçacığında; delege alanda tutulur ve `GCHandle` ile sabitlenir; callback istisnaları yakalanıp sayılır.
