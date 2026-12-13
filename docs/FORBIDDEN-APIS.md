# Yasaklı API ve teknikler

Kaynak: `security/audit-policy.json` (tek doğruluk kaynağı). Üretim koduna **ve** test araçlarına uygulanır.

| Grup | Örnekler |
|---|---|
| Süreç erişimi | `OpenProcess`, `NtOpenProcess`, `QueryFullProcessImageName`, `Process.GetProcesses/GetProcessById/GetProcessesByName/GetCurrentProcess`, `MainModule` |
| Bellek / enjeksiyon | `ReadProcessMemory`, `WriteProcessMemory`, `VirtualAllocEx`, `CreateRemoteThread`, `NtCreateThreadEx`, `QueueUserAPC`, `SetThreadContext`, `LoadLibrary*`, `GetProcAddress`, `NativeLibrary`, `GetDelegateForFunctionPointer` |
| Hook / girdi | `SetWindowsHookEx`, `WH_KEYBOARD_LL`, `WH_MOUSE_LL`, `RegisterRawInputDevices`, `GetAsyncKeyState`, `WINEVENT_INCONTEXT`, `SendInput`, `keybd_event`, `mouse_event`, `SendKeys` |
| Pencere müdahalesi | `SetForegroundWindow`, `SwitchToThisWindow`, `ShowWindow(Async)`, `BringWindowToTop`, `PostMessage`, `SendMessage` |
| İzleme alternatifleri | ETW (`TraceEventSession`), WMI (`ManagementObjectSearcher`), UI Automation (`AutomationElement`) |
| Ekran | `CopyFromScreen`, `PrintWindow`, `BitBlt` |
| Sürücü / kernel | `.sys` dosyası, `DeviceIoControl`, `NtLoadDriver` |

## İstisnalar (dar, proje bazlı)
- `tools/ShiftTrace.Simulator`: `Process.Start` yalnızca kendi alt süreçleri için.
- Simülatör kendi test pencerelerini **WPF API'leriyle** yönetir (`Show/Hide/Close/Activate/WindowState`); bunlar Win32 `ShowWindow` vb. değildir ve yalnızca simülatörün kendi `Window` nesnelerine uygulanır.

## Tarama davranışı
Yorumlarda/dize sabitlerinde/belgelerde geçen adlar kullanım sayılmaz; **istisna** `DllImport(EntryPoint="...")` değerleridir. Derlenmiş çıktıda P/Invoke (ImplMap) ve yönetilen üye çağrıları ayrıca taranır. Yerel PE içe aktarmaları taranır; standart .NET apphost için yalnızca `LoadLibraryExW/LoadLibraryW/GetProcAddress` toleransı vardır.
