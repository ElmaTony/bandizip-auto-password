#include "installer.hpp"
#include "liquid_glass.hpp"
#include "output_snapshot.hpp"
#include "password_store.hpp"
#include "reporting.hpp"
#include "viewport.hpp"
#include <algorithm>
#include <atomic>
#include <cmath>
#include <commctrl.h>
#include <shellapi.h>
#include <shlobj.h>
#include <unordered_map>
#include <vector>
#ifndef WM_MOUSEHWHEEL
#define WM_MOUSEHWHEEL 0x020E
#endif
using namespace bzap;
using namespace bzap::ui;
namespace {

constexpr int LogicalWidth = 940;
constexpr int LogicalHeight = 792;
constexpr UINT_PTR ElevationTimerId = 1;
constexpr UINT_PTR AnimTimerId = 2;

enum ControlId {
    None = 0,
    ThemeLight = 10,
    ThemeDark,
    ThemeAuto,
    PathBox = 20,
    CopyPathButton,
    OpenFolderButton,
    BrowseButton,
    EnabledToggle = 30,
    NotifyToggle,
    VerifyToggle,
    RecycleToggle,
    PromptToggle,
    InstallButton = 100,
    RemoveButton,
    RecordsButton,
    ClearButton,
    RefreshButton
};

struct ControlAnim {
    float hoverT = 0.0f;
    float pressT = 0.0f;
    float focusT = 0.0f;
    float knobT = 0.0f;
};

struct ToastState {
    std::wstring text;
    VectorIconKind icon = VectorIconKind::Check;
    ColorArgb color = ColorArgb::From(255, 52, 199, 89);
    ULONGLONG startTick = 0;
    float alpha = 0.0f;
    bool active = false;
};

HWND mainWindow = nullptr;
HFONT titleFont = nullptr, headingFont = nullptr, sectionFont = nullptr, bodyFont = nullptr,
      bodyMediumFont = nullptr, smallFont = nullptr, badgeFont = nullptr, pathFont = nullptr;
HICON appIcon = nullptr;
UINT dpi = 96;
int scrollX = 0, scrollY = 0;
int viewportW = LogicalWidth, viewportH = LogicalHeight;
int originX = 0, originY = 0;
int wheelAccumV = 0, wheelAccumH = 0;
bool updatingViewport = false;
bool trackingMouse = false;

ThemeMode themeMode = ThemeMode::Auto;
bool isDark = false;
GlassPalette palette = MakeGlassPalette(false);

Settings currentSettings;
bool optionsEnabled = true;

UINT previewDpi = 0;
int previewWidth = 0, previewHeight = 0;
bool previewBottom = false;
bool preview = false;
bool previewDark = false;

HANDLE elevation = nullptr;
bool elevationInstalling = false;
std::wstring elevationResultPath;
std::atomic<unsigned long long> elevationSeq{0};

std::wstring installDirectory, packageDirectory, statusTitle, statusHint, passwordHint;
InstallStatus installStatus;

// 自绘交互状态机
ControlId hotId = None;
ControlId pressedId = None;
ControlId focusedId = None;
ControlId lastFocusId = None;
bool keyboardFocusVisible = false;
POINT cursorClient{-10000, -10000};
bool cursorInside = false;
std::unordered_map<int, ControlAnim> anims;
float refreshSpinDeg = 0.0f;
float refreshSpinTarget = 0.0f;
float animPhase = 0.0f;
ULONGLONG lastAnimTick = 0;
bool animTimerActive = false;
bool pendingMouseRepaint = false;
ULONGLONG lastMousePaintTick = 0;
ULONGLONG copySuccessUntilTick = 0;
ControlId tooltipHoverId = None;
ULONGLONG tooltipHoverStartTick = 0;
float tooltipAlpha = 0.0f;
float themeThumbPos = 2.0f;
bool themeTransitionActive = false;
float themeTransitionT = 1.0f;
ToastState toast;

// 图形缓存
PixelSurface frameSurface;
PixelSurface transitionFromSurface;
PixelSurface fullSharpBackdrop;
PixelSurface fullBlurredBackdrop;
PixelSurface sharpBackdrop;
PixelSurface blurredBackdrop;
int cachedFullW = 0, cachedFullH = 0;
bool cachedFullDark = false;
UINT cachedFullDpi = 0;
bool fullBackdropDirty = true;
int cachedBgW = 0, cachedBgH = 0, cachedBgScrollX = -1, cachedBgScrollY = -1;
bool cachedBgDark = false;
UINT cachedBgDpi = 0;
bool backdropDirty = true;

inline float DpiScale() {
    return (float)dpi / 96.0f;
}
inline int S(int n) {
    return MulDiv(n, (int)dpi, 96);
}
inline void SyncLayoutOrigin(int width, int height) {
    viewportW = width;
    viewportH = height;
    originX = std::max(0, (width - S(LogicalWidth)) / 2);
    originY = std::max(0, (height - S(LogicalHeight)) / 2);
}
inline RECT R(int x, int y, int w, int h) {
    return {originX + S(x) - scrollX, originY + S(y) - scrollY,
            originX + S(x + w) - scrollX, originY + S(y + h) - scrollY};
}
inline RECT LogicalRect(int x, int y, int w, int h) {
    return {S(x), S(y), S(x + w), S(y + h)};
}
inline float ThemeModeIndex(ThemeMode mode) {
    return mode == ThemeMode::Light ? 0.0f : (mode == ThemeMode::Dark ? 1.0f : 2.0f);
}
inline ThemeMode ActiveUiThemeMode() {
    return preview ? (previewDark ? ThemeMode::Dark : ThemeMode::Light) : themeMode;
}

UINT SystemDpi() {
    HMODULE user32 = GetModuleHandleW(L"user32.dll");
    using GetSysDpiFn = UINT(WINAPI *)();
    auto fn = user32 ? (GetSysDpiFn)GetProcAddress(user32, "GetDpiForSystem") : nullptr;
    if (fn)
        return fn();
    HDC screen = GetDC(nullptr);
    UINT dpiVal = screen ? (UINT)GetDeviceCaps(screen, LOGPIXELSX) : 96;
    if (screen)
        ReleaseDC(nullptr, screen);
    return dpiVal >= 72 ? dpiVal : 96;
}
UINT WindowDpi(HWND hwnd) {
    HMODULE user32 = GetModuleHandleW(L"user32.dll");
    using GetWinDpiFn = UINT(WINAPI *)(HWND);
    auto fn = user32 ? (GetWinDpiFn)GetProcAddress(user32, "GetDpiForWindow") : nullptr;
    UINT d = fn && hwnd ? fn(hwnd) : 0;
    return d >= 72 ? d : SystemDpi();
}
BOOL AdjustWindowRectWithDpi(LPRECT rect, DWORD style, BOOL menu, DWORD exStyle, UINT targetDpi) {
    HMODULE user32 = GetModuleHandleW(L"user32.dll");
    using AdjustExFn = BOOL(WINAPI *)(LPRECT, DWORD, BOOL, DWORD, UINT);
    auto fn = user32 ? (AdjustExFn)GetProcAddress(user32, "AdjustWindowRectExForDpi") : nullptr;
    if (fn)
        return fn(rect, style, menu, exStyle, targetDpi);
    return AdjustWindowRectEx(rect, style, menu, exStyle);
}
RECT WorkAreaForMonitor(HMONITOR mon) {
    MONITORINFO mi{sizeof(MONITORINFO)};
    if (mon && GetMonitorInfoW(mon, &mi))
        return mi.rcWork;
    RECT work{};
    if (SystemParametersInfoW(SPI_GETWORKAREA, 0, &work, 0))
        return work;
    return {0, 0, GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN)};
}

// 统一逻辑布局几何定义（所有命中测试、渲染与焦点显露共享同一份数据）
RECT ControlRect(ControlId id) {
    switch (id) {
    case ThemeLight:
        return R(714, 38, 62, 30);
    case ThemeDark:
        return R(778, 38, 62, 30);
    case ThemeAuto:
        return R(842, 38, 62, 30);
    case PathBox:
        return R(48, 326, 650, 44);
    case CopyPathButton:
        return R(708, 328, 40, 40);
    case OpenFolderButton:
        return R(754, 328, 40, 40);
    case BrowseButton:
        return R(802, 328, 90, 40);
    case EnabledToggle:
        return R(46, 428, 848, 48);
    case NotifyToggle:
        return R(46, 476, 848, 48);
    case VerifyToggle:
        return R(46, 524, 848, 48);
    case RecycleToggle:
        return R(46, 572, 848, 48);
    case PromptToggle:
        return R(46, 620, 848, 48);
    case InstallButton:
        return R(32, 702, 178, 46);
    case RemoveButton:
        return R(222, 702, 134, 46);
    case RecordsButton:
        return R(368, 702, 132, 46);
    case ClearButton:
        return R(512, 702, 132, 46);
    case RefreshButton:
        return R(772, 702, 136, 46);
    default:
        return {};
    }
}

const ControlId kFocusOrder[] = {
    ThemeLight,    ThemeDark,     ThemeAuto,      PathBox,      CopyPathButton, OpenFolderButton,
    BrowseButton,  EnabledToggle, NotifyToggle,   VerifyToggle, RecycleToggle,  PromptToggle,
    InstallButton, RemoveButton,  RecordsButton,  ClearButton,  RefreshButton};

const ControlId kToggleIds[] = {EnabledToggle, NotifyToggle, VerifyToggle, RecycleToggle, PromptToggle};

bool IsToggleId(ControlId id) {
    return id >= EnabledToggle && id <= PromptToggle;
}

bool IsControlEnabled(ControlId id) {
    switch (id) {
    case ThemeLight:
    case ThemeDark:
    case ThemeAuto:
    case PathBox:
    case CopyPathButton:
    case OpenFolderButton:
    case RecordsButton:
    case ClearButton:
    case EnabledToggle:
    case NotifyToggle:
    case RecycleToggle:
        return true;
    case VerifyToggle:
    case PromptToggle:
        return optionsEnabled;
    case BrowseButton:
    case RefreshButton:
        return !elevation;
    case InstallButton:
        return installStatus.supported && !installStatus.newerInstalled && !elevation;
    case RemoveButton:
        return installStatus.canUninstall && !elevation;
    default:
        return false;
    }
}

bool ToggleChecked(ControlId id) {
    switch (id) {
    case EnabledToggle:
        return currentSettings.enabled;
    case NotifyToggle:
        return currentSettings.notify;
    case VerifyToggle:
        return currentSettings.verify;
    case RecycleToggle:
        return currentSettings.recycle;
    case PromptToggle:
        return currentSettings.prompt;
    default:
        return false;
    }
}

void EnsureAnimTimer();

void ShowToast(const std::wstring &text, VectorIconKind icon = VectorIconKind::Check,
               ColorArgb color = ColorArgb::From(255, 52, 199, 89)) {
    if (preview)
        return;
    toast.text = text;
    toast.icon = icon;
    toast.color = color;
    toast.startTick = GetTickCount64();
    toast.active = true;
    if (toast.alpha < 0.05f)
        toast.alpha = 0.08f;
    EnsureAnimTimer();
    if (mainWindow)
        InvalidateRect(mainWindow, nullptr, FALSE);
}

void BeginThemeTransition() {
    if (preview || !mainWindow || !frameSurface.valid())
        return;
    RECT client{};
    GetClientRect(mainWindow, &client);
    int w = client.right - client.left;
    int h = client.bottom - client.top;
    if (w <= 0 || h <= 0 || frameSurface.width() != w || frameSurface.height() != h)
        return;
    HDC screen = GetDC(mainWindow);
    if (!screen)
        return;
    bool ok = transitionFromSurface.Resize(screen, w, h);
    ReleaseDC(mainWindow, screen);
    if (!ok)
        return;
    memcpy(transitionFromSurface.pixels(), frameSurface.pixels(), (size_t)w * (size_t)h * sizeof(uint32_t));
    themeTransitionT = 0.0f;
    themeTransitionActive = true;
    EnsureAnimTimer();
}

void SyncPaletteFromTheme(bool applyDwm = true, bool animate = false) {
    bool oldDark = isDark;
    bool nextDark = preview ? previewDark : ResolveDarkTheme(themeMode);
    if (animate && nextDark != oldDark)
        BeginThemeTransition();
    isDark = nextDark;
    palette = MakeGlassPalette(isDark);
    fullBackdropDirty = true;
    backdropDirty = true;
    if (applyDwm && mainWindow)
        ApplyWindowDwmStyle(mainWindow, palette);
}

void MakeFonts() {
    auto font = [](int size, int weight) {
        return CreateFontW(-S(size), 0, 0, 0, weight, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                           OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH,
                           L"Microsoft YaHei UI");
    };
    HFONT newTitle = font(26, FW_SEMIBOLD);
    HFONT newHeading = font(19, FW_SEMIBOLD);
    HFONT newSection = font(13, FW_SEMIBOLD);
    HFONT newBody = font(14, FW_NORMAL);
    HFONT newBodyMed = font(14, FW_SEMIBOLD);
    HFONT newSmall = font(12, FW_NORMAL);
    HFONT newBadge = font(12, FW_SEMIBOLD);
    HFONT newPath = font(14, FW_NORMAL);
    HICON newIcon = (HICON)LoadImageW(GetModuleHandleW(nullptr), MAKEINTRESOURCEW(101), IMAGE_ICON, S(48),
                                      S(48), LR_SHARED);
    HFONT olds[] = {titleFont, headingFont, sectionFont, bodyFont,
                    bodyMediumFont, smallFont, badgeFont, pathFont};
    titleFont = newTitle;
    headingFont = newHeading;
    sectionFont = newSection;
    bodyFont = newBody;
    bodyMediumFont = newBodyMed;
    smallFont = newSmall;
    badgeFont = newBadge;
    pathFont = newPath;
    appIcon = newIcon;
    for (auto f : olds)
        if (f)
            DeleteObject(f);
}

void SyncToggleTargets(bool snap = false) {
    for (ControlId id : kToggleIds) {
        float target = ToggleChecked(id) ? 1.0f : 0.0f;
        if (snap)
            anims[id].knobT = target;
    }
}

void ClearInteractionState() {
    hotId = None;
    pressedId = None;
    cursorInside = false;
    cursorClient = {-10000, -10000};
    tooltipHoverId = None;
    tooltipAlpha = 0.0f;
    pendingMouseRepaint = false;
    if (GetCapture() == mainWindow)
        ReleaseCapture();
    if (mainWindow)
        InvalidateRect(mainWindow, nullptr, FALSE);
}

void UpdateOptionStates() {
    optionsEnabled = currentSettings.enabled;
    if (!IsControlEnabled(focusedId)) {
        // 关闭主开关导致子项禁用时，平滑把键盘焦点回落到主开关本身。
        if (keyboardFocusVisible && (focusedId == VerifyToggle || focusedId == PromptToggle)) {
            focusedId = EnabledToggle;
            lastFocusId = EnabledToggle;
        } else {
            focusedId = None;
        }
    }
    if (!IsControlEnabled(hotId))
        hotId = None;
    if (!IsControlEnabled(pressedId))
        pressedId = None;
}

void SaveSettings(const Settings &previous) {
    UpdateOptionStates();
    EnsureAnimTimer();
    if (mainWindow)
        InvalidateRect(mainWindow, nullptr, FALSE);
    if (preview)
        return;
    std::string data = "[General]\r\n";
    data += std::string("Enabled=") + (currentSettings.enabled ? "1" : "0") + "\r\n";
    data += std::string("NotifyFailures=") + (currentSettings.notify ? "1" : "0") + "\r\n";
    data += std::string("FullPreflight=") + (currentSettings.verify ? "1" : "0") + "\r\n";
    data += std::string("RecycleAfterExtract=") + (currentSettings.recycle ? "1" : "0") + "\r\n";
    data += std::string("PromptOnExhausted=") + (currentSettings.prompt ? "1" : "0") + "\r\n";
    data += "Theme=" + Utf8(ThemeModeString(themeMode)) + "\r\n";
    if (!currentSettings.lastDirectory.empty())
        data += "LastDirectory=" + Utf8(currentSettings.lastDirectory) + "\r\n";
    auto directory = DataDirectory();
    auto file = Join(directory, L"settings.ini");
    if (directory.empty() || !AtomicWrite(file, data)) {
        currentSettings = previous;
        themeMode = ParseThemeMode(currentSettings.theme);
        SyncPaletteFromTheme(true, true);
        UpdateOptionStates();
        SyncToggleTargets(false);
        ClearInteractionState();
        MessageBoxW(mainWindow, L"设置未能保存，请检查文件夹权限。", L"保存设置", MB_OK | MB_ICONWARNING);
        return;
    }
    WritePrivateProfileStringW(nullptr, nullptr, nullptr, file.c_str());
}

void PersistLastDirectory(const std::wstring &dir) {
    if (preview || dir.empty() || !Exists(Join(dir, L"Bandizip.exe")))
        return;
    // 先读取磁盘最新配置再更新 LastDirectory，避免覆盖其他进程或界面刚保存的偏好。
    Settings merged = LoadSettings();
    merged.lastDirectory = dir;
    std::string data = "[General]\r\n";
    data += std::string("Enabled=") + (merged.enabled ? "1" : "0") + "\r\n";
    data += std::string("NotifyFailures=") + (merged.notify ? "1" : "0") + "\r\n";
    data += std::string("FullPreflight=") + (merged.verify ? "1" : "0") + "\r\n";
    data += std::string("RecycleAfterExtract=") + (merged.recycle ? "1" : "0") + "\r\n";
    data += std::string("PromptOnExhausted=") + (merged.prompt ? "1" : "0") + "\r\n";
    data += "Theme=" + Utf8(ThemeModeString(ParseThemeMode(merged.theme))) + "\r\n";
    data += "LastDirectory=" + Utf8(merged.lastDirectory) + "\r\n";
    auto directory = DataDirectory();
    if (!directory.empty()) {
        auto file = Join(directory, L"settings.ini");
        if (AtomicWrite(file, data)) {
            currentSettings.lastDirectory = dir;
            WritePrivateProfileStringW(nullptr, nullptr, nullptr, file.c_str());
        }
    }
}

void Refresh(bool showFeedback = false, bool snapToggles = false) {
    if (preview) {
        currentSettings = Settings();
        installStatus = {};
        installStatus.supported = true;
        installStatus.exactVerified = true;
        installStatus.version = L"7.47.0.1";
        installStatus.engineVersion = L"7.47.0.1";
        installStatus.arkSlots = 82;
        passwordHint = L"已保存 12 个不同密码 · 本地读取";
        SyncPaletteFromTheme(true);
    } else {
        currentSettings = LoadSettings();
        themeMode = ParseThemeMode(currentSettings.theme);
        SyncPaletteFromTheme(true);
        installStatus = GetInstallStatus(installDirectory);
        auto store = ReadPasswordStore();
        passwordHint = store.status == StoreStatus::Ready
                           ? L"已保存 " + std::to_wstring(store.passwords.size()) + L" 个不同密码 · 本地读取"
                           : StoreDescription(store.status);
    }

    bool missingEngineRecovery = !preview && !installStatus.installed && installStatus.supported &&
                                 installStatus.backupValid &&
                                 !Exists(Join(installStatus.directory, L"ark.x64.dll"));
    statusHint = installStatus.detail;
    if (elevation) {
        statusTitle = elevationInstalling ? L"正在等待管理员完成接入" : L"正在等待管理员完成卸载";
        statusHint = L"请在系统授权窗口确认并稍候，完成后将自动刷新状态。";
    } else if (installStatus.updateAvailable) {
        statusTitle = L"插件有可用更新";
    } else if (!installStatus.supported) {
        statusTitle = L"检查 Bandizip 组件";
    } else if (installStatus.newerInstalled) {
        statusTitle = L"已安装较新版本";
    } else if (installStatus.installed) {
        statusTitle = L"已接入 Bandizip";
        statusHint = L"已适配 Bandizip " + installStatus.version +
                     (installStatus.exactVerified ? L"（已完整验证）" : L"（兼容模式）") +
                     L" · 照常打开或右键解压即可";
    } else if (missingEngineRecovery) {
        statusTitle = L"需要修复解压引擎";
    } else if (installStatus.canUninstall) {
        statusTitle = L"引擎已更新，待重新接入";
    } else {
        statusTitle = L"准备就绪";
        if (preview)
            statusHint = L"安装后即可使用密码管理器中保存的密码。";
    }

    UpdateOptionStates();
    SyncToggleTargets(snapToggles);
    if (snapToggles)
        themeThumbPos = ThemeModeIndex(ActiveUiThemeMode());
    if (showFeedback) {
        refreshSpinTarget += 360.0f;
        ShowToast(L"已刷新最新状态", VectorIconKind::Check, palette.success);
    }
    EnsureAnimTimer();
    if (mainWindow)
        InvalidateRect(mainWindow, nullptr, FALSE);
}

VectorIconKind InstallButtonIcon() {
    bool missingEngineRecovery = !preview && !installStatus.installed && installStatus.supported &&
                                 installStatus.backupValid &&
                                 !Exists(Join(installStatus.directory, L"ark.x64.dll"));
    if (installStatus.updateAvailable)
        return VectorIconKind::SparklesUpdate;
    if (installStatus.installed || missingEngineRecovery)
        return VectorIconKind::Wrench;
    return VectorIconKind::ShieldCheck;
}

std::wstring InstallButtonLabel() {
    bool missingEngineRecovery = !preview && !installStatus.installed && installStatus.supported &&
                                 installStatus.backupValid &&
                                 !Exists(Join(installStatus.directory, L"ark.x64.dll"));
    if (installStatus.updateAvailable)
        return L"更新接入";
    if (installStatus.installed || missingEngineRecovery)
        return L"修复接入";
    return L"安装接入";
}

void EnsureBackdropCache(HDC referenceDc, int width, int height) {
    if (width <= 0 || height <= 0)
        return;
    int canvasW = std::max(width, S(LogicalWidth));
    int canvasH = std::max(height, S(LogicalHeight));
    bool needFull = fullBackdropDirty || cachedFullW != canvasW || cachedFullH != canvasH ||
                    cachedFullDark != isDark || cachedFullDpi != dpi ||
                    !fullSharpBackdrop.valid() || !fullBlurredBackdrop.valid();
    if (needFull) {
        if (!fullSharpBackdrop.Resize(referenceDc, canvasW, canvasH))
            return;
        RenderSpatialBackdrop(fullSharpBackdrop, palette, 0.35f, 0.0f, 0.0f, DpiScale());
        int blurRadius = std::clamp(S(24), 10, 48);
        BlurSurfaceFast(fullSharpBackdrop, fullBlurredBackdrop, blurRadius);
        cachedFullW = canvasW;
        cachedFullH = canvasH;
        cachedFullDark = isDark;
        cachedFullDpi = dpi;
        fullBackdropDirty = false;
        backdropDirty = true;
    }

    bool needSlice = backdropDirty || cachedBgW != width || cachedBgH != height ||
                     cachedBgDark != isDark || cachedBgDpi != dpi ||
                     cachedBgScrollX != scrollX || cachedBgScrollY != scrollY ||
                     !sharpBackdrop.valid() || !blurredBackdrop.valid();
    if (!needSlice)
        return;

    if (!sharpBackdrop.Resize(referenceDc, width, height) ||
        !blurredBackdrop.Resize(referenceDc, width, height))
        return;

    // 滚动时直接从缓存好的全幅锐利/模糊底布逐行切片，避免重复执行 3-Pass 高斯模糊。
    int sliceX = std::clamp(scrollX, 0, std::max(0, canvasW - width));
    size_t copyBytes = (size_t)width * sizeof(uint32_t);
    for (int y = 0; y < height; ++y) {
        int sy = std::clamp(y + scrollY, 0, canvasH - 1);
        memcpy(sharpBackdrop.pixels() + (size_t)y * (size_t)width,
               fullSharpBackdrop.pixels() + (size_t)sy * (size_t)canvasW + sliceX, copyBytes);
        memcpy(blurredBackdrop.pixels() + (size_t)y * (size_t)width,
               fullBlurredBackdrop.pixels() + (size_t)sy * (size_t)canvasW + sliceX, copyBytes);
    }

    cachedBgW = width;
    cachedBgH = height;
    cachedBgScrollX = scrollX;
    cachedBgScrollY = scrollY;
    cachedBgDark = isDark;
    cachedBgDpi = dpi;
    backdropDirty = false;
}

void DrawSceneToSurface(HDC referenceDc, int width, int height) {
    if (width <= 0 || height <= 0)
        return;
    SyncLayoutOrigin(width, height);
    if (!frameSurface.Resize(referenceDc, width, height))
        return;
    EnsureBackdropCache(referenceDc, width, height);
    if (!sharpBackdrop.valid() || !blurredBackdrop.valid())
        return;

    // 复制锐利空间底布到本帧合成缓冲
    memcpy(frameSurface.pixels(), sharpBackdrop.pixels(), (size_t)width * (size_t)height * sizeof(uint32_t));

    const float scale = DpiScale();
    const float cx = (float)cursorClient.x;
    const float cy = (float)cursorClient.y;
    auto animOf = [](ControlId id) -> ControlAnim {
        auto it = anims.find(id);
        return it == anims.end() ? ControlAnim{} : it->second;
    };

    // ==================== 1. 顶部 Header 区 ====================
    // 图标玻璃底座
    RECT iconBase = R(32, 26, 56, 56);
    GlassPanelStyle iconCard;
    iconCard.radius = (float)S(15);
    iconCard.refractPx = 7.0f;
    iconCard.bevelPx = 11.0f;
    iconCard.dispersionPx = 0.85f;
    iconCard.tint = palette.glassTintElevated;
    iconCard.shadowOffsetY = 5.0f;
    iconCard.shadowSpread = 14.0f;
    iconCard.shadowOpacity = 0.65f;
    iconCard.cursorX = cx;
    iconCard.cursorY = cy;
    iconCard.cursorActive = cursorInside;
    iconCard.dpiScale = scale;
    CompositeGlassPanel(frameSurface, sharpBackdrop, blurredBackdrop, iconBase, iconCard, palette);
    if (appIcon) {
        DrawIconEx(frameSurface.dc(), iconBase.left + S(4), iconBase.top + S(4), appIcon, S(48), S(48), 0,
                   nullptr, DI_NORMAL);
    }

    frameSurface.MakeOpaque();
    DrawClearTypeText(frameSurface.dc(), L"Bandizip 自动密码", R(102, 24, 520, 38), titleFont,
                      palette.ink.ToColorRef());

    // 副标题：安装包版本 + 当前状态小胶囊（右边界钳位防侵入主题切换器）
    RECT themeTrack = R(710, 34, 198, 38);
    std::wstring verText = std::wstring(L"安装包 ") + ProductVersion;
    RECT verRect = R(103, 63, 220, 22);
    DrawClearTypeText(frameSurface.dc(), verText, verRect, smallFont, palette.muted.ToColorRef());
    int verW = MeasureTextWidth(frameSurface.dc(), verText, smallFont);
    std::wstring installBadgeText =
        installStatus.installed ? L"已安装 " + installStatus.installedVersion : L"未安装";
    int badgeLeft = verRect.left + verW + S(12);
    int badgeMaxRight = themeTrack.left - S(16);
    if (badgeMaxRight > badgeLeft + S(48)) {
        int badgeW = std::min(MeasureTextWidth(frameSurface.dc(), installBadgeText, badgeFont) + S(38),
                              badgeMaxRight - badgeLeft);
        RECT installBadge{badgeLeft, originY + S(62) - scrollY,
                          badgeLeft + badgeW, originY + S(84) - scrollY};
        DrawStatusPill(frameSurface, sharpBackdrop, blurredBackdrop, installBadge, installBadgeText,
                       badgeFont, installStatus.installed ? palette.success : palette.subtle,
                       installStatus.installed
                           ? ColorArgb::From(isDark ? 50 : 32, palette.success.r, palette.success.g,
                                             palette.success.b)
                           : palette.glassTint,
                       false, animPhase, palette, scale);
    }

    // 顶部右侧：苹果分段控制器（凹陷玻璃轨道 + 单颗阻尼滑动液态玻璃药丸）
    GlassPanelStyle trackStyle;
    trackStyle.radius = (float)S(19);
    trackStyle.refractPx = 5.5f;
    trackStyle.bevelPx = 9.0f;
    trackStyle.dispersionPx = 0.65f;
    trackStyle.tint = palette.glassTintInset;
    trackStyle.inset = true;
    trackStyle.shadowOpacity = 0.0f;
    trackStyle.rimStrength = 0.72f;
    trackStyle.dpiScale = scale;
    CompositeGlassPanel(frameSurface, sharpBackdrop, blurredBackdrop, themeTrack, trackStyle, palette);

    const struct {
        ControlId id;
        ThemeMode mode;
        const wchar_t *label;
        VectorIconKind icon;
    } themeItems[] = {
        {ThemeLight, ThemeMode::Light, L"浅色", VectorIconKind::Sun},
        {ThemeDark, ThemeMode::Dark, L"深色", VectorIconKind::Moon},
        {ThemeAuto, ThemeMode::Auto, L"自动", VectorIconKind::ThemeAuto},
    };
    const ThemeMode activeThemeMode = ActiveUiThemeMode();
    ControlId activeThemeId = activeThemeMode == ThemeMode::Light ? ThemeLight
                              : activeThemeMode == ThemeMode::Dark ? ThemeDark
                                                                   : ThemeAuto;
    ControlAnim thumbAnim = animOf(activeThemeId);
    float thumbLeftF = (float)S(714) + themeThumbPos * (float)S(64);
    int thumbLeft = originX + (int)std::round(thumbLeftF) - scrollX;
    RECT thumbRect{thumbLeft, originY + S(38) - scrollY, thumbLeft + S(62), originY + S(68) - scrollY};
    DrawSegmentedGlassThumb(frameSurface, sharpBackdrop, blurredBackdrop, thumbRect, thumbAnim.hoverT,
                            thumbAnim.pressT, thumbAnim.focusT, palette, scale);

    for (const auto &ti : themeItems) {
        ControlAnim a = animOf(ti.id);
        bool isActive = (ti.mode == activeThemeMode);
        RECT tr = ControlRect(ti.id);
        if (!isActive && (a.hoverT > 0.01f || a.pressT > 0.01f)) {
            ColorArgb hovCol = palette.dark ? ColorArgb::From(38, 255, 255, 255)
                                            : ColorArgb::From(118, 255, 255, 255);
            DrawSoftHighlightRect(frameSurface, tr, (float)S(15), hovCol,
                                  std::clamp(a.hoverT * 0.85f + a.pressT * 0.25f, 0.0f, 1.0f));
        }
        if (!isActive && a.focusT > 0.01f) {
            GlassPanelStyle fg;
            fg.radius = (float)S(15);
            fg.tint = ColorArgb::From(0, 0, 0, 0);
            fg.tintStrength = 0.0f;
            fg.refractPx = 0.0f;
            fg.shadowOpacity = 0.0f;
            fg.rimStrength = 0.0f;
            fg.focusT = a.focusT;
            fg.dpiScale = scale;
            CompositeGlassPanel(frameSurface, sharpBackdrop, blurredBackdrop, tr, fg, palette);
        }
        ColorArgb textCol = isActive
                                ? (palette.dark ? ColorArgb::From(255, 255, 255, 255) : palette.accent)
                                : LerpColor(palette.muted, palette.ink, a.hoverT * 0.7f);
        int textW = MeasureTextWidth(frameSurface.dc(), ti.label, smallFont);
        int iconSz = (int)(15.5f * scale + 0.5f);
        int gap = (int)(4.5f * scale + 0.5f);
        int startX = (tr.left + tr.right - (iconSz + gap + textW)) / 2;
        int iy = (tr.top + tr.bottom - iconSz) / 2;
        DrawVectorIcon(frameSurface, ti.icon, {startX, iy, startX + iconSz, iy + iconSz}, textCol,
                       std::max(1.35f, 1.55f * scale));
        frameSurface.MakeOpaque();
        DrawClearTypeText(frameSurface.dc(), ti.label, {startX + iconSz + gap, tr.top, tr.right - 2, tr.bottom},
                          smallFont, textCol.ToColorRef(),
                          DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
    }

    // ==================== 2. Hero 状态主玻璃卡片 ====================
    RECT heroCard = R(32, 114, 876, 154);
    GlassPanelStyle heroStyle;
    heroStyle.radius = (float)S(24);
    heroStyle.refractPx = 12.0f;
    heroStyle.bevelPx = 20.0f;
    heroStyle.dispersionPx = 1.45f;
    heroStyle.tint = palette.glassTintElevated;
    heroStyle.topSheen = 0.38f;
    heroStyle.bottomBounce = 0.20f;
    heroStyle.rimStrength = 0.92f;
    heroStyle.shadowOffsetY = 10.0f;
    heroStyle.shadowSpread = 26.0f;
    heroStyle.shadowOpacity = 1.0f;
    heroStyle.cursorX = cx;
    heroStyle.cursorY = cy;
    heroStyle.cursorActive = cursorInside;
    heroStyle.hoverT = 0.35f;
    heroStyle.dpiScale = scale;
    CompositeGlassPanel(frameSurface, sharpBackdrop, blurredBackdrop, heroCard, heroStyle, palette);

    bool isWarn = !elevation && (!installStatus.supported || installStatus.newerInstalled);
    bool isGood = !elevation && installStatus.installed && !installStatus.updateAvailable && !isWarn;
    ColorArgb statusColor = isWarn ? palette.warning : (isGood ? palette.success : palette.accent);
    ColorArgb statusColor2 =
        isWarn ? ColorArgb::From(255, 255, 196, 68)
               : (isGood ? ColorArgb::From(255, 86, 224, 130)
                         : ColorArgb::From(255, 82, 178, 255));
    std::wstring statusPillText = elevation ? L"提权等待中"
                                  : installStatus.updateAvailable ? L"有可用更新"
                                  : isWarn ? L"需要检查"
                                  : isGood ? L"已接入运行"
                                           : L"就绪";

    // 左侧光条
    DrawAccentBar(frameSurface, R(52, 136, 5, 108), (float)S(3), statusColor, statusColor2, statusColor,
                  isDark ? 0.85f : 0.55f, scale);

    // 标题与状态胶囊
    frameSurface.MakeOpaque();
    DrawClearTypeText(frameSurface.dc(), statusTitle, R(74, 132, 620, 32), headingFont,
                      palette.ink.ToColorRef(),
                      DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
    DrawClearTypeText(frameSurface.dc(), statusHint, R(74, 169, 804, 44), bodyFont,
                      palette.muted.ToColorRef(),
                      DT_LEFT | DT_TOP | DT_WORDBREAK | DT_EDITCONTROL | DT_END_ELLIPSIS | DT_NOPREFIX);

    int pillW = MeasureTextWidth(frameSurface.dc(), statusPillText, badgeFont) + S(40);
    RECT heroPill = R(882 - (int)std::round((float)pillW / scale), 134, (int)std::round((float)pillW / scale),
                      28);
    DrawStatusPill(frameSurface, sharpBackdrop, blurredBackdrop, heroPill, statusPillText, badgeFont,
                   statusColor,
                   ColorArgb::From(isDark ? 56 : 36, statusColor.r, statusColor.g, statusColor.b),
                   elevation != nullptr, animPhase, palette, scale);

    // Hero 底部元信息胶囊：智能分配宽度与右边界钳位，防止超长文案溢出卡片。
    const int chipsLeft = originX + S(74) - scrollX;
    const int chipsRightLimit = heroCard.right - S(22);
    const int chipsAvail = std::max(0, chipsRightLimit - chipsLeft);
    const int chipGap = S(10);
    int desiredPwW = MeasureTextWidth(frameSurface.dc(), passwordHint, smallFont) + S(38);
    bool hasEngChip = !installStatus.version.empty();
    std::wstring engText = hasEngChip
                               ? (L"Bandizip " + installStatus.version +
                                  (installStatus.exactVerified ? L" · 已完整验证" : L" · 兼容校验"))
                               : L"";
    int desiredEngW = hasEngChip ? (MeasureTextWidth(frameSurface.dc(), engText, smallFont) + S(38)) : 0;
    int pwChipW = desiredPwW;
    if (hasEngChip && desiredPwW + chipGap + desiredEngW > chipsAvail) {
        int minEngW = std::min(desiredEngW, S(180));
        pwChipW = std::min(desiredPwW, std::max(S(140), chipsAvail - chipGap - minEngW));
    } else {
        pwChipW = std::min(desiredPwW, chipsAvail);
    }
    RECT pwChip{chipsLeft, originY + S(222) - scrollY, chipsLeft + pwChipW, originY + S(248) - scrollY};
    if (pwChipW > S(48)) {
        DrawStatusPill(frameSurface, sharpBackdrop, blurredBackdrop, pwChip, passwordHint, smallFont,
                       palette.accent,
                       ColorArgb::From(isDark ? 42 : 28, palette.accent.r, palette.accent.g, palette.accent.b),
                       false, animPhase, palette, scale);
    }

    if (hasEngChip) {
        int engLeft = pwChip.right + chipGap;
        int engMaxW = chipsRightLimit - engLeft;
        if (engMaxW >= S(96)) {
            int engW = std::min(desiredEngW, engMaxW);
            RECT engChip{engLeft, pwChip.top, engLeft + engW, pwChip.bottom};
            DrawStatusPill(frameSurface, sharpBackdrop, blurredBackdrop, engChip, engText, smallFont,
                           installStatus.exactVerified ? palette.success : palette.warning,
                           palette.glassTint, false, animPhase, palette, scale);
        }
    }

    if (elevation) {
        DrawShimmerProgressBar(frameSurface, R(74, 256, 796, 4), (float)S(2), animPhase, palette, scale);
    }

    // ==================== 3. 安装位置玻璃卡片 ====================
    frameSurface.MakeOpaque();
    DrawClearTypeText(frameSurface.dc(), L"安装位置", R(36, 283, 300, 24), sectionFont,
                      palette.ink.ToColorRef());
    DrawClearTypeText(frameSurface.dc(), L"支持拖入 Bandizip 文件夹 · 点击路径或按 Ctrl+C 复制",
                      R(450, 283, 452, 24), smallFont, palette.subtle.ToColorRef(),
                      DT_RIGHT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);

    RECT pathCard = R(32, 314, 876, 68);
    GlassPanelStyle pathCardStyle;
    pathCardStyle.radius = (float)S(20);
    pathCardStyle.refractPx = 10.0f;
    pathCardStyle.bevelPx = 16.0f;
    pathCardStyle.dispersionPx = 1.2f;
    pathCardStyle.tint = palette.glassTint;
    pathCardStyle.shadowOffsetY = 7.0f;
    pathCardStyle.shadowSpread = 20.0f;
    pathCardStyle.shadowOpacity = 0.85f;
    pathCardStyle.cursorX = cx;
    pathCardStyle.cursorY = cy;
    pathCardStyle.cursorActive = cursorInside;
    pathCardStyle.hoverT = 0.2f;
    pathCardStyle.dpiScale = scale;
    CompositeGlassPanel(frameSurface, sharpBackdrop, blurredBackdrop, pathCard, pathCardStyle, palette);

    // 凹陷玻璃路径显示槽
    ControlAnim pathAnim = animOf(PathBox);
    RECT pathBox = ControlRect(PathBox);
    GlassPanelStyle pathBoxStyle;
    pathBoxStyle.radius = (float)S(12);
    pathBoxStyle.inset = true;
    pathBoxStyle.tint = LerpColor(palette.glassTintInset, palette.glassTintElevated, pathAnim.hoverT * 0.35f);
    pathBoxStyle.rimStrength = 0.72f + pathAnim.hoverT * 0.18f;
    pathBoxStyle.focusT = pathAnim.focusT;
    pathBoxStyle.shadowOpacity = 0.0f;
    pathBoxStyle.dpiScale = scale;
    CompositeGlassPanel(frameSurface, sharpBackdrop, blurredBackdrop, pathBox, pathBoxStyle, palette);

    RECT pathIconRect{pathBox.left + S(12), pathBox.top + S(12), pathBox.left + S(32), pathBox.bottom - S(12)};
    DrawVectorIcon(frameSurface, VectorIconKind::Folder, pathIconRect, palette.muted, 1.6f * scale);
    RECT pathTextRect{pathBox.left + S(40), pathBox.top, pathBox.right - S(14), pathBox.bottom};
    frameSurface.MakeOpaque();
    DrawClearTypeText(frameSurface.dc(), installDirectory.empty() ? L"未选择目录" : installDirectory,
                      pathTextRect, pathFont, palette.ink.ToColorRef(),
                      DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_PATH_ELLIPSIS | DT_NOPREFIX);

    // 复制路径、打开文件夹、更改按钮
    auto drawToolbarBtn = [&](ControlId id, const wchar_t *label, GlassButtonKind kind, bool withIcon,
                              VectorIconKind icon, float angle = 0.0f) {
        ControlAnim a = animOf(id);
        GlassButtonVisual bv;
        bv.kind = kind;
        bv.radius = (float)S(12);
        bv.hoverT = a.hoverT;
        bv.pressT = a.pressT;
        bv.focusT = a.focusT;
        bv.disabled = !IsControlEnabled(id);
        bv.cursorX = cx;
        bv.cursorY = cy;
        bv.cursorActive = cursorInside;
        bv.dpiScale = scale;
        DrawGlassButton(frameSurface, sharpBackdrop, blurredBackdrop, ControlRect(id), label, bodyFont, bv,
                        palette, withIcon, icon, angle);
    };
    bool copySucceeded = copySuccessUntilTick > GetTickCount64();
    if (copySucceeded) {
        ControlAnim a = animOf(CopyPathButton);
        GlassButtonVisual bv;
        bv.kind = GlassButtonKind::Secondary;
        bv.radius = (float)S(12);
        bv.hoverT = a.hoverT;
        bv.pressT = a.pressT;
        bv.focusT = a.focusT;
        bv.disabled = !IsControlEnabled(CopyPathButton);
        bv.cursorX = cx;
        bv.cursorY = cy;
        bv.cursorActive = cursorInside;
        bv.dpiScale = scale;
        RECT copyR = ControlRect(CopyPathButton);
        DrawGlassButton(frameSurface, sharpBackdrop, blurredBackdrop, copyR, L"", bodyFont, bv, palette,
                        false, VectorIconKind::Check, 0.0f);
        int iconSz = (int)((copyR.right - copyR.left) * 0.52f);
        int ix = (copyR.left + copyR.right - iconSz) / 2;
        int iy = (copyR.top + copyR.bottom - iconSz) / 2;
        DrawVectorIcon(frameSurface, VectorIconKind::Check, {ix, iy, ix + iconSz, iy + iconSz},
                       palette.success, std::max(1.5f, 1.85f * scale));
    } else {
        drawToolbarBtn(CopyPathButton, L"", GlassButtonKind::Secondary, true, VectorIconKind::Copy);
    }
    drawToolbarBtn(OpenFolderButton, L"", GlassButtonKind::Secondary, true, VectorIconKind::FolderOpen);
    drawToolbarBtn(BrowseButton, L"更改", GlassButtonKind::Secondary, false, VectorIconKind::Folder);

    // ==================== 4. 解压偏好分组玻璃卡片 ====================
    frameSurface.MakeOpaque();
    DrawClearTypeText(frameSurface.dc(), L"解压偏好", R(36, 393, 300, 24), sectionFont,
                      palette.ink.ToColorRef());
    DrawClearTypeText(frameSurface.dc(), L"更改后立即自动保存", R(600, 393, 302, 24), smallFont,
                      palette.subtle.ToColorRef(), DT_RIGHT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);

    RECT prefCard = R(32, 422, 876, 252);
    GlassPanelStyle prefStyle;
    prefStyle.radius = (float)S(22);
    prefStyle.refractPx = 11.0f;
    prefStyle.bevelPx = 18.0f;
    prefStyle.dispersionPx = 1.35f;
    prefStyle.tint = palette.glassTint;
    prefStyle.topSheen = 0.32f;
    prefStyle.bottomBounce = 0.16f;
    prefStyle.rimStrength = 0.90f;
    prefStyle.shadowOffsetY = 9.0f;
    prefStyle.shadowSpread = 24.0f;
    prefStyle.shadowOpacity = 0.95f;
    prefStyle.cursorX = cx;
    prefStyle.cursorY = cy;
    prefStyle.cursorActive = cursorInside;
    prefStyle.hoverT = 0.25f;
    prefStyle.dpiScale = scale;
    CompositeGlassPanel(frameSurface, sharpBackdrop, blurredBackdrop, prefCard, prefStyle, palette);

    const struct {
        ControlId id;
        const wchar_t *title;
        const wchar_t *descEnabled;
        const wchar_t *descDisabled;
    } prefRows[] = {
        {EnabledToggle, L"自动尝试保存的密码", L"使用 Bandizip 内已有的密码", L""},
        {NotifyToggle, L"失败时显示汇总提醒", L"列出未完成的压缩包", L""},
        {VerifyToggle, L"完整预校验（可选）", L"额外读取并解压一次，增加耗时", L"需先开启“自动尝试保存的密码”"},
        {RecycleToggle, L"成功解压后移入回收站", L"仅完整解压成功；含已确认的分卷", L""},
        {PromptToggle, L"密码均不匹配时手动输入", L"弹窗输入密码继续解压，不修改密码库",
         L"需先开启“自动尝试保存的密码”"},
    };

    for (size_t i = 0; i < 5; ++i) {
        const auto &row = prefRows[i];
        RECT rr = ControlRect(row.id);
        bool enabled = IsControlEnabled(row.id);
        ControlAnim a = animOf(row.id);

        if (i > 0) {
            DrawOpticalDivider(frameSurface, prefCard.left + S(24), prefCard.right - S(24), rr.top,
                               palette.glassDivider, 1.0f);
        }

        if (enabled && (a.hoverT > 0.01f || a.pressT > 0.01f)) {
            RECT hl = rr;
            InflateRect(&hl, -S(2), -S(3));
            ColorArgb hlCol = palette.dark ? ColorArgb::From(38, 255, 255, 255)
                                           : ColorArgb::From(96, 255, 255, 255);
            DrawSoftHighlightRect(frameSurface, hl, (float)S(12), hlCol,
                                  std::clamp(a.hoverT * 0.85f + a.pressT * 0.35f, 0.0f, 1.0f));
        }

        frameSurface.MakeOpaque();
        RECT titleR{rr.left + S(12), rr.top, rr.left + S(330), rr.bottom};
        RECT descR{rr.left + S(340), rr.top, rr.right - S(72), rr.bottom};
        DrawClearTypeText(frameSurface.dc(), row.title, titleR, bodyMediumFont,
                          (enabled ? palette.ink : palette.disabledInk).ToColorRef());
        DrawClearTypeText(frameSurface.dc(),
                          enabled ? row.descEnabled : row.descDisabled, descR, smallFont,
                          (enabled ? palette.muted : palette.disabledInk).ToColorRef(),
                          DT_RIGHT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);

        RECT toggleR{rr.right - S(58), rr.top + S(11), rr.right - S(12), rr.top + S(37)};
        DrawAppleToggle(frameSurface, toggleR, a.knobT, a.pressT, enabled ? a.hoverT : 0.0f,
                        enabled ? a.focusT : 0.0f, !enabled, palette, scale);
    }

    // ==================== 5. 底部操作栏 ====================
    auto drawActionBtn = [&](ControlId id, const std::wstring &label, GlassButtonKind kind,
                             bool withIcon = false, VectorIconKind icon = VectorIconKind::Refresh,
                             float angle = 0.0f) {
        ControlAnim a = animOf(id);
        GlassButtonVisual bv;
        bv.kind = kind;
        bv.radius = (float)S(14);
        bv.hoverT = a.hoverT;
        bv.pressT = a.pressT;
        bv.focusT = a.focusT;
        bv.disabled = !IsControlEnabled(id);
        bv.cursorX = cx;
        bv.cursorY = cy;
        bv.cursorActive = cursorInside;
        bv.dpiScale = scale;
        DrawGlassButton(frameSurface, sharpBackdrop, blurredBackdrop, ControlRect(id), label, bodyMediumFont,
                        bv, palette, withIcon, icon, angle);
    };

    drawActionBtn(InstallButton, InstallButtonLabel(), GlassButtonKind::Primary, true, InstallButtonIcon());
    drawActionBtn(RemoveButton, L"卸载插件", GlassButtonKind::DangerHover);
    drawActionBtn(RecordsButton, L"查看记录", GlassButtonKind::Secondary);
    drawActionBtn(ClearButton, L"清除记录", GlassButtonKind::Secondary);
    drawActionBtn(RefreshButton, L"刷新状态", GlassButtonKind::Secondary, true, VectorIconKind::Refresh,
                  refreshSpinDeg);

    // 底部轻盈元信息
    frameSurface.MakeOpaque();
    DrawClearTypeText(frameSurface.dc(), L"Windows x64  ·  本地处理  ·  无需常驻助手",
                      R(36, 758, 868, 22), smallFont, palette.subtle.ToColorRef(),
                      DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);

    // ==================== 6. 纯图标按钮迷你玻璃 Tooltip ====================
    if (!preview && tooltipAlpha > 0.01f &&
        (tooltipHoverId == CopyPathButton || tooltipHoverId == OpenFolderButton)) {
        std::wstring tipText =
            tooltipHoverId == CopyPathButton ? L"复制安装路径" : L"在资源管理器中打开";
        DrawGlassTooltip(frameSurface, sharpBackdrop, blurredBackdrop, ControlRect(tooltipHoverId), tipText,
                         smallFont, tooltipAlpha, palette, scale);
    }

    // ==================== 7. 悬浮液态玻璃 Toast ====================
    if (toast.active && toast.alpha > 0.01f && !toast.text.empty()) {
        int tw = MeasureTextWidth(frameSurface.dc(), toast.text, bodyMediumFont) + S(58);
        tw = std::clamp(tw, S(140), width - S(40));
        int th = S(40);
        int tx = (width - tw) / 2;
        int slideOffset = (int)((1.0f - toast.alpha) * (float)S(14));
        int ty = S(18) - slideOffset;
        RECT tr{tx, ty, tx + tw, ty + th};
        DrawGlassToast(frameSurface, sharpBackdrop, blurredBackdrop, tr, toast.text, bodyMediumFont,
                       toast.icon, toast.color, toast.alpha, palette, scale);
    }

    // ==================== 8. 主题切换柔和交叉溶解过渡 ====================
    if (themeTransitionActive && transitionFromSurface.valid() &&
        transitionFromSurface.width() == width && transitionFromSurface.height() == height) {
        float t = std::clamp(themeTransitionT, 0.0f, 1.0f);
        float eased = t * t * (3.0f - 2.0f * t);
        BlendSurfaces(frameSurface, transitionFromSurface, frameSurface, eased);
    }

    frameSurface.MakeOpaque();
}

ControlId HitTest(int x, int y) {
    POINT pt{x, y};
    for (ControlId id : kFocusOrder) {
        if (!IsControlEnabled(id))
            continue;
        RECT rc = ControlRect(id);
        if (PtInRect(&rc, pt))
            return id;
    }
    return None;
}

bool StepAnimations(float dt) {
    bool running = false;
    animPhase += dt;
    if (animPhase > 1000.0f)
        animPhase = std::fmod(animPhase, 62.83185f);
    if (elevation)
        running = true;

    float targetThumb = ThemeModeIndex(ActiveUiThemeMode());
    themeThumbPos = Damp(themeThumbPos, targetThumb, 18.0f, dt);
    if (themeThumbPos != targetThumb)
        running = true;

    if (themeTransitionActive) {
        themeTransitionT = std::min(1.0f, themeTransitionT + dt / 0.22f);
        if (themeTransitionT >= 1.0f) {
            themeTransitionActive = false;
            transitionFromSurface.Release();
        } else {
            running = true;
        }
    }

    ULONGLONG nowTick = GetTickCount64();
    if (copySuccessUntilTick != 0) {
        if (nowTick >= copySuccessUntilTick) {
            copySuccessUntilTick = 0;
        } else {
            running = true;
        }
    }

    bool canShowTip = pressedId == None && cursorInside &&
                      (hotId == CopyPathButton || hotId == OpenFolderButton);
    if (canShowTip) {
        if (tooltipHoverId != hotId) {
            tooltipHoverId = hotId;
            tooltipHoverStartTick = nowTick;
            tooltipAlpha = 0.0f;
        }
        bool ready = (nowTick - tooltipHoverStartTick) >= 320;
        float tipTarget = ready ? 1.0f : 0.0f;
        tooltipAlpha = Damp(tooltipAlpha, tipTarget, 16.0f, dt);
        running = true;
    } else {
        tooltipAlpha = Damp(tooltipAlpha, 0.0f, 20.0f, dt);
        if (tooltipAlpha <= 0.01f) {
            tooltipAlpha = 0.0f;
            tooltipHoverId = None;
        } else {
            running = true;
        }
    }

    for (ControlId id : kFocusOrder) {
        ControlAnim &a = anims[id];
        bool enabled = IsControlEnabled(id);
        float targetHover = (enabled && hotId == id) ? 1.0f : 0.0f;
        float targetPress = (enabled && pressedId == id && hotId == id) ? 1.0f : 0.0f;
        float targetFocus = (enabled && keyboardFocusVisible && focusedId == id) ? 1.0f : 0.0f;
        a.hoverT = Damp(a.hoverT, targetHover, 14.0f, dt);
        a.pressT = Damp(a.pressT, targetPress, 24.0f, dt);
        a.focusT = Damp(a.focusT, targetFocus, 16.0f, dt);
        if (a.hoverT != targetHover || a.pressT != targetPress || a.focusT != targetFocus)
            running = true;
        if (IsToggleId(id)) {
            float targetKnob = ToggleChecked(id) ? 1.0f : 0.0f;
            a.knobT = Damp(a.knobT, targetKnob, 16.0f, dt);
            if (a.knobT != targetKnob)
                running = true;
        }
    }

    if (std::fabs(refreshSpinTarget - refreshSpinDeg) > 0.25f) {
        refreshSpinDeg = Damp(refreshSpinDeg, refreshSpinTarget, 8.5f, dt);
        if (std::fabs(refreshSpinTarget - refreshSpinDeg) <= 0.25f) {
            refreshSpinDeg = 0.0f;
            refreshSpinTarget = 0.0f;
        } else {
            running = true;
        }
    }

    if (toast.active) {
        ULONGLONG elapsed = GetTickCount64() - toast.startTick;
        float targetAlpha = elapsed < 1850 ? 1.0f : 0.0f;
        toast.alpha = Damp(toast.alpha, targetAlpha, targetAlpha > 0.5f ? 14.0f : 9.0f, dt);
        if (targetAlpha == 0.0f && toast.alpha < 0.01f) {
            toast.alpha = 0.0f;
            toast.active = false;
        } else {
            running = true;
        }
    }
    return running;
}

void EnsureAnimTimer() {
    if (preview || !mainWindow)
        return;
    if (!animTimerActive) {
        lastAnimTick = GetTickCount64();
        SetTimer(mainWindow, AnimTimerId, 16, nullptr);
        animTimerActive = true;
    }
}

void UpdateViewport(bool snapToBottom = false) {
    if (updatingViewport || !mainWindow)
        return;
    updatingViewport = true;
    int prevW = -1, prevH = -1;
    for (int pass = 0; pass < 3; ++pass) {
        RECT client{};
        GetClientRect(mainWindow, &client);
        SyncLayoutOrigin(client.right, client.bottom);
        if (snapToBottom)
            scrollY = std::max<int>(0, S(LogicalHeight) - (int)client.bottom);
        scrollX = ScrollPosition(scrollX, S(LogicalWidth), client.right);
        scrollY = ScrollPosition(scrollY, S(LogicalHeight), client.bottom);
        SCROLLINFO horizontal{sizeof(SCROLLINFO), SIF_RANGE | SIF_PAGE | SIF_POS,
                              0, S(LogicalWidth) - 1, (UINT)client.right, scrollX, 0};
        SCROLLINFO vertical{sizeof(SCROLLINFO), SIF_RANGE | SIF_PAGE | SIF_POS,
                            0, S(LogicalHeight) - 1, (UINT)client.bottom, scrollY, 0};
        SetScrollInfo(mainWindow, SB_HORZ, &horizontal, TRUE);
        SetScrollInfo(mainWindow, SB_VERT, &vertical, TRUE);
        if (pass > 0 && client.right == prevW && client.bottom == prevH)
            break;
        prevW = client.right;
        prevH = client.bottom;
    }
    backdropDirty = true;
    InvalidateRect(mainWindow, nullptr, FALSE);
    updatingViewport = false;
}

void Scroll(int bar, int action, int wheel = 0) {
    if (action == SB_ENDSCROLL)
        return;
    if (bar == SB_VERT && action == SB_BOTTOM) {
        UpdateViewport(true);
        return;
    }
    RECT client{};
    GetClientRect(mainWindow, &client);
    int content = bar == SB_VERT ? S(LogicalHeight) : S(LogicalWidth);
    int page = bar == SB_VERT ? client.bottom : client.right;
    if (content <= page)
        return;
    SCROLLINFO info{sizeof(SCROLLINFO), SIF_ALL};
    GetScrollInfo(mainWindow, bar, &info);
    int position = bar == SB_VERT ? scrollY : scrollX;
    int next = position;
    switch (action) {
    case SB_LINEUP:
        next -= S(36);
        break;
    case SB_LINEDOWN:
        next += S(36);
        break;
    case SB_PAGEUP:
        next -= (int)info.nPage;
        break;
    case SB_PAGEDOWN:
        next += (int)info.nPage;
        break;
    case SB_THUMBTRACK:
    case SB_THUMBPOSITION:
        next = info.nTrackPos;
        break;
    case SB_TOP:
        next = 0;
        break;
    case SB_BOTTOM:
        next = info.nMax;
        break;
    default:
        next -= wheel;
        break;
    }
    next = ScrollPosition(next, content, page);
    if (next == position)
        return;
    (bar == SB_VERT ? scrollY : scrollX) = next;
    UpdateViewport();
}

void RevealControl(ControlId id) {
    if (id == None || !mainWindow)
        return;
    RECT box = ControlRect(id);
    RECT client{};
    GetClientRect(mainWindow, &client);
    int pad = S(20);
    int oldX = scrollX, oldY = scrollY;
    if (box.left < pad)
        scrollX += box.left - pad;
    else if (box.right > client.right - pad)
        scrollX += box.right - (client.right - pad);
    if (box.top < pad)
        scrollY += box.top - pad;
    else if (box.bottom > client.bottom - pad)
        scrollY += box.bottom - (client.bottom - pad);
    if (scrollX != oldX || scrollY != oldY)
        UpdateViewport();
}

void CopyPathToClipboard() {
    if (installDirectory.empty() || !mainWindow)
        return;
    bool opened = false;
    for (int retry = 0; retry < 3; ++retry) {
        if (OpenClipboard(mainWindow)) {
            opened = true;
            break;
        }
        Sleep(15);
    }
    if (!opened) {
        ShowToast(L"剪贴板正被其他程序占用", VectorIconKind::AlertTriangle, palette.warning);
        return;
    }
    EmptyClipboard();
    size_t bytes = (installDirectory.size() + 1) * sizeof(wchar_t);
    bool copied = false;
    HGLOBAL mem = GlobalAlloc(GMEM_MOVEABLE, bytes);
    if (mem) {
        void *dst = GlobalLock(mem);
        if (dst) {
            memcpy(dst, installDirectory.c_str(), bytes);
            GlobalUnlock(mem);
            if (SetClipboardData(CF_UNICODETEXT, mem))
                copied = true;
            else
                GlobalFree(mem);
        } else {
            GlobalFree(mem);
        }
    }
    CloseClipboard();
    if (!copied) {
        ShowToast(L"复制安装路径失败，请重试", VectorIconKind::AlertTriangle, palette.warning);
        return;
    }
    copySuccessUntilTick = GetTickCount64() + 1200;
    ShowToast(L"已复制安装路径", VectorIconKind::Check, palette.success);
}

void OpenInstallFolder() {
    if (installDirectory.empty() || !Exists(installDirectory)) {
        ShowToast(L"当前安装目录不存在", VectorIconKind::AlertTriangle, palette.warning);
        return;
    }
    ShellExecuteW(mainWindow, L"open", installDirectory.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
}

void Browse() {
    if (preview || elevation)
        return;
    ClearInteractionState();
    IFileDialog *dialog = nullptr;
    if (FAILED(CoCreateInstance(CLSID_FileOpenDialog, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&dialog))))
        return;
    DWORD options = 0;
    dialog->GetOptions(&options);
    dialog->SetOptions(options | FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM);
    dialog->SetTitle(L"选择 Bandizip 安装目录");
    std::wstring probe = installDirectory;
    while (!probe.empty() && !Exists(probe)) {
        auto parent = Directory(probe);
        if (parent.empty() || parent.size() >= probe.size())
            break;
        probe = std::move(parent);
    }
    if (!probe.empty() && Exists(probe)) {
        IShellItem *folder = nullptr;
        if (SUCCEEDED(SHCreateItemFromParsingName(probe.c_str(), nullptr, IID_PPV_ARGS(&folder)))) {
            dialog->SetFolder(folder);
            folder->Release();
        }
    }
    if (SUCCEEDED(dialog->Show(mainWindow))) {
        IShellItem *item = nullptr;
        if (SUCCEEDED(dialog->GetResult(&item))) {
            PWSTR path = nullptr;
            if (SUCCEEDED(item->GetDisplayName(SIGDN_FILESYSPATH, &path))) {
                installDirectory = path;
                CoTaskMemFree(path);
                PersistLastDirectory(installDirectory);
                Refresh(false, false);
                if (Exists(Join(installDirectory, L"Bandizip.exe")))
                    ShowToast(L"已切换安装目录", VectorIconKind::Folder, palette.accent);
                else
                    ShowToast(L"已切换目录，但未找到 Bandizip.exe", VectorIconKind::AlertTriangle,
                              palette.warning);
            }
            item->Release();
        }
    }
    dialog->Release();
}

std::wstring CreateElevationResultPath() {
    wchar_t temp[MAX_PATH]{};
    std::wstring dir;
    DWORD n = GetTempPathW(MAX_PATH, temp);
    if (n > 0 && n < MAX_PATH)
        dir.assign(temp, n);
    if (dir.empty())
        dir = DataDirectory();
    if (dir.empty())
        return {};
    return Join(dir, L"bzap-elevate-" + std::to_wstring(GetCurrentProcessId()) + L"-" +
                         std::to_wstring(GetTickCount64()) + L"-" + std::to_wstring(++elevationSeq) +
                         L".json");
}

// 严谨的顶层 JSON 键解析器，正确跳过字符串字面量内部，避免消息正文包含关键字时误匹配。
bool ParseElevationResult(const std::string &json, bool &ok, std::wstring &message) {
    auto skipWs = [&](size_t &i) {
        while (i < json.size() && (json[i] == ' ' || json[i] == '\t' || json[i] == '\r' || json[i] == '\n'))
            ++i;
    };
    auto parseHex4 = [&](size_t p, unsigned &val) -> bool {
        if (p + 4 > json.size())
            return false;
        val = 0;
        for (size_t k = 0; k < 4; ++k) {
            char c = json[p + k];
            unsigned d = 0;
            if (c >= '0' && c <= '9')
                d = (unsigned)(c - '0');
            else if (c >= 'a' && c <= 'f')
                d = (unsigned)(c - 'a' + 10);
            else if (c >= 'A' && c <= 'F')
                d = (unsigned)(c - 'A' + 10);
            else
                return false;
            val = (val << 4) | d;
        }
        return true;
    };
    auto appendUtf8CodePoint = [](std::string &out, unsigned cp) {
        if (cp <= 0x7Fu) {
            out.push_back((char)cp);
        } else if (cp <= 0x7FFu) {
            out.push_back((char)(0xC0u | (cp >> 6)));
            out.push_back((char)(0x80u | (cp & 0x3Fu)));
        } else if (cp <= 0xFFFFu) {
            out.push_back((char)(0xE0u | (cp >> 12)));
            out.push_back((char)(0x80u | ((cp >> 6) & 0x3Fu)));
            out.push_back((char)(0x80u | (cp & 0x3Fu)));
        } else if (cp <= 0x10FFFFu) {
            out.push_back((char)(0xF0u | (cp >> 18)));
            out.push_back((char)(0x80u | ((cp >> 12) & 0x3Fu)));
            out.push_back((char)(0x80u | ((cp >> 6) & 0x3Fu)));
            out.push_back((char)(0x80u | (cp & 0x3Fu)));
        }
    };
    auto parseJsonString = [&](size_t &i, std::string &out) -> bool {
        if (i >= json.size() || json[i] != '"')
            return false;
        out.clear();
        ++i;
        while (i < json.size()) {
            char c = json[i++];
            if (c == '"')
                return true;
            if (c != '\\') {
                out.push_back(c);
                continue;
            }
            if (i >= json.size())
                return false;
            char esc = json[i++];
            switch (esc) {
            case '"': out.push_back('"'); break;
            case '\\': out.push_back('\\'); break;
            case '/': out.push_back('/'); break;
            case 'b': out.push_back('\b'); break;
            case 'f': out.push_back('\f'); break;
            case 'n': out.push_back('\n'); break;
            case 'r': out.push_back('\r'); break;
            case 't': out.push_back('\t'); break;
            case 'u': {
                unsigned u1 = 0;
                if (!parseHex4(i, u1))
                    return false;
                i += 4;
                if (u1 >= 0xD800u && u1 <= 0xDBFFu && i + 5 < json.size() && json[i] == '\\' &&
                    json[i + 1] == 'u') {
                    unsigned u2 = 0;
                    if (parseHex4(i + 2, u2) && u2 >= 0xDC00u && u2 <= 0xDFFFu) {
                        i += 6;
                        unsigned cp = 0x10000u + (((u1 - 0xD800u) << 10) | (u2 - 0xDC00u));
                        appendUtf8CodePoint(out, cp);
                        break;
                    }
                }
                appendUtf8CodePoint(out, u1);
                break;
            }
            default:
                out.push_back(esc);
                break;
            }
        }
        return false;
    };
    auto skipValue = [&](size_t &i) -> bool {
        skipWs(i);
        if (i >= json.size())
            return false;
        if (json[i] == '"') {
            std::string dummy;
            return parseJsonString(i, dummy);
        }
        if (json[i] == '{' || json[i] == '[') {
            int depth = 1;
            ++i;
            while (i < json.size() && depth > 0) {
                if (json[i] == '"') {
                    std::string dummy;
                    if (!parseJsonString(i, dummy))
                        return false;
                    continue;
                }
                if (json[i] == '{' || json[i] == '[')
                    ++depth;
                else if (json[i] == '}' || json[i] == ']')
                    --depth;
                ++i;
            }
            return depth == 0;
        }
        while (i < json.size() && json[i] != ',' && json[i] != '}' && json[i] != ']')
            ++i;
        return true;
    };

    size_t i = 0;
    skipWs(i);
    if (i >= json.size() || json[i] != '{')
        return false;
    ++i;
    bool hasOk = false, hasMsg = false;
    while (i < json.size()) {
        skipWs(i);
        if (i >= json.size())
            return false;
        if (json[i] == '}')
            break;
        std::string key;
        if (!parseJsonString(i, key))
            return false;
        skipWs(i);
        if (i >= json.size() || json[i] != ':')
            return false;
        ++i;
        skipWs(i);
        if (key == "ok") {
            if (json.compare(i, 4, "true") == 0) {
                ok = true;
                i += 4;
                hasOk = true;
            } else if (json.compare(i, 5, "false") == 0) {
                ok = false;
                i += 5;
                hasOk = true;
            } else {
                return false;
            }
        } else if (key == "message") {
            std::string rawMsg;
            if (!parseJsonString(i, rawMsg))
                return false;
            message = Wide(rawMsg);
            if (message.empty() && !rawMsg.empty())
                return false;
            hasMsg = true;
        } else {
            if (!skipValue(i))
                return false;
        }
        skipWs(i);
        if (i < json.size() && json[i] == ',') {
            ++i;
            continue;
        }
        if (i < json.size() && json[i] == '}')
            break;
        return false;
    }
    return hasOk && hasMsg;
}

std::wstring QuoteCommandArg(const std::wstring &arg) {
    if (!arg.empty() && arg.find_first_of(L" \t\n\v\"") == std::wstring::npos && arg.back() != L'\\')
        return arg;
    std::wstring out = L"\"";
    size_t backslashes = 0;
    for (wchar_t c : arg) {
        if (c == L'\\') {
            ++backslashes;
        } else if (c == L'"') {
            out.append(backslashes * 2 + 1, L'\\');
            out.push_back(L'"');
            backslashes = 0;
        } else {
            out.append(backslashes, L'\\');
            out.push_back(c);
            backslashes = 0;
        }
    }
    out.append(backslashes * 2, L'\\');
    out.push_back(L'"');
    return out;
}

void Manage(bool install) {
    if (preview || elevation)
        return;
    ClearInteractionState();
    const std::wstring targetDir = installStatus.directory.empty() ? installDirectory : installStatus.directory;
    auto result = install ? Install(targetDir, packageDirectory) : Uninstall(targetDir);
    if (!result.ok && result.code == ERROR_ACCESS_DENIED && !IsUserAnAdmin()) {
        std::wstring resultPath = CreateElevationResultPath();
        auto args = std::wstring(install ? L"--install" : L"--uninstall") + L" --directory " +
                    QuoteCommandArg(targetDir);
        if (!resultPath.empty())
            args += L" --quiet --result " + QuoteCommandArg(resultPath);
        auto self = ModulePath();
        SHELLEXECUTEINFOW info = {sizeof(info)};
        info.fMask = SEE_MASK_NOCLOSEPROCESS;
        info.hwnd = mainWindow;
        info.lpVerb = L"runas";
        info.lpFile = self.c_str();
        info.lpParameters = args.c_str();
        info.nShow = SW_SHOWNORMAL;
        if (ShellExecuteExW(&info)) {
            if (info.hProcess) {
                elevation = info.hProcess;
                elevationInstalling = install;
                elevationResultPath = std::move(resultPath);
                SetTimer(mainWindow, ElevationTimerId, 250, nullptr);
            } else if (!resultPath.empty()) {
                DeleteFileW(resultPath.c_str());
            }
            Refresh();
            return;
        }
        DWORD err = GetLastError();
        if (!resultPath.empty())
            DeleteFileW(resultPath.c_str());
        std::wstring errMsg;
        if (err == ERROR_CANCELLED)
            errMsg = L"已取消管理员授权，未改动任何组件。";
        else
            errMsg = (install ? L"无法发起管理员安装授权：\n" : L"无法发起管理员卸载授权：\n") +
                     SystemError(err);
        result = {false, err, errMsg};
    }
    MessageBoxW(mainWindow, result.message.c_str(), L"Bandizip 自动密码",
                MB_OK | (result.ok ? MB_ICONINFORMATION : MB_ICONWARNING));
    Refresh();
}

void ClearRecords() {
    if (preview)
        return;
    ClearInteractionState();
    if (MessageBoxW(mainWindow, L"清除本扩展的全部解压记录？", L"清除记录", MB_YESNO | MB_ICONQUESTION) !=
        IDYES)
        return;
    auto directory = DataDirectory();
    if (directory.empty()) {
        MessageBoxW(mainWindow, L"无法访问解压记录目录。", L"清除记录", MB_OK | MB_ICONWARNING);
        return;
    }
    HANDLE mutex = CreateMutexW(nullptr, FALSE, L"Local\\BandizipAutoPassword.History.v1");
    auto wait = mutex ? WaitForSingleObject(mutex, 3000) : WAIT_FAILED;
    bool ok = false;
    bool anyFound = false;
    if (wait == WAIT_OBJECT_0 || wait == WAIT_ABANDONED) {
        ok = true;
        for (auto name :
             {L"history.jsonl", L"history.jsonl.previous", L"解压记录.txt", L"解压记录.txt.previous"}) {
            auto file = Join(directory, name);
            if (Exists(file)) {
                anyFound = true;
                auto ext = OutputPath(file);
                if (!DeleteFileW(file.c_str()) && GetLastError() != ERROR_FILE_NOT_FOUND) {
                    if (ext.empty() || (!DeleteFileW(ext.c_str()) && GetLastError() != ERROR_FILE_NOT_FOUND))
                        ok = false;
                }
            }
        }
        ReleaseMutex(mutex);
    }
    if (mutex)
        CloseHandle(mutex);
    if (!ok)
        MessageBoxW(mainWindow, L"部分记录正在使用，请稍后重试。", L"清除记录", MB_OK | MB_ICONWARNING);
    else if (!anyFound)
        ShowToast(L"尚无解压记录可清除", VectorIconKind::Info, palette.muted);
    else
        ShowToast(L"已清除全部解压记录", VectorIconKind::Check, palette.success);
}

void ActivateControl(ControlId id) {
    if (!IsControlEnabled(id))
        return;
    switch (id) {
    case ThemeLight:
    case ThemeDark:
    case ThemeAuto: {
        ThemeMode nextMode =
            id == ThemeLight ? ThemeMode::Light : (id == ThemeDark ? ThemeMode::Dark : ThemeMode::Auto);
        if (!preview && nextMode == themeMode)
            break;
        Settings prev = currentSettings;
        themeMode = nextMode;
        currentSettings.theme = ThemeModeString(themeMode);
        SyncPaletteFromTheme(true, true);
        SaveSettings(prev);
        ShowToast(id == ThemeLight ? L"已切换至浅色液态玻璃"
                  : id == ThemeDark ? L"已切换至深色液态玻璃"
                                    : L"已跟随系统外观",
                  id == ThemeLight ? VectorIconKind::Sun
                  : id == ThemeDark ? VectorIconKind::Moon
                                    : VectorIconKind::ThemeAuto,
                  palette.accent);
        break;
    }
    case PathBox:
    case CopyPathButton:
        CopyPathToClipboard();
        break;
    case OpenFolderButton:
        OpenInstallFolder();
        break;
    case BrowseButton:
        Browse();
        break;
    case EnabledToggle:
    case NotifyToggle:
    case VerifyToggle:
    case RecycleToggle:
    case PromptToggle: {
        Settings prev = currentSettings;
        if (id == EnabledToggle)
            currentSettings.enabled = !currentSettings.enabled;
        else if (id == NotifyToggle)
            currentSettings.notify = !currentSettings.notify;
        else if (id == VerifyToggle)
            currentSettings.verify = !currentSettings.verify;
        else if (id == RecycleToggle)
            currentSettings.recycle = !currentSettings.recycle;
        else if (id == PromptToggle)
            currentSettings.prompt = !currentSettings.prompt;
        SaveSettings(prev);
        break;
    }
    case InstallButton:
        Manage(true);
        break;
    case RemoveButton:
        Manage(false);
        break;
    case RecordsButton:
        if (!preview) {
            ClearInteractionState();
            ShowRecords(mainWindow);
        }
        break;
    case ClearButton:
        ClearRecords();
        break;
    case RefreshButton:
        if (!elevation)
            Refresh(true, false);
        break;
    default:
        break;
    }
}

void MoveFocus(int step) {
    constexpr int count = (int)std::size(kFocusOrder);
    int cur = -1;
    for (int i = 0; i < count; ++i) {
        if (kFocusOrder[i] == focusedId) {
            cur = i;
            break;
        }
    }
    for (int tried = 0; tried < count; ++tried) {
        cur = (cur + step + count) % count;
        if (IsControlEnabled(kFocusOrder[cur])) {
            focusedId = kFocusOrder[cur];
            lastFocusId = focusedId;
            keyboardFocusVisible = true;
            RevealControl(focusedId);
            EnsureAnimTimer();
            InvalidateRect(mainWindow, nullptr, FALSE);
            return;
        }
    }
}

void HandleDropFiles(HDROP drop) {
    if (preview) {
        DragFinish(drop);
        return;
    }
    if (elevation) {
        DragFinish(drop);
        ShowToast(L"管理员操作进行中，请稍候", VectorIconKind::Info, palette.warning);
        return;
    }
    UINT count = DragQueryFileW(drop, 0xFFFFFFFF, nullptr, 0);
    if (count > 0) {
        UINT len = DragQueryFileW(drop, 0, nullptr, 0);
        std::wstring path((size_t)len + 1, L'\0');
        if (DragQueryFileW(drop, 0, path.data(), len + 1) > 0) {
            path.resize(wcslen(path.c_str()));
            auto extPath = OutputPath(path);
            DWORD attrs = GetFileAttributesW(extPath.empty() ? path.c_str() : extPath.c_str());
            if (attrs != INVALID_FILE_ATTRIBUTES) {
                if (!(attrs & FILE_ATTRIBUTE_DIRECTORY))
                    path = Directory(path);
                if (!path.empty() && Exists(path)) {
                    installDirectory = path;
                    PersistLastDirectory(installDirectory);
                    Refresh(false, false);
                    if (Exists(Join(installDirectory, L"Bandizip.exe")))
                        ShowToast(L"已载入拖入的目录", VectorIconKind::Folder, palette.accent);
                    else
                        ShowToast(L"已切换目录，但未找到 Bandizip.exe", VectorIconKind::AlertTriangle,
                                  palette.warning);
                }
            }
        }
    }
    DragFinish(drop);
}

LRESULT CALLBACK WindowProc(HWND window, UINT msg, WPARAM w, LPARAM l) {
    if (msg == WM_CREATE) {
        mainWindow = window;
        dpi = preview && previewDpi ? previewDpi : WindowDpi(window);
        MakeFonts();
        DragAcceptFiles(window, TRUE);
        Refresh(false, true);
        return 0;
    }
    if (msg == WM_PAINT) {
        PAINTSTRUCT ps;
        auto dc = BeginPaint(window, &ps);
        RECT client{};
        GetClientRect(window, &client);
        int width = client.right - client.left;
        int height = client.bottom - client.top;
        if (width > 0 && height > 0) {
            DrawSceneToSurface(dc, width, height);
            if (frameSurface.valid())
                BitBlt(dc, 0, 0, width, height, frameSurface.dc(), 0, 0, SRCCOPY);
        }
        EndPaint(window, &ps);
        return 0;
    }
    if (msg == WM_PRINTCLIENT) {
        RECT client{};
        GetClientRect(window, &client);
        int width = client.right - client.left;
        int height = client.bottom - client.top;
        if (width > 0 && height > 0) {
            DrawSceneToSurface((HDC)w, width, height);
            if (frameSurface.valid())
                BitBlt((HDC)w, 0, 0, width, height, frameSurface.dc(), 0, 0, SRCCOPY);
        }
        return 0;
    }
    if (msg == WM_ERASEBKGND)
        return 1;
    if (msg == WM_GETMINMAXINFO) {
        if (!preview || (!previewWidth && !previewHeight)) {
            auto *mmi = (MINMAXINFO *)l;
            RECT minClient{0, 0, S(560), S(420)};
            AdjustWindowRectWithDpi(&minClient, WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN, FALSE, 0, dpi);
            mmi->ptMinTrackSize.x = minClient.right - minClient.left;
            mmi->ptMinTrackSize.y = minClient.bottom - minClient.top;
        }
        return 0;
    }
    if (msg == WM_ACTIVATE) {
        if (LOWORD(w) == WA_INACTIVE) {
            if (focusedId != None && IsControlEnabled(focusedId))
                lastFocusId = focusedId;
            ClearInteractionState();
        } else if (LOWORD(w) == WA_ACTIVE) {
            if (keyboardFocusVisible && lastFocusId != None && IsControlEnabled(lastFocusId)) {
                focusedId = lastFocusId;
                EnsureAnimTimer();
                InvalidateRect(window, nullptr, FALSE);
            }
        }
        return 0;
    }
    if (msg == WM_SETTINGCHANGE) {
        if (themeMode == ThemeMode::Auto && !preview) {
            bool newDark = ResolveDarkTheme(themeMode);
            if (newDark != isDark) {
                SyncPaletteFromTheme(true, true);
                InvalidateRect(window, nullptr, FALSE);
            }
        }
        return 0;
    }
    if (msg == WM_DROPFILES) {
        HandleDropFiles((HDROP)w);
        return 0;
    }
    if (msg == WM_SIZE) {
        UpdateViewport();
        return 0;
    }
    if (msg == WM_HSCROLL || msg == WM_VSCROLL) {
        Scroll(msg == WM_VSCROLL ? SB_VERT : SB_HORZ, LOWORD(w));
        return 0;
    }
    if (msg == WM_MOUSEWHEEL) {
        bool horiz = GetKeyState(VK_SHIFT) < 0;
        int &accum = horiz ? wheelAccumH : wheelAccumV;
        accum += (short)HIWORD(w) * S(72);
        int delta = accum / WHEEL_DELTA;
        accum %= WHEEL_DELTA;
        if (delta != 0)
            Scroll(horiz ? SB_HORZ : SB_VERT, -1, delta);
        return 0;
    }
    if (msg == WM_MOUSEHWHEEL) {
        wheelAccumH += (short)HIWORD(w) * S(72);
        int delta = wheelAccumH / WHEEL_DELTA;
        wheelAccumH %= WHEEL_DELTA;
        if (delta != 0)
            Scroll(SB_HORZ, -1, -delta);
        return 0;
    }
    if (msg == WM_MOUSEMOVE) {
        int x = (short)LOWORD(l);
        int y = (short)HIWORD(l);
        cursorClient = {x, y};
        cursorInside = true;
        if (!trackingMouse) {
            TRACKMOUSEEVENT tme{sizeof(tme), TME_LEAVE, window, 0};
            TrackMouseEvent(&tme);
            trackingMouse = true;
        }
        ControlId prevHot = hotId;
        ControlId hit = HitTest(x, y);
        if (pressedId != None) {
            // 按下拖动时维持 pressedId，仅当指针停留在原控件上时高亮
            hotId = (hit == pressedId) ? hit : None;
        } else {
            hotId = hit;
        }
        EnsureAnimTimer();
        ULONGLONG now = GetTickCount64();
        if (hotId != prevHot || now - lastMousePaintTick >= 16) {
            lastMousePaintTick = now;
            pendingMouseRepaint = false;
            InvalidateRect(window, nullptr, FALSE);
        } else {
            pendingMouseRepaint = true;
        }
        return 0;
    }
    if (msg == WM_MOUSELEAVE) {
        trackingMouse = false;
        cursorInside = false;
        cursorClient = {-10000, -10000};
        if (pressedId == None)
            hotId = None;
        pendingMouseRepaint = false;
        EnsureAnimTimer();
        InvalidateRect(window, nullptr, FALSE);
        return 0;
    }
    if (msg == WM_LBUTTONDOWN) {
        int x = (short)LOWORD(l);
        int y = (short)HIWORD(l);
        cursorClient = {x, y};
        cursorInside = true;
        ControlId hit = HitTest(x, y);
        keyboardFocusVisible = false;
        if (hit != None) {
            pressedId = hit;
            hotId = hit;
            focusedId = None; // 鼠标点击时不显示键盘焦点框，视觉更纯净
            lastFocusId = hit;
            SetCapture(window);
            EnsureAnimTimer();
            InvalidateRect(window, nullptr, FALSE);
        } else {
            focusedId = None;
            InvalidateRect(window, nullptr, FALSE);
        }
        return 0;
    }
    if (msg == WM_LBUTTONUP) {
        int x = (short)LOWORD(l);
        int y = (short)HIWORD(l);
        cursorClient = {x, y};
        ControlId hit = HitTest(x, y);
        ControlId trigger = None;
        if (pressedId != None && hit == pressedId && IsControlEnabled(pressedId))
            trigger = pressedId;
        pressedId = None;
        hotId = hit;
        if (GetCapture() == window)
            ReleaseCapture();
        EnsureAnimTimer();
        InvalidateRect(window, nullptr, FALSE);
        if (trigger != None)
            ActivateControl(trigger);
        return 0;
    }
    if (msg == WM_CAPTURECHANGED || msg == WM_CANCELMODE) {
        pressedId = None;
        if (msg == WM_CANCELMODE)
            hotId = None;
        EnsureAnimTimer();
        InvalidateRect(window, nullptr, FALSE);
        return 0;
    }
    if (msg == WM_SETCURSOR && LOWORD(l) == HTCLIENT) {
        POINT pt{};
        GetCursorPos(&pt);
        ScreenToClient(window, &pt);
        ControlId hit = HitTest(pt.x, pt.y);
        SetCursor(LoadCursorW(nullptr, hit != None ? IDC_HAND : IDC_ARROW));
        return TRUE;
    }
    if (msg == WM_KEYDOWN) {
        bool shift = GetKeyState(VK_SHIFT) < 0;
        bool ctrl = GetKeyState(VK_CONTROL) < 0;
        if (w == VK_TAB) {
            MoveFocus(shift ? -1 : 1);
            return 0;
        }
        if (w == VK_DOWN || w == VK_RIGHT) {
            MoveFocus(1);
            return 0;
        }
        if (w == VK_UP || w == VK_LEFT) {
            MoveFocus(-1);
            return 0;
        }
        if (w == VK_RETURN || w == VK_SPACE) {
            if (focusedId != None && IsControlEnabled(focusedId)) {
                anims[focusedId].pressT = 0.85f;
                EnsureAnimTimer();
                ActivateControl(focusedId);
                return 0;
            }
        }
        if (w == VK_F5 || (ctrl && (w == 'R' || w == 'r'))) {
            if (!elevation)
                Refresh(true, false);
            return 0;
        }
        if (ctrl && (w == 'C' || w == 'c')) {
            CopyPathToClipboard();
            return 0;
        }
        return 0;
    }
    if (msg == WM_DPICHANGED) {
        UINT oldDpi = dpi;
        dpi = HIWORD(w);
        if (oldDpi > 0 && dpi > 0 && oldDpi != dpi) {
            scrollX = MulDiv(scrollX, (int)dpi, (int)oldDpi);
            scrollY = MulDiv(scrollY, (int)dpi, (int)oldDpi);
        }
        MakeFonts();
        fullBackdropDirty = true;
        backdropDirty = true;
        auto r = (RECT *)l;
        RECT fitted = FitWindow(*r, WorkAreaForMonitor(MonitorFromRect(r, MONITOR_DEFAULTTONEAREST)));
        SetWindowPos(window, nullptr, fitted.left, fitted.top, fitted.right - fitted.left,
                     fitted.bottom - fitted.top, SWP_NOZORDER | SWP_NOACTIVATE);
        UpdateViewport();
        return 0;
    }
    if (msg == WM_TIMER && w == AnimTimerId) {
        ULONGLONG now = GetTickCount64();
        float dt = std::clamp((float)(now - lastAnimTick) / 1000.0f, 0.001f, 0.05f);
        lastAnimTick = now;
        bool keepRunning = StepAnimations(dt);
        if (pendingMouseRepaint) {
            pendingMouseRepaint = false;
            lastMousePaintTick = now;
        }
        InvalidateRect(window, nullptr, FALSE);
        if (!keepRunning) {
            KillTimer(window, AnimTimerId);
            animTimerActive = false;
        }
        return 0;
    }
    if (msg == WM_TIMER && w == ElevationTimerId && elevation &&
        WaitForSingleObject(elevation, 0) != WAIT_TIMEOUT) {
        HANDLE finished = elevation;
        bool wasInstall = elevationInstalling;
        std::wstring resultPath = std::move(elevationResultPath);
        elevation = nullptr;
        elevationResultPath.clear();
        KillTimer(window, ElevationTimerId);
        DWORD exitCode = 1;
        GetExitCodeProcess(finished, &exitCode);
        CloseHandle(finished);
        bool ok = exitCode == 0;
        std::wstring msgText;
        if (!resultPath.empty()) {
            std::vector<unsigned char> raw;
            bool readOk = ReadFileBytes(resultPath, raw, 256 * 1024);
            DeleteFileW(resultPath.c_str());
            if (readOk && !raw.empty()) {
                std::string json(reinterpret_cast<const char *>(raw.data()), raw.size());
                bool parsedOk = false;
                std::wstring parsedMsg;
                if (ParseElevationResult(json, parsedOk, parsedMsg)) {
                    ok = parsedOk;
                    msgText = std::move(parsedMsg);
                }
            }
        }
        if (msgText.empty()) {
            msgText = ok ? (wasInstall ? L"管理员安装操作已完成。" : L"管理员卸载操作已完成。")
                         : (wasInstall ? L"管理员安装操作未完成（退出码 " + std::to_wstring(exitCode) + L"）。"
                                       : L"管理员卸载操作未完成（退出码 " + std::to_wstring(exitCode) + L"）。");
        }
        Refresh();
        ClearInteractionState();
        MessageBoxW(window, msgText.c_str(), L"Bandizip 自动密码",
                    MB_OK | (ok ? MB_ICONINFORMATION : MB_ICONWARNING));
        return 0;
    }
    if (msg == WM_CLOSE) {
        if (elevation) {
            ClearInteractionState();
            if (MessageBoxW(window,
                            L"管理员操作正在进行中，确定要关闭管理器吗？\n关闭窗口不会中断已开始的后台操作。",
                            L"Bandizip 自动密码", MB_YESNO | MB_ICONQUESTION) != IDYES)
                return 0;
        }
        DestroyWindow(window);
        return 0;
    }
    if (msg == WM_DESTROY) {
        KillTimer(window, ElevationTimerId);
        if (animTimerActive) {
            KillTimer(window, AnimTimerId);
            animTimerActive = false;
        }
        if (elevation) {
            CloseHandle(elevation);
            elevation = nullptr;
        } else if (!elevationResultPath.empty()) {
            DeleteFileW(elevationResultPath.c_str());
        }
        elevationResultPath.clear();
        frameSurface.Release();
        transitionFromSurface.Release();
        fullSharpBackdrop.Release();
        fullBlurredBackdrop.Release();
        sharpBackdrop.Release();
        blurredBackdrop.Release();
        for (auto f : {titleFont, headingFont, sectionFont, bodyFont, bodyMediumFont, smallFont, badgeFont,
                       pathFont})
            if (f)
                DeleteObject(f);
        titleFont = headingFont = sectionFont = bodyFont = bodyMediumFont = smallFont = badgeFont = pathFont =
            nullptr;
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(window, msg, w, l);
}

// 离屏渲染与屏幕像素完全一致的 32bpp 液态玻璃画面，用于自动化视觉检查与文档预览图。
bool RenderPreview(const std::wstring &path) {
    RECT r{};
    GetClientRect(mainWindow, &r);
    int width = r.right - r.left;
    int height = r.bottom - r.top;
    if (width <= 0 || height <= 0 || width > 4096 || height > 4096)
        return false;
    HDC screen = GetDC(mainWindow);
    if (!screen)
        return false;
    DrawSceneToSurface(screen, width, height);
    ReleaseDC(mainWindow, screen);
    return SaveSurfaceBmp(frameSurface, path);
}

bool ParseStrictInt(const wchar_t *text, int minVal, int maxVal, int &out) {
    if (!text || !*text)
        return false;
    wchar_t *end = nullptr;
    long v = wcstol(text, &end, 10);
    if (!end || *end != L'\0' || v < minVal || v > maxVal)
        return false;
    out = (int)v;
    return true;
}

struct ComScope {
    HRESULT hr;
    ComScope() : hr(CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED)) {}
    ~ComScope() {
        if (SUCCEEDED(hr))
            CoUninitialize();
    }
};
} // namespace

int WINAPI wWinMain(HINSTANCE instance, HINSTANCE, PWSTR, int show) {
    ComScope com;
    GdiplusSession gdiplus;
    INITCOMMONCONTROLSEX controls = {sizeof(controls), ICC_STANDARD_CLASSES};
    InitCommonControlsEx(&controls);
    packageDirectory = Directory(ModulePath());

    int argc = 0;
    auto argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    bool install = false, remove = false, quiet = false, status = false, records = false;
    bool hasExplicitDir = false;
    std::wstring output, render, cliError;
    for (int i = 1; i < argc; i++) {
        std::wstring arg = argv[i];
        if (arg == L"--preview")
            preview = true;
        else if (arg == L"--preview-dark")
            previewDark = true;
        else if (arg == L"--preview-dpi") {
            int val = 0;
            if (i + 1 >= argc || !ParseStrictInt(argv[++i], 96, 288, val)) {
                cliError = L"参数 --preview-dpi 需要 96 至 288 之间的整数。";
                break;
            }
            previewDpi = (UINT)val;
        } else if (arg == L"--preview-size") {
            int wVal = 0, hVal = 0;
            if (i + 2 >= argc || !ParseStrictInt(argv[++i], 320, 4096, wVal) ||
                !ParseStrictInt(argv[++i], 240, 4096, hVal)) {
                cliError = L"参数 --preview-size 需要有效的宽高整数（最小 320x240）。";
                break;
            }
            previewWidth = wVal;
            previewHeight = hVal;
        } else if (arg == L"--preview-bottom")
            previewBottom = true;
        else if (arg == L"--render-preview") {
            if (i + 1 >= argc || !argv[i + 1][0]) {
                cliError = L"参数 --render-preview 缺少输出文件路径。";
                break;
            }
            preview = true;
            render = argv[++i];
        } else if (arg == L"--install")
            install = true;
        else if (arg == L"--uninstall")
            remove = true;
        else if (arg == L"--quiet")
            quiet = true;
        else if (arg == L"--status")
            status = true;
        else if (arg == L"--directory") {
            if (i + 1 >= argc || !argv[i + 1][0]) {
                cliError = L"参数 --directory 缺少有效的目录路径。";
                break;
            }
            installDirectory = argv[++i];
            hasExplicitDir = true;
        } else if (arg == L"--result") {
            if (i + 1 >= argc || !argv[i + 1][0]) {
                cliError = L"参数 --result 缺少有效的输出文件路径。";
                break;
            }
            output = argv[++i];
        } else if (arg == L"--records")
            records = true;
        else {
            cliError = L"不支持的命令行参数：" + arg;
            break;
        }
    }
    if (argv)
        LocalFree(argv);

    int modeCount = (install ? 1 : 0) + (remove ? 1 : 0) + (status ? 1 : 0) + (records ? 1 : 0) +
                    ((preview || !render.empty()) ? 1 : 0);
    if (cliError.empty() && modeCount > 1)
        cliError = L"不能同时指定多个操作参数（--install / --uninstall / --status / --records / --preview）。";
    if (!cliError.empty()) {
        if (!output.empty())
            AtomicWrite(output, "{\"ok\":false,\"code\":" + std::to_string(ERROR_INVALID_PARAMETER) +
                                    ",\"message\":" + Json(cliError) + "}");
        if (!quiet)
            MessageBoxW(nullptr, cliError.c_str(), L"Bandizip 自动密码", MB_OK | MB_ICONWARNING);
        return (int)ERROR_INVALID_PARAMETER;
    }

    if (!hasExplicitDir && !preview) {
        auto saved = LoadSettings();
        if (!saved.lastDirectory.empty() && Exists(Join(saved.lastDirectory, L"Bandizip.exe")))
            installDirectory = saved.lastDirectory;
        else
            installDirectory = DefaultBandizipDirectory();
    }

    if (records) {
        ShowRecords();
        return 0;
    }
    if (status) {
        auto s = GetInstallStatus(installDirectory);
        auto text = "{\"supported\":" + std::string(s.supported ? "true" : "false") +
                    ",\"installed\":" + (s.installed ? "true" : "false") +
                    ",\"backup_valid\":" + (s.backupValid ? "true" : "false") +
                    ",\"installed_version\":" + Json(s.installedVersion) +
                    ",\"package_version\":" + Json(ProductVersion) +
                    ",\"update_available\":" + (s.updateAvailable ? "true" : "false") +
                    ",\"newer_installed\":" + (s.newerInstalled ? "true" : "false") +
                    ",\"can_uninstall\":" + (s.canUninstall ? "true" : "false") +
                    ",\"exact_verified\":" + (s.exactVerified ? "true" : "false") +
                    ",\"ark_slots\":" + std::to_string(s.arkSlots) +
                    ",\"engine_version\":" + Json(s.engineVersion) +
                    ",\"version\":" + Json(s.version) + ",\"detail\":" + Json(s.detail) + "}";
        if (!output.empty() && !AtomicWrite(output, text))
            return (int)GetLastError();
        return s.installed ? 0 : 2;
    }
    if (install || remove) {
        auto r = install ? Install(installDirectory, packageDirectory) : Uninstall(installDirectory);
        if (!output.empty() && !AtomicWrite(output, "{\"ok\":" + std::string(r.ok ? "true" : "false") +
                                                        ",\"code\":" + std::to_string(r.code) +
                                                        ",\"message\":" + Json(r.message) + "}"))
            return (int)GetLastError();
        if (!quiet)
            MessageBoxW(nullptr, r.message.c_str(), L"Bandizip 自动密码",
                        MB_OK | (r.ok ? MB_ICONINFORMATION : MB_ICONWARNING));
        return r.ok ? 0 : (int)(r.code ? r.code : 1);
    }

    if (preview) {
        installDirectory = L"C:\\Program Files\\Bandizip";
        isDark = previewDark;
        palette = MakeGlassPalette(isDark);
    } else {
        currentSettings = LoadSettings();
        themeMode = ParseThemeMode(currentSettings.theme);
        isDark = ResolveDarkTheme(themeMode);
        palette = MakeGlassPalette(isDark);
    }

    WNDCLASSW cls = {};
    cls.lpfnWndProc = WindowProc;
    cls.hInstance = instance;
    cls.lpszClassName = L"BandizipAutoPassword.Manager";
    cls.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    cls.hIcon = LoadIconW(instance, MAKEINTRESOURCEW(101));
    RegisterClassW(&cls);

    POINT cursor{};
    GetCursorPos(&cursor);
    HMONITOR targetMonitor = MonitorFromPoint(cursor, MONITOR_DEFAULTTONEAREST);
    RECT work = WorkAreaForMonitor(targetMonitor);
    auto monitorDpi = [](HMONITOR mon) -> UINT {
        HMODULE shcore = LoadLibraryW(L"shcore.dll");
        if (shcore) {
            using GetDpiForMonitorFn = HRESULT(WINAPI *)(HMONITOR, int, UINT *, UINT *);
            auto fn = (GetDpiForMonitorFn)GetProcAddress(shcore, "GetDpiForMonitor");
            UINT dx = 0, dy = 0;
            HRESULT hr = fn ? fn(mon, 0, &dx, &dy) : E_NOTIMPL;
            FreeLibrary(shcore);
            if (SUCCEEDED(hr) && dx >= 72)
                return dx;
        }
        return SystemDpi();
    };
    dpi = previewDpi && preview ? previewDpi : monitorDpi(targetMonitor);

    RECT size = LogicalRect(0, 0, LogicalWidth, LogicalHeight);
    DWORD style = WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN;
    AdjustWindowRectWithDpi(&size, style, FALSE, 0, dpi);
    int winWidth = size.right - size.left;
    int winHeight = size.bottom - size.top;
    RECT position{work.left, work.top, work.left + winWidth, work.top + winHeight};
    if (render.empty()) {
        int cx = (work.left + work.right) / 2;
        int cy = (work.top + work.bottom) / 2;
        position = {cx - winWidth / 2, cy - winHeight / 2, cx - winWidth / 2 + winWidth,
                    cy - winHeight / 2 + winHeight};
        position = FitWindow(position, work);
    }
    if (preview && previewWidth && previewHeight) {
        position.right = position.left + previewWidth;
        position.bottom = position.top + previewHeight;
    }

    auto window =
        CreateWindowExW(0, cls.lpszClassName, L"Bandizip 自动密码", style, position.left, position.top,
                        position.right - position.left, position.bottom - position.top, nullptr, nullptr,
                        instance, nullptr);
    if (!window)
        return 1;

    ApplyWindowDwmStyle(window, palette);

    if (!preview) {
        UINT actualDpi = WindowDpi(window);
        if (actualDpi && actualDpi != dpi) {
            dpi = actualDpi;
            MakeFonts();
            RECT adjusted = LogicalRect(0, 0, LogicalWidth, LogicalHeight);
            AdjustWindowRectWithDpi(&adjusted, style, FALSE, 0, dpi);
            int aw = adjusted.right - adjusted.left;
            int ah = adjusted.bottom - adjusted.top;
            int cx = (position.left + position.right) / 2;
            int cy = (position.top + position.bottom) / 2;
            RECT fitted{cx - aw / 2, cy - ah / 2, cx - aw / 2 + aw, cy - ah / 2 + ah};
            fitted = FitWindow(fitted, WorkAreaForMonitor(MonitorFromWindow(window, MONITOR_DEFAULTTONEAREST)));
            SetWindowPos(window, nullptr, fitted.left, fitted.top, fitted.right - fitted.left,
                         fitted.bottom - fitted.top, SWP_NOZORDER | SWP_NOACTIVATE);
            UpdateViewport();
        }
    }

    if (!render.empty()) {
        if (previewBottom)
            UpdateViewport(true);
        bool ok = RenderPreview(render);
        DestroyWindow(window);
        return ok ? 0 : 1;
    }

    ShowWindow(window, show);
    UpdateWindow(window);
    MSG message;
    while (GetMessageW(&message, nullptr, 0, 0) > 0) {
        TranslateMessage(&message);
        DispatchMessageW(&message);
    }
    return 0;
}
