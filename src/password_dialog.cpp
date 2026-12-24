#include "password_dialog.hpp"
#include "common.hpp"
#include "liquid_glass.hpp"
#include "viewport.hpp"
#include <algorithm>
#include <atomic>
#include <cmath>
#include <imm.h>
#include <mutex>
#include <vector>

namespace bzap {
using namespace bzap::ui;

PromptResponse::PromptResponse(PromptResponse &&other) noexcept
    : action(other.action), password(std::move(other.password)), skipRemaining(other.skipRemaining) {
    other.action = PromptAction::Unavailable;
    other.skipRemaining = false;
}

PromptResponse &PromptResponse::operator=(PromptResponse &&other) noexcept {
    if (this != &other) {
        Clear();
        action = other.action;
        password = std::move(other.password);
        skipRemaining = other.skipRemaining;
        other.action = PromptAction::Unavailable;
        other.skipRemaining = false;
    }
    return *this;
}

void PromptResponse::Clear() {
    if (!password.empty()) {
        SecureZeroMemory(password.data(), password.size() * sizeof(wchar_t));
        password.clear();
    }
}

PromptResponse::~PromptResponse() {
    Clear();
}

namespace {
constexpr int LogicalWidth = 520;
constexpr int LogicalHeight = 344;
constexpr UINT_PTR TestTimerId = 1;
constexpr UINT_PTR AnimTimerId = 2;

enum DialogControlId {
    CtrlNone = 0,
    PasswordEdit = 201,
    EyeButton = 202,
    SkipRow = 203,
    CancelButton = IDCANCEL,
    OkButton = IDOK
};

std::mutex promptMutex;
std::atomic<size_t> testSequenceIndex{0};

bool HasEnv(const wchar_t *name, std::wstring *value = nullptr) {
    wchar_t small[512];
    DWORD n = GetEnvironmentVariableW(name, small, (DWORD)std::size(small));
    if (!n || n > 32768) {
        SecureZeroMemory(small, sizeof(small));
        return false;
    }
    if (n < std::size(small)) {
        if (value)
            value->assign(small, n);
        SecureZeroMemory(small, sizeof(small));
        return true;
    }
    SecureZeroMemory(small, sizeof(small));
    std::wstring buf(n, L'\0');
    DWORD m = GetEnvironmentVariableW(name, buf.data(), n);
    if (!m || m >= n) {
        if (!buf.empty())
            SecureZeroMemory(buf.data(), buf.size() * sizeof(wchar_t));
        return false;
    }
    if (value)
        value->assign(buf.data(), m);
    SecureZeroMemory(buf.data(), buf.size() * sizeof(wchar_t));
    return true;
}

void ZeroString(std::wstring &text) {
    if (!text.empty()) {
        SecureZeroMemory(text.data(), text.size() * sizeof(wchar_t));
        text.clear();
    }
}

void ClearEditControl(HWND edit) {
    if (!edit || !IsWindow(edit))
        return;
    int len = GetWindowTextLengthW(edit);
    if (len > 0) {
        std::wstring scrub((size_t)len, L'*');
        SetWindowTextW(edit, scrub.c_str());
        ZeroString(scrub);
    }
    SetWindowTextW(edit, L"");
}

std::vector<std::wstring> SplitTokens(const std::wstring &text) {
    std::vector<std::wstring> tokens;
    size_t start = 0;
    while (start <= text.size()) {
        auto sep = text.find(L';', start);
        if (sep == std::wstring::npos) {
            tokens.push_back(text.substr(start));
            break;
        }
        tokens.push_back(text.substr(start, sep - start));
        start = sep + 1;
    }
    return tokens;
}

HMODULE CurrentModule() {
    HMODULE module = nullptr;
    GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                       (LPCWSTR)&PromptForPassword, &module);
    return module ? module : GetModuleHandleW(nullptr);
}

bool IsImeComposing(HWND edit) {
    if (!edit || !IsWindow(edit))
        return false;
    HIMC himc = ImmGetContext(edit);
    if (!himc)
        return false;
    LONG bytes = ImmGetCompositionStringW(himc, GCS_COMPSTR, nullptr, 0);
    ImmReleaseContext(edit, himc);
    return bytes > 0;
}

struct ProcessWindowSearch {
    DWORD pid = GetCurrentProcessId();
    HWND hwnd = nullptr;
    DWORD threadId = 0;
    RECT rect{};
    bool found = false;
    bool preferred = false;
};

BOOL CALLBACK FindHostWindow(HWND hwnd, LPARAM param) {
    auto *search = (ProcessWindowSearch *)param;
    DWORD windowPid = 0;
    DWORD tid = GetWindowThreadProcessId(hwnd, &windowPid);
    if (windowPid != search->pid || !IsWindowVisible(hwnd) || IsIconic(hwnd))
        return TRUE;
    RECT r{};
    if (!GetWindowRect(hwnd, &r) || r.right - r.left < 120 || r.bottom - r.top < 80)
        return TRUE;
    LONG_PTR exStyle = GetWindowLongPtrW(hwnd, GWL_EXSTYLE);
    bool isTopPrimary = GetWindow(hwnd, GW_OWNER) == nullptr && !(exStyle & WS_EX_TOOLWINDOW);
    if (isTopPrimary) {
        search->hwnd = hwnd;
        search->threadId = tid;
        search->rect = r;
        search->found = true;
        search->preferred = true;
        return FALSE;
    }
    if (!search->found) {
        search->hwnd = hwnd;
        search->threadId = tid;
        search->rect = r;
        search->found = true;
    }
    return TRUE;
}

UINT MonitorDpi(HMONITOR monitor) {
    HMODULE shcore = LoadLibraryW(L"shcore.dll");
    if (shcore) {
        using GetDpiForMonitorFn = HRESULT(WINAPI *)(HMONITOR, int, UINT *, UINT *);
        auto fn = (GetDpiForMonitorFn)GetProcAddress(shcore, "GetDpiForMonitor");
        UINT dx = 0, dy = 0;
        HRESULT hr = fn ? fn(monitor, 0 /* MDT_EFFECTIVE_DPI */, &dx, &dy) : E_NOTIMPL;
        FreeLibrary(shcore);
        if (SUCCEEDED(hr) && dx >= 72)
            return dx;
    }
    HMODULE user32 = GetModuleHandleW(L"user32.dll");
    using GetSysDpiFn = UINT(WINAPI *)();
    auto getSysDpi = user32 ? (GetSysDpiFn)GetProcAddress(user32, "GetDpiForSystem") : nullptr;
    UINT d = getSysDpi ? getSysDpi() : 96;
    return d >= 72 ? d : 96;
}

class DpiScope {
    using SetContextFn = HANDLE(WINAPI *)(HANDLE);
    SetContextFn setContext = nullptr;
    HANDLE previous = nullptr;

  public:
    DpiScope() {
        HMODULE user32 = GetModuleHandleW(L"user32.dll");
        if (!user32)
            return;
        setContext = (SetContextFn)GetProcAddress(user32, "SetThreadDpiAwarenessContext");
        if (setContext)
            previous = setContext((HANDLE)(INT_PTR)-4); // DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2
    }
    ~DpiScope() {
        if (setContext && previous)
            setContext(previous);
    }
};

struct OwnerDisableScope {
    HWND owner = nullptr;
    bool disabled = false;
    explicit OwnerDisableScope(HWND target) : owner(target) {
        if (owner && IsWindow(owner) && IsWindowEnabled(owner)) {
            EnableWindow(owner, FALSE);
            disabled = true;
        }
    }
    void RestoreNow() {
        if (disabled && IsWindow(owner)) {
            EnableWindow(owner, TRUE);
            disabled = false;
        }
    }
    void RestoreAndActivate() {
        bool wasDisabled = disabled;
        RestoreNow();
        if (wasDisabled && IsWindow(owner))
            SetActiveWindow(owner);
    }
    ~OwnerDisableScope() {
        RestoreAndActivate();
    }
};

struct PromptDialogState {
    const PromptRequest &request;
    PromptResponse &response;
    OwnerDisableScope *ownerGuard = nullptr;

    HWND window = nullptr;
    HWND edit = nullptr;
    WNDPROC prevEditProc = nullptr;

    HFONT headingFont = nullptr, bodyFont = nullptr, smallFont = nullptr, badgeFont = nullptr;
    HBRUSH editBgBrush = nullptr;
    UINT dpi = 96;
    wchar_t maskChar = L'\u25cf';

    GlassPalette palette = MakeGlassPalette(false);
    ThemeMode themeMode = ThemeMode::Auto;
    bool isDark = false;

    bool showPassword = false;
    bool skipRemaining = false;
    bool emptyWarning = false;
    bool capsLockOn = false;
    bool editFocused = false;
    bool trackingMouse = false;
    bool cursorInside = false;
    POINT cursorClient{-10000, -10000};

    int hotId = CtrlNone;
    int pressedId = CtrlNone;
    int focusedId = PasswordEdit;
    int lastFocusId = PasswordEdit;
    bool keyboardFocusVisible = false;

    // 动画状态
    float eyeHoverT = 0.0f, eyePressT = 0.0f, eyeFocusT = 0.0f;
    float skipHoverT = 0.0f, skipPressT = 0.0f, skipFocusT = 0.0f, skipKnobT = 0.0f;
    float cancelHoverT = 0.0f, cancelPressT = 0.0f, cancelFocusT = 0.0f;
    float okHoverT = 0.0f, okPressT = 0.0f, okFocusT = 0.0f;
    float editFocusT = 0.0f;
    ULONGLONG eyeHoverStartTick = 0;
    bool eyeHoverTiming = false;
    float eyeTipAlpha = 0.0f;
    bool pendingMouseRepaint = false;
    ULONGLONG lastMousePaintTick = 0;
    ULONGLONG shakeStartTick = 0;
    bool shaking = false;
    float shakeOffsetX = 0.0f;
    ULONGLONG lastAnimTick = 0;
    bool animTimerActive = false;

    PixelSurface frameSurface;
    PixelSurface sharpBackdrop;
    PixelSurface blurredBackdrop;
    int cachedW = 0, cachedH = 0;
    bool cachedDark = false;
    UINT cachedDpi = 0;
    bool bgDirty = true;

    bool hasTestAction = false;
    std::wstring testAction;
    bool done = false;

    float DpiScale() const {
        return (float)dpi / 96.0f;
    }
    int S(int n) const {
        return MulDiv(n, (int)dpi, 96);
    }
    RECT R(int x, int y, int w, int h) const {
        return {S(x), S(y), S(x + w), S(y + h)};
    }
    RECT InputContainerRect() const {
        int off = (int)std::round(shakeOffsetX);
        RECT rc = R(38, 130, 444, 42);
        OffsetRect(&rc, off, 0);
        return rc;
    }
    RECT ControlRect(int id) const {
        int off = (int)std::round(shakeOffsetX);
        switch (id) {
        case EyeButton: {
            RECT rc = R(444, 135, 32, 32);
            OffsetRect(&rc, off, 0);
            return rc;
        }
        case SkipRow:
            return R(38, 190, 444, 38);
        case CancelButton:
            return R(284, 274, 102, 42);
        case OkButton:
            return R(398, 274, 102, 42);
        default:
            return {};
        }
    }
    void UpdateCapsState() {
        capsLockOn = (GetKeyState(VK_CAPITAL) & 1) != 0;
    }
    void ApplyTheme(bool applyDwm) {
        isDark = ResolveDarkTheme(themeMode);
        palette = MakeGlassPalette(isDark);
        if (editBgBrush)
            DeleteObject(editBgBrush);
        editBgBrush = CreateSolidBrush(palette.inputCenterBg.ToColorRef());
        bgDirty = true;
        if (applyDwm && window)
            ApplyWindowDwmStyle(window, palette);
        if (edit && IsWindow(edit))
            RedrawWindow(edit, nullptr, nullptr, RDW_INVALIDATE | RDW_ERASE | RDW_UPDATENOW);
    }
    void BuildFonts() {
        auto make = [&](int size, int weight) {
            return CreateFontW(-S(size), 0, 0, 0, weight, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                               OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH,
                               L"Microsoft YaHei UI");
        };
        HFONT newHeading = make(17, FW_SEMIBOLD);
        HFONT newBody = make(14, FW_NORMAL);
        HFONT newSmall = make(12, FW_NORMAL);
        HFONT newBadge = make(11, FW_SEMIBOLD);
        if (edit)
            SendMessageW(edit, WM_SETFONT, (WPARAM)newBody, TRUE);
        for (HFONT f : {headingFont, bodyFont, smallFont, badgeFont})
            if (f)
                DeleteObject(f);
        headingFont = newHeading;
        bodyFont = newBody;
        smallFont = newSmall;
        badgeFont = newBadge;
    }
    void LayoutControls() {
        if (!edit)
            return;
        RECT box = InputContainerRect();
        int rightReserve = capsLockOn ? S(92) : S(44);
        int eh = S(24);
        if (bodyFont) {
            HDC dc = GetDC(edit);
            if (dc) {
                HGDIOBJ old = SelectObject(dc, bodyFont);
                TEXTMETRICW tm{};
                if (GetTextMetricsW(dc, &tm) && tm.tmHeight > 0)
                    eh = std::max(S(24), (int)tm.tmHeight + S(4));
                SelectObject(dc, old);
                ReleaseDC(edit, dc);
            }
        }
        eh = std::min(eh, (int)(box.bottom - box.top) - S(6));
        int ey = (box.top + box.bottom - eh) / 2;
        int ew = std::max(S(60), (int)(box.right - box.left) - S(14) - rightReserve);
        MoveWindow(edit, box.left + S(14), ey, ew, eh, TRUE);
    }
    void EnsureBackdrop(HDC refDc, int width, int height) {
        if (!bgDirty && cachedW == width && cachedH == height && cachedDark == isDark && cachedDpi == dpi &&
            sharpBackdrop.valid() && blurredBackdrop.valid())
            return;
        if (!sharpBackdrop.Resize(refDc, width, height))
            return;
        RenderSpatialBackdrop(sharpBackdrop, palette, 0.72f, 0.0f, 0.0f, DpiScale());
        BlurSurfaceFast(sharpBackdrop, blurredBackdrop, std::clamp(S(22), 10, 44));
        cachedW = width;
        cachedH = height;
        cachedDark = isDark;
        cachedDpi = dpi;
        bgDirty = false;
    }
    void EnsureAnimTimer() {
        if (!window || done)
            return;
        if (!animTimerActive) {
            lastAnimTick = GetTickCount64();
            SetTimer(window, AnimTimerId, 16, nullptr);
            animTimerActive = true;
        }
    }
    void TriggerShake() {
        shaking = true;
        shakeStartTick = GetTickCount64();
        EnsureAnimTimer();
    }
    void Paint(HDC refDc, int width, int height) {
        if (width <= 0 || height <= 0)
            return;
        if (!frameSurface.Resize(refDc, width, height))
            return;
        EnsureBackdrop(refDc, width, height);
        if (!sharpBackdrop.valid() || !blurredBackdrop.valid())
            return;
        memcpy(frameSurface.pixels(), sharpBackdrop.pixels(), (size_t)width * (size_t)height * sizeof(uint32_t));

        const float scale = DpiScale();
        const float cx = (float)cursorClient.x;
        const float cy = (float)cursorClient.y;
        bool isError = emptyWarning || request.retryAfterFailure || request.crcAmbiguous;

        // 主液态玻璃卡片
        RECT mainCard = R(20, 16, 480, 236);
        GlassPanelStyle cardStyle;
        cardStyle.radius = (float)S(24);
        cardStyle.refractPx = 12.0f;
        cardStyle.bevelPx = 19.0f;
        cardStyle.dispersionPx = 1.4f;
        cardStyle.tint = palette.glassTintElevated;
        cardStyle.topSheen = 0.36f;
        cardStyle.bottomBounce = 0.18f;
        cardStyle.rimStrength = 0.92f;
        cardStyle.shadowOffsetY = 9.0f;
        cardStyle.shadowSpread = 24.0f;
        cardStyle.shadowOpacity = 0.95f;
        cardStyle.cursorX = cx;
        cardStyle.cursorY = cy;
        cardStyle.cursorActive = cursorInside;
        cardStyle.hoverT = 0.25f;
        cardStyle.dpiScale = scale;
        CompositeGlassPanel(frameSurface, sharpBackdrop, blurredBackdrop, mainCard, cardStyle, palette);

        // 顶部锁徽章
        ColorArgb badgeColor = isError ? palette.danger : palette.accent;
        DrawGlassBadgeIcon(frameSurface, sharpBackdrop, blurredBackdrop, R(38, 32, 38, 38), (float)S(12),
                           isError ? VectorIconKind::AlertTriangle : VectorIconKind::Lock, badgeColor,
                           palette, scale);

        // 归档文件名 + 父目录路径（无父目录时归档名垂直居中于锁徽章）
        auto name = BaseName(request.archivePath);
        if (name.empty())
            name = request.archivePath.empty() ? L"加密压缩包" : request.archivePath;
        auto parentDir = Directory(request.archivePath);
        frameSurface.MakeOpaque();
        if (parentDir.empty()) {
            DrawClearTypeText(frameSurface.dc(), name, R(88, 32, 394, 38), headingFont,
                              palette.ink.ToColorRef(),
                              DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
        } else {
            DrawClearTypeText(frameSurface.dc(), name, R(88, 30, 394, 24), headingFont,
                              palette.ink.ToColorRef(),
                              DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
            DrawClearTypeText(frameSurface.dc(), parentDir, R(88, 54, 394, 18), badgeFont,
                              palette.subtle.ToColorRef(),
                              DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_PATH_ELLIPSIS | DT_NOPREFIX);
        }

        // 状态说明文本
        std::wstring status;
        ColorArgb statusColor = palette.muted;
        if (emptyWarning) {
            status = L"密码不能为空，请输入密码或点击“跳过”。";
            statusColor = palette.danger;
        } else if (request.retryAfterFailure && request.crcAmbiguous) {
            status = L"密码校验未通过（密码错误或文件损坏），请重试或跳过：";
            statusColor = palette.danger;
        } else if (request.retryAfterFailure) {
            status = L"刚才输入的密码不正确，请重新输入：";
            statusColor = palette.danger;
        } else if (request.triedCount == 0) {
            status = L"密码库中暂无已保存密码，请输入解压密码：";
        } else if (request.crcAmbiguous) {
            status = L"已自动尝试 " + std::to_wstring(request.triedCount) +
                     L" 个密码均未通过校验（可能密码错误或文件损坏），请输入密码或跳过：";
            statusColor = palette.danger;
        } else {
            status = L"已自动尝试 " + std::to_wstring(request.triedCount) + L" 个已保存密码均未匹配，请输入密码：";
        }
        DrawClearTypeText(frameSurface.dc(), status, R(38, 80, 444, 42), smallFont,
                          statusColor.ToColorRef(),
                          DT_LEFT | DT_TOP | DT_WORDBREAK | DT_NOPREFIX);

        // 玻璃融合密码输入框槽位（支持空密码校验抖动与独立警戒红光环）
        RECT inputRect = InputContainerRect();
        GlassPanelStyle inStyle;
        inStyle.radius = (float)S(13);
        inStyle.inset = true;
        inStyle.tint = palette.inputCenterBg;
        inStyle.tintStrength = 1.0f;
        inStyle.shadowOpacity = 0.0f;
        inStyle.rimStrength = 0.85f;
        inStyle.focusT = emptyWarning ? 1.0f : editFocusT;
        if (emptyWarning) {
            inStyle.useCustomEdge = true;
            inStyle.customEdge = palette.danger;
            inStyle.useCustomFocusColor = true;
            inStyle.customFocusColor = palette.danger;
        }
        inStyle.dpiScale = scale;
        CompositeGlassPanel(frameSurface, sharpBackdrop, blurredBackdrop, inputRect, inStyle, palette);

        // Caps Lock 大写锁定提醒徽标
        if (capsLockOn) {
            int off = (int)std::round(shakeOffsetX);
            RECT capsRect = R(400, 140, 38, 22);
            OffsetRect(&capsRect, off, 0);
            DrawSoftHighlightRect(frameSurface, capsRect, (float)S(6), palette.warning,
                                  isDark ? 0.28f : 0.18f);
            RECT iconR{capsRect.left + S(11), capsRect.top + S(3), capsRect.right - S(11),
                       capsRect.bottom - S(3)};
            DrawVectorIcon(frameSurface, VectorIconKind::CapsLock, iconR, palette.warning, 1.55f * scale);
        }

        // 右侧明文/密文切换眼睛按钮
        GlassButtonVisual eyeVis;
        eyeVis.kind = GlassButtonKind::IconOnly;
        eyeVis.radius = (float)S(9);
        eyeVis.hoverT = eyeHoverT;
        eyeVis.pressT = eyePressT;
        eyeVis.focusT = eyeFocusT;
        eyeVis.active = showPassword;
        eyeVis.cursorX = cx;
        eyeVis.cursorY = cy;
        eyeVis.cursorActive = cursorInside;
        eyeVis.dpiScale = scale;
        DrawGlassButton(frameSurface, sharpBackdrop, blurredBackdrop, ControlRect(EyeButton), L"", bodyFont,
                        eyeVis, palette, true,
                        showPassword ? VectorIconKind::EyeOpen : VectorIconKind::EyeClosed);

        // 分割线 + “本次会话不再询问其他压缩包” 开关行
        DrawOpticalDivider(frameSurface, mainCard.left + S(20), mainCard.right - S(20), S(184),
                           palette.glassDivider, 1.0f);
        RECT skipR = ControlRect(SkipRow);
        if (skipHoverT > 0.01f || skipPressT > 0.01f) {
            RECT hl = skipR;
            InflateRect(&hl, S(4), 0);
            ColorArgb hlCol = isDark ? ColorArgb::From(36, 255, 255, 255)
                                     : ColorArgb::From(92, 255, 255, 255);
            DrawSoftHighlightRect(frameSurface, hl, (float)S(10), hlCol,
                                  std::clamp(skipHoverT * 0.85f + skipPressT * 0.35f, 0.0f, 1.0f));
        }
        frameSurface.MakeOpaque();
        RECT skipTextR{skipR.left + S(4), skipR.top, skipR.right - S(62), skipR.bottom};
        DrawClearTypeText(frameSurface.dc(), L"本次会话不再询问其他压缩包", skipTextR, bodyFont,
                          palette.ink.ToColorRef());
        RECT toggleR{skipR.right - S(48), skipR.top + S(6), skipR.right - S(2), skipR.top + S(32)};
        DrawAppleToggle(frameSurface, toggleR, skipKnobT, skipPressT, skipHoverT, skipFocusT, false, palette,
                        scale);

        // 底部隐私提示 + 跳过/确定液态玻璃按钮
        frameSurface.MakeOpaque();
        DrawClearTypeText(frameSurface.dc(), L"仅本次解压使用，不写入密码库或日志", R(24, 282, 252, 24),
                          smallFont, palette.subtle.ToColorRef(),
                          DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);

        GlassButtonVisual cancelVis;
        cancelVis.kind = GlassButtonKind::Secondary;
        cancelVis.radius = (float)S(13);
        cancelVis.hoverT = cancelHoverT;
        cancelVis.pressT = cancelPressT;
        cancelVis.focusT = cancelFocusT;
        cancelVis.cursorX = cx;
        cancelVis.cursorY = cy;
        cancelVis.cursorActive = cursorInside;
        cancelVis.dpiScale = scale;
        DrawGlassButton(frameSurface, sharpBackdrop, blurredBackdrop, ControlRect(CancelButton), L"跳过",
                        bodyFont, cancelVis, palette);

        GlassButtonVisual okVis;
        okVis.kind = GlassButtonKind::Primary;
        okVis.radius = (float)S(13);
        okVis.hoverT = okHoverT;
        okVis.pressT = okPressT;
        okVis.focusT = okFocusT;
        okVis.cursorX = cx;
        okVis.cursorY = cy;
        okVis.cursorActive = cursorInside;
        okVis.dpiScale = scale;
        DrawGlassButton(frameSurface, sharpBackdrop, blurredBackdrop, ControlRect(OkButton), L"确定",
                        bodyFont, okVis, palette);

        // 明文切换眼睛按钮悬停迷你玻璃 Tooltip
        if (!hasTestAction && eyeTipAlpha > 0.01f) {
            DrawGlassTooltip(frameSurface, sharpBackdrop, blurredBackdrop, ControlRect(EyeButton),
                             showPassword ? L"隐藏密码" : L"显示密码", badgeFont, eyeTipAlpha, palette,
                             scale);
        }

        frameSurface.MakeOpaque();
    }
    int HitTest(int x, int y) const {
        POINT pt{x, y};
        for (int id : {EyeButton, SkipRow, CancelButton, OkButton}) {
            RECT rc = ControlRect(id);
            if (PtInRect(&rc, pt))
                return id;
        }
        RECT inRc = InputContainerRect();
        if (PtInRect(&inRc, pt))
            return PasswordEdit;
        return CtrlNone;
    }
    void ToggleShowPassword(bool restoreFocus = true) {
        showPassword = !showPassword;
        if (edit && IsWindow(edit)) {
            DWORD selStart = 0, selEnd = 0;
            SendMessageW(edit, EM_GETSEL, (WPARAM)&selStart, (LPARAM)&selEnd);
            SendMessageW(edit, EM_SETPASSWORDCHAR, showPassword ? 0 : (WPARAM)maskChar, 0);
            RedrawWindow(edit, nullptr, nullptr, RDW_INVALIDATE | RDW_UPDATENOW);
            if (restoreFocus) {
                SetFocus(edit);
                SendMessageW(edit, EM_SETSEL, selStart, selEnd);
                focusedId = PasswordEdit;
                lastFocusId = PasswordEdit;
            }
        }
        EnsureAnimTimer();
        if (window)
            InvalidateRect(window, nullptr, FALSE);
    }
    void ToggleSkipRemaining() {
        skipRemaining = !skipRemaining;
        EnsureAnimTimer();
        if (window)
            InvalidateRect(window, nullptr, FALSE);
    }
    void MoveFocus(int step) {
        const int order[] = {PasswordEdit, EyeButton, SkipRow, CancelButton, OkButton};
        constexpr int n = (int)std::size(order);
        int idx = 0;
        for (int i = 0; i < n; ++i) {
            if (order[i] == focusedId) {
                idx = i;
                break;
            }
        }
        idx = (idx + step + n) % n;
        focusedId = order[idx];
        lastFocusId = focusedId;
        keyboardFocusVisible = (focusedId != PasswordEdit);
        if (focusedId == PasswordEdit && edit) {
            SetFocus(edit);
        } else if (window) {
            SetFocus(window);
        }
        EnsureAnimTimer();
        if (window)
            InvalidateRect(window, nullptr, FALSE);
    }
    bool StepAnimations(float dt) {
        bool running = false;
        auto step = [&](float &val, float target, float lambda) {
            val = Damp(val, target, lambda, dt);
            if (val != target)
                running = true;
        };
        ULONGLONG nowTick = GetTickCount64();
        bool eyeTipCandidate = pressedId == CtrlNone && cursorInside && hotId == EyeButton;
        if (eyeTipCandidate) {
            if (!eyeHoverTiming) {
                eyeHoverTiming = true;
                eyeHoverStartTick = nowTick;
            }
            float tipTarget = (nowTick - eyeHoverStartTick) >= 320 ? 1.0f : 0.0f;
            eyeTipAlpha = Damp(eyeTipAlpha, tipTarget, 16.0f, dt);
            running = true;
        } else {
            eyeHoverTiming = false;
            eyeTipAlpha = Damp(eyeTipAlpha, 0.0f, 20.0f, dt);
            if (eyeTipAlpha <= 0.01f)
                eyeTipAlpha = 0.0f;
            else
                running = true;
        }

        step(eyeHoverT, hotId == EyeButton ? 1.0f : 0.0f, 15.0f);
        step(eyePressT, (pressedId == EyeButton && hotId == EyeButton) ? 1.0f : 0.0f, 24.0f);
        step(eyeFocusT, (keyboardFocusVisible && focusedId == EyeButton) ? 1.0f : 0.0f, 16.0f);

        step(skipHoverT, hotId == SkipRow ? 1.0f : 0.0f, 14.0f);
        step(skipPressT, (pressedId == SkipRow && hotId == SkipRow) ? 1.0f : 0.0f, 24.0f);
        step(skipFocusT, (keyboardFocusVisible && focusedId == SkipRow) ? 1.0f : 0.0f, 16.0f);
        step(skipKnobT, skipRemaining ? 1.0f : 0.0f, 16.0f);

        step(cancelHoverT, hotId == CancelButton ? 1.0f : 0.0f, 15.0f);
        step(cancelPressT, (pressedId == CancelButton && hotId == CancelButton) ? 1.0f : 0.0f, 24.0f);
        step(cancelFocusT, (keyboardFocusVisible && focusedId == CancelButton) ? 1.0f : 0.0f, 16.0f);

        step(okHoverT, hotId == OkButton ? 1.0f : 0.0f, 15.0f);
        step(okPressT, (pressedId == OkButton && hotId == OkButton) ? 1.0f : 0.0f, 24.0f);
        step(okFocusT, (keyboardFocusVisible && focusedId == OkButton) ? 1.0f : 0.0f, 16.0f);

        step(editFocusT, editFocused ? 1.0f : 0.0f, 16.0f);

        if (shaking) {
            float elapsed = (float)(GetTickCount64() - shakeStartTick) / 1000.0f;
            if (elapsed >= 0.36f) {
                shaking = false;
                shakeOffsetX = 0.0f;
            } else {
                float decay = std::exp(-elapsed * 8.5f);
                shakeOffsetX = std::sin(elapsed * 46.0f) * 8.0f * DpiScale() * decay;
                running = true;
            }
            LayoutControls();
        }
        return running;
    }
    void Submit() {
        int length = GetWindowTextLengthW(edit);
        if (length <= 0) {
            emptyWarning = true;
            TriggerShake();
            InvalidateRect(window, nullptr, FALSE);
            SetFocus(edit);
            return;
        }
        std::wstring value((size_t)length + 1, L'\0');
        int copied = GetWindowTextW(edit, value.data(), length + 1);
        value.resize(copied > 0 ? (size_t)copied : 0);
        if (value.empty()) {
            emptyWarning = true;
            TriggerShake();
            InvalidateRect(window, nullptr, FALSE);
            SetFocus(edit);
            return;
        }
        done = true;
        response.action = PromptAction::Submitted;
        response.password = std::move(value);
        response.skipRemaining = skipRemaining;
        ClearEditControl(edit);
        // 在销毁模态窗口之前先恢复宿主窗口启用态，防止 Z-Order 掉到其他应用后方。
        if (ownerGuard)
            ownerGuard->RestoreNow();
        DestroyWindow(window);
    }
    void Cancel() {
        done = true;
        response.Clear();
        response.action = PromptAction::Canceled;
        response.skipRemaining = skipRemaining;
        ClearEditControl(edit);
        if (ownerGuard)
            ownerGuard->RestoreNow();
        DestroyWindow(window);
    }
};

LRESULT CALLBACK PasswordEditProc(HWND edit, UINT msg, WPARAM w, LPARAM l) {
    HWND parent = GetParent(edit);
    auto *state = parent ? (PromptDialogState *)GetWindowLongPtrW(parent, GWLP_USERDATA) : nullptr;
    WNDPROC prev = state ? state->prevEditProc : nullptr;
    if (msg == WM_KEYDOWN) {
        if ((w == 'A' || w == 'a') && GetKeyState(VK_CONTROL) < 0) {
            SendMessageW(edit, EM_SETSEL, 0, -1);
            return 0;
        }
        if (w == VK_CAPITAL && state) {
            bool oldCaps = state->capsLockOn;
            LRESULT res = prev ? CallWindowProcW(prev, edit, msg, w, l) : DefWindowProcW(edit, msg, w, l);
            state->UpdateCapsState();
            if (state->capsLockOn != oldCaps) {
                state->LayoutControls();
                InvalidateRect(parent, nullptr, FALSE);
            }
            return res;
        }
    } else if (msg == WM_KEYUP && w == VK_CAPITAL && state) {
        bool oldCaps = state->capsLockOn;
        state->UpdateCapsState();
        if (state->capsLockOn != oldCaps) {
            state->LayoutControls();
            InvalidateRect(parent, nullptr, FALSE);
        }
    } else if (msg == WM_SETFOCUS && state) {
        state->editFocused = true;
        state->focusedId = PasswordEdit;
        state->lastFocusId = PasswordEdit;
        state->UpdateCapsState();
        state->LayoutControls();
        state->EnsureAnimTimer();
        InvalidateRect(parent, nullptr, FALSE);
    } else if (msg == WM_KILLFOCUS && state) {
        state->editFocused = false;
        state->EnsureAnimTimer();
        InvalidateRect(parent, nullptr, FALSE);
    }
    return prev ? CallWindowProcW(prev, edit, msg, w, l) : DefWindowProcW(edit, msg, w, l);
}

LRESULT CALLBACK PromptWindowProc(HWND hwnd, UINT msg, WPARAM w, LPARAM l) {
    auto *state = (PromptDialogState *)GetWindowLongPtrW(hwnd, GWLP_USERDATA);
    if (msg == WM_NCCREATE) {
        auto *cs = (CREATESTRUCTW *)l;
        state = (PromptDialogState *)cs->lpCreateParams;
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, (LONG_PTR)state);
        state->window = hwnd;
        return TRUE;
    }
    if (!state)
        return DefWindowProcW(hwnd, msg, w, l);
    switch (msg) {
    case WM_CREATE: {
        auto inst = CurrentModule();
        HMODULE user32 = GetModuleHandleW(L"user32.dll");
        using GetDpiFn = UINT(WINAPI *)(HWND);
        auto getDpi = user32 ? (GetDpiFn)GetProcAddress(user32, "GetDpiForWindow") : nullptr;
        UINT winDpi = getDpi ? getDpi(hwnd) : 0;
        if (winDpi >= 72)
            state->dpi = winDpi;
        state->themeMode = ParseThemeMode(LoadSettings().theme);
        state->ApplyTheme(true);
        state->UpdateCapsState();
        // 移除原生 WS_EX_CLIENTEDGE，与液态玻璃输入槽无缝融合。
        state->edit = CreateWindowExW(0, L"EDIT", L"",
                                      WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL | ES_PASSWORD, 0, 0,
                                      1, 1, hwnd, (HMENU)(INT_PTR)PasswordEdit, inst, nullptr);
        if (state->edit) {
            LRESULT ch = SendMessageW(state->edit, EM_GETPASSWORDCHAR, 0, 0);
            if (ch != 0)
                state->maskChar = (wchar_t)ch;
            state->prevEditProc =
                (WNDPROC)SetWindowLongPtrW(state->edit, GWLP_WNDPROC, (LONG_PTR)PasswordEditProc);
        }
        state->BuildFonts();
        state->LayoutControls();
        if (state->edit) {
            SetFocus(state->edit);
            state->editFocused = true;
            state->focusedId = PasswordEdit;
            state->lastFocusId = PasswordEdit;
        }
        if (state->hasTestAction)
            SetTimer(hwnd, TestTimerId, 30, nullptr);
        return 0;
    }
    case WM_SIZE:
        state->bgDirty = true;
        state->LayoutControls();
        return 0;
    case WM_SETTINGCHANGE:
        if (state->themeMode == ThemeMode::Auto) {
            bool newDark = ResolveDarkTheme(state->themeMode);
            if (newDark != state->isDark) {
                state->ApplyTheme(true);
                InvalidateRect(hwnd, nullptr, TRUE);
            }
        }
        return 0;
    case WM_ACTIVATE:
        if (LOWORD(w) == WA_INACTIVE) {
            if (state->editFocused)
                state->lastFocusId = PasswordEdit;
            else if (state->focusedId != CtrlNone)
                state->lastFocusId = state->focusedId;
            state->hotId = CtrlNone;
            state->pressedId = CtrlNone;
            state->cursorInside = false;
            state->eyeHoverTiming = false;
            state->eyeTipAlpha = 0.0f;
            state->pendingMouseRepaint = false;
            if (GetCapture() == hwnd)
                ReleaseCapture();
        } else if ((LOWORD(w) == WA_ACTIVE || LOWORD(w) == WA_CLICKACTIVE) && !state->done) {
            state->UpdateCapsState();
            state->LayoutControls();
            if (LOWORD(w) == WA_ACTIVE && state->lastFocusId == PasswordEdit && state->edit &&
                IsWindow(state->edit))
                SetFocus(state->edit);
            InvalidateRect(hwnd, nullptr, FALSE);
        }
        return 0;
    case WM_KEYDOWN:
    case WM_KEYUP:
        if (w == VK_CAPITAL) {
            bool oldCaps = state->capsLockOn;
            LRESULT res = DefWindowProcW(hwnd, msg, w, l);
            state->UpdateCapsState();
            if (state->capsLockOn != oldCaps) {
                state->LayoutControls();
                InvalidateRect(hwnd, nullptr, FALSE);
            }
            return res;
        }
        break;
    case WM_PAINT: {
        PAINTSTRUCT ps;
        HDC dc = BeginPaint(hwnd, &ps);
        RECT client{};
        GetClientRect(hwnd, &client);
        int wPx = client.right - client.left;
        int hPx = client.bottom - client.top;
        if (wPx > 0 && hPx > 0) {
            state->Paint(dc, wPx, hPx);
            if (state->frameSurface.valid())
                BitBlt(dc, 0, 0, wPx, hPx, state->frameSurface.dc(), 0, 0, SRCCOPY);
        }
        EndPaint(hwnd, &ps);
        return 0;
    }
    case WM_ERASEBKGND:
        return 1;
    case WM_CTLCOLOREDIT: {
        HDC hdc = (HDC)w;
        SetTextColor(hdc, state->palette.ink.ToColorRef());
        SetBkColor(hdc, state->palette.inputCenterBg.ToColorRef());
        return (LRESULT)(state->editBgBrush ? state->editBgBrush : GetStockObject(WHITE_BRUSH));
    }
    case WM_MOUSEMOVE: {
        int x = (short)LOWORD(l);
        int y = (short)HIWORD(l);
        state->cursorClient = {x, y};
        state->cursorInside = true;
        if (!state->trackingMouse) {
            TRACKMOUSEEVENT tme{sizeof(tme), TME_LEAVE, hwnd, 0};
            TrackMouseEvent(&tme);
            state->trackingMouse = true;
        }
        int prevHot = state->hotId;
        int hit = state->HitTest(x, y);
        state->hotId = state->pressedId != CtrlNone ? (hit == state->pressedId ? hit : CtrlNone) : hit;
        state->EnsureAnimTimer();
        ULONGLONG now = GetTickCount64();
        if (state->hotId != prevHot || now - state->lastMousePaintTick >= 16) {
            state->lastMousePaintTick = now;
            state->pendingMouseRepaint = false;
            InvalidateRect(hwnd, nullptr, FALSE);
        } else {
            state->pendingMouseRepaint = true;
        }
        return 0;
    }
    case WM_MOUSELEAVE:
        state->trackingMouse = false;
        state->cursorInside = false;
        state->cursorClient = {-10000, -10000};
        if (state->pressedId == CtrlNone)
            state->hotId = CtrlNone;
        state->pendingMouseRepaint = false;
        state->EnsureAnimTimer();
        InvalidateRect(hwnd, nullptr, FALSE);
        return 0;
    case WM_LBUTTONDOWN: {
        int x = (short)LOWORD(l);
        int y = (short)HIWORD(l);
        state->cursorClient = {x, y};
        state->cursorInside = true;
        int hit = state->HitTest(x, y);
        state->keyboardFocusVisible = false;
        if (hit == PasswordEdit) {
            if (state->edit)
                SetFocus(state->edit);
            return 0;
        }
        // 鼠标点击非输入控件时清除旧焦点，避免随后按 Space 误触发旧焦点按钮。
        state->focusedId = CtrlNone;
        if (hit != CtrlNone) {
            state->pressedId = hit;
            state->hotId = hit;
            SetCapture(hwnd);
            state->EnsureAnimTimer();
            InvalidateRect(hwnd, nullptr, FALSE);
        } else {
            InvalidateRect(hwnd, nullptr, FALSE);
        }
        return 0;
    }
    case WM_LBUTTONUP: {
        int x = (short)LOWORD(l);
        int y = (short)HIWORD(l);
        state->cursorClient = {x, y};
        int hit = state->HitTest(x, y);
        int trigger = CtrlNone;
        if (state->pressedId != CtrlNone && hit == state->pressedId)
            trigger = state->pressedId;
        state->pressedId = CtrlNone;
        state->hotId = hit;
        if (GetCapture() == hwnd)
            ReleaseCapture();
        state->EnsureAnimTimer();
        InvalidateRect(hwnd, nullptr, FALSE);
        if (trigger == EyeButton)
            state->ToggleShowPassword(true);
        else if (trigger == SkipRow)
            state->ToggleSkipRemaining();
        else if (trigger == CancelButton)
            state->Cancel();
        else if (trigger == OkButton)
            state->Submit();
        return 0;
    }
    case WM_CAPTURECHANGED:
    case WM_CANCELMODE:
        state->pressedId = CtrlNone;
        if (msg == WM_CANCELMODE)
            state->hotId = CtrlNone;
        state->EnsureAnimTimer();
        InvalidateRect(hwnd, nullptr, FALSE);
        return 0;
    case WM_SETCURSOR:
        if (LOWORD(l) == HTCLIENT) {
            POINT pt{};
            GetCursorPos(&pt);
            ScreenToClient(hwnd, &pt);
            int hit = state->HitTest(pt.x, pt.y);
            if (hit == PasswordEdit)
                SetCursor(LoadCursorW(nullptr, IDC_IBEAM));
            else if (hit != CtrlNone)
                SetCursor(LoadCursorW(nullptr, IDC_HAND));
            else
                SetCursor(LoadCursorW(nullptr, IDC_ARROW));
            return TRUE;
        }
        break;
    case WM_DPICHANGED: {
        state->dpi = HIWORD(w);
        state->bgDirty = true;
        state->BuildFonts();
        auto *r = (RECT *)l;
        RECT fitted = *r;
        MONITORINFO monitor{sizeof(MONITORINFO)};
        if (GetMonitorInfoW(MonitorFromRect(r, MONITOR_DEFAULTTONEAREST), &monitor))
            fitted = FitWindow(*r, monitor.rcWork);
        SetWindowPos(hwnd, nullptr, fitted.left, fitted.top, fitted.right - fitted.left,
                     fitted.bottom - fitted.top, SWP_NOZORDER | SWP_NOACTIVATE);
        state->LayoutControls();
        InvalidateRect(hwnd, nullptr, TRUE);
        return 0;
    }
    case WM_TIMER:
        if (w == AnimTimerId) {
            ULONGLONG now = GetTickCount64();
            float dt = std::clamp((float)(now - state->lastAnimTick) / 1000.0f, 0.001f, 0.05f);
            state->lastAnimTick = now;
            bool keep = state->StepAnimations(dt);
            if (state->pendingMouseRepaint) {
                state->pendingMouseRepaint = false;
                state->lastMousePaintTick = now;
            }
            InvalidateRect(hwnd, nullptr, FALSE);
            if (!keep) {
                KillTimer(hwnd, AnimTimerId);
                state->animTimerActive = false;
            }
            return 0;
        }
        if (w == TestTimerId && state->hasTestAction) {
            KillTimer(hwnd, TestTimerId);
            static constexpr wchar_t submitSkipPrefix[] = L"#SUBMIT_SKIP_ALL:";
            static constexpr size_t submitSkipLen = 17;
            if (state->testAction == L"#SKIP_ALL") {
                state->skipRemaining = true;
                state->Cancel();
            } else if (state->testAction == L"#SKIP") {
                state->Cancel();
            } else if (state->testAction.compare(0, submitSkipLen, submitSkipPrefix) == 0) {
                auto pw = state->testAction.substr(submitSkipLen);
                SetWindowTextW(state->edit, pw.c_str());
                ZeroString(pw);
                state->skipRemaining = true;
                if (!state->showPassword)
                    state->ToggleShowPassword(false);
                state->Submit();
            } else {
                SetWindowTextW(state->edit, state->testAction.c_str());
                if (!state->showPassword)
                    state->ToggleShowPassword(false);
                state->Submit();
            }
            return 0;
        }
        break;
    case WM_COMMAND:
        if (state->done)
            return 0;
        if (HIWORD(w) == EN_CHANGE && LOWORD(w) == PasswordEdit && state->emptyWarning) {
            state->emptyWarning = false;
            InvalidateRect(hwnd, nullptr, FALSE);
            return 0;
        }
        if (HIWORD(w) == BN_CLICKED) {
            if (LOWORD(w) == IDOK) {
                state->Submit();
                return 0;
            }
            if (LOWORD(w) == IDCANCEL) {
                state->Cancel();
                return 0;
            }
        }
        break;
    case WM_CLOSE:
        state->Cancel();
        return 0;
    case WM_DESTROY:
        KillTimer(hwnd, TestTimerId);
        if (state->animTimerActive) {
            KillTimer(hwnd, AnimTimerId);
            state->animTimerActive = false;
        }
        if (state->edit && state->prevEditProc) {
            SetWindowLongPtrW(state->edit, GWLP_WNDPROC, (LONG_PTR)state->prevEditProc);
            state->prevEditProc = nullptr;
        }
        ClearEditControl(state->edit);
        if (!state->done) {
            state->response.Clear();
            state->response.action = PromptAction::Canceled;
            state->done = true;
        }
        state->frameSurface.Release();
        state->sharpBackdrop.Release();
        state->blurredBackdrop.Release();
        for (HFONT *f : {&state->headingFont, &state->bodyFont, &state->smallFont, &state->badgeFont}) {
            if (*f) {
                DeleteObject(*f);
                *f = nullptr;
            }
        }
        if (state->editBgBrush) {
            DeleteObject(state->editBgBrush);
            state->editBgBrush = nullptr;
        }
        return 0;
    }
    return DefWindowProcW(hwnd, msg, w, l);
}

bool RunDialog(PromptDialogState &state) {
    DpiScope dpiScope;
    GdiplusSession gdiplus;
    HINSTANCE instance = CurrentModule();
    static constexpr wchar_t ClassName[] = L"BandizipAutoPassword.Prompt";
    WNDCLASSW cls{};
    cls.lpfnWndProc = PromptWindowProc;
    cls.hInstance = instance;
    cls.lpszClassName = ClassName;
    cls.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    HICON icon = (HICON)LoadImageW(instance, MAKEINTRESOURCEW(101), IMAGE_ICON, 0, 0,
                                   LR_DEFAULTSIZE | LR_SHARED);
    cls.hIcon = icon ? icon : LoadIconW(nullptr, IDI_APPLICATION);
    RegisterClassW(&cls);

    ProcessWindowSearch host;
    HWND fg = GetForegroundWindow();
    if (fg && IsWindowVisible(fg) && !IsIconic(fg)) {
        DWORD fgPid = 0;
        DWORD fgTid = GetWindowThreadProcessId(fg, &fgPid);
        RECT r{};
        LONG_PTR exStyle = GetWindowLongPtrW(fg, GWL_EXSTYLE);
        if (fgPid == host.pid && !(exStyle & WS_EX_TOOLWINDOW) && GetWindowRect(fg, &r) &&
            r.right - r.left >= 120 && r.bottom - r.top >= 80) {
            host.hwnd = fg;
            host.threadId = fgTid;
            host.rect = r;
            host.found = true;
            host.preferred = true;
        }
    }
    if (!host.preferred)
        EnumWindows(FindHostWindow, (LPARAM)&host);
    POINT cursor{};
    GetCursorPos(&cursor);
    HMONITOR monitor =
        host.found ? MonitorFromRect(&host.rect, MONITOR_DEFAULTTONEAREST)
                   : MonitorFromPoint(cursor, MONITOR_DEFAULTTONEAREST);
    MONITORINFO mi{sizeof(MONITORINFO)};
    if (!GetMonitorInfoW(monitor, &mi)) {
        if (!SystemParametersInfoW(SPI_GETWORKAREA, 0, &mi.rcWork, 0))
            mi.rcWork = {0, 0, GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN)};
    }

    HWND sameThreadOwner = (host.found && host.threadId == GetCurrentThreadId()) ? host.hwnd : nullptr;
    DWORD exStyle = WS_EX_DLGMODALFRAME;
    if (!sameThreadOwner && !state.hasTestAction)
        exStyle |= WS_EX_TOPMOST;

    HMODULE user32 = GetModuleHandleW(L"user32.dll");
    UINT dpi = MonitorDpi(monitor);
    state.dpi = dpi;
    RECT desired{0, 0, MulDiv(LogicalWidth, dpi, 96), MulDiv(LogicalHeight, dpi, 96)};
    DWORD style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_CLIPCHILDREN;
    using AdjustExFn = BOOL(WINAPI *)(LPRECT, DWORD, BOOL, DWORD, UINT);
    auto adjustEx = user32 ? (AdjustExFn)GetProcAddress(user32, "AdjustWindowRectExForDpi") : nullptr;
    if (adjustEx)
        adjustEx(&desired, style, FALSE, exStyle, dpi);
    else
        AdjustWindowRectEx(&desired, style, FALSE, exStyle);

    int width = desired.right - desired.left;
    int height = desired.bottom - desired.top;
    int cx = host.found ? (host.rect.left + host.rect.right) / 2
                        : (mi.rcWork.left + mi.rcWork.right) / 2;
    int cy = host.found ? (host.rect.top + host.rect.bottom) / 2
                        : (mi.rcWork.top + mi.rcWork.bottom) / 2;
    RECT placed{cx - width / 2, cy - height / 2, cx - width / 2 + width, cy - height / 2 + height};
    placed = FitWindow(placed, mi.rcWork);

    OwnerDisableScope ownerGuard(sameThreadOwner);
    state.ownerGuard = &ownerGuard;

    HWND window = CreateWindowExW(exStyle, ClassName, L"Bandizip 自动密码 — 输入解压密码", style,
                                  placed.left, placed.top, placed.right - placed.left,
                                  placed.bottom - placed.top, sameThreadOwner, nullptr, instance, &state);
    if (!window) {
        state.ownerGuard = nullptr;
        return false;
    }

    if (state.dpi != dpi && adjustEx) {
        RECT actual{0, 0, MulDiv(LogicalWidth, state.dpi, 96), MulDiv(LogicalHeight, state.dpi, 96)};
        adjustEx(&actual, style, FALSE, exStyle, state.dpi);
        int aw = actual.right - actual.left;
        int ah = actual.bottom - actual.top;
        RECT adjusted{cx - aw / 2, cy - ah / 2, cx - aw / 2 + aw, cy - ah / 2 + ah};
        adjusted = FitWindow(adjusted, mi.rcWork);
        SetWindowPos(window, nullptr, adjusted.left, adjusted.top, adjusted.right - adjusted.left,
                     adjusted.bottom - adjusted.top, SWP_NOZORDER | SWP_NOACTIVATE);
        state.LayoutControls();
        InvalidateRect(window, nullptr, TRUE);
    }

    ShowWindow(window, state.hasTestAction ? SW_SHOWNOACTIVATE : SW_SHOWNORMAL);
    UpdateWindow(window);
    if (!state.hasTestAction) {
        if (!SetForegroundWindow(window)) {
            FLASHWINFO flash{sizeof(flash), window, FLASHW_ALL | FLASHW_TIMERNOFG, 3, 0};
            FlashWindowEx(&flash);
        }
        if (state.edit && IsWindow(state.edit)) {
            SetFocus(state.edit);
            state.editFocused = true;
            state.focusedId = PasswordEdit;
            state.lastFocusId = PasswordEdit;
        }
    }

    MSG msg;
    while (!state.done) {
        BOOL gm = GetMessageW(&msg, nullptr, 0, 0);
        if (gm == 0) {
            ownerGuard.RestoreNow();
            if (IsWindow(window))
                DestroyWindow(window);
            PostQuitMessage((int)msg.wParam);
            break;
        }
        if (gm < 0)
            break;
        if ((msg.hwnd == window || IsChild(window, msg.hwnd)) && msg.message == WM_KEYDOWN) {
            if (msg.wParam == VK_TAB) {
                bool shift = GetKeyState(VK_SHIFT) < 0;
                state.MoveFocus(shift ? -1 : 1);
                continue;
            }
            if (msg.wParam == VK_SPACE && state.focusedId == SkipRow) {
                state.ToggleSkipRemaining();
                continue;
            }
            if (msg.wParam == VK_SPACE && state.focusedId == EyeButton) {
                state.ToggleShowPassword(false);
                continue;
            }
            if (msg.wParam == VK_SPACE && state.focusedId == CancelButton) {
                state.Cancel();
                continue;
            }
            if (msg.wParam == VK_SPACE && state.focusedId == OkButton) {
                state.Submit();
                continue;
            }
            if (msg.wParam == VK_RETURN) {
                // IME 组词期间绝不误提交密码。
                if (IsImeComposing(state.edit)) {
                    TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                    continue;
                }
                if (state.focusedId == EyeButton) {
                    state.ToggleShowPassword(false);
                    continue;
                }
                if (state.focusedId == SkipRow) {
                    state.ToggleSkipRemaining();
                    continue;
                }
                if (state.focusedId == CancelButton) {
                    state.Cancel();
                    continue;
                }
                state.Submit();
                continue;
            }
            if (msg.wParam == VK_ESCAPE) {
                if (IsImeComposing(state.edit)) {
                    TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                    continue;
                }
                state.Cancel();
                continue;
            }
        }
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    ownerGuard.RestoreNow();
    if (IsWindow(window))
        DestroyWindow(window);
    state.ownerGuard = nullptr;
    return true;
}
} // namespace

bool CanPromptForPassword(bool promptSettingEnabled) {
    if (!promptSettingEnabled)
        return false;
    if (HasEnv(L"BZAP_NO_UI"))
        return false;
    if (!IsInteractiveDesktop())
        return false;
    if (HasUnattendedSwitch())
        return false;
    return true;
}

PromptResponse PromptForPassword(const PromptRequest &request) {
    PromptResponse response;
    std::lock_guard<std::mutex> guard(promptMutex);

    std::wstring script;
    if (HasEnv(L"BZAP_TEST_MANUAL_PASSWORDS", &script)) {
        auto tokens = SplitTokens(script);
        ZeroString(script);
        size_t index = testSequenceIndex.fetch_add(1);
        std::wstring token = index < tokens.size() ? std::move(tokens[index]) : L"#SKIP";
        for (auto &t : tokens)
            ZeroString(t);
        if (!HasEnv(L"BZAP_TEST_PROMPT_UI")) {
            static constexpr wchar_t submitSkipPrefix[] = L"#SUBMIT_SKIP_ALL:";
            static constexpr size_t submitSkipLen = 17;
            if (token == L"#SKIP_ALL") {
                response.action = PromptAction::Canceled;
                response.skipRemaining = true;
            } else if (token == L"#SKIP" || token.empty()) {
                response.action = PromptAction::Canceled;
            } else if (token.compare(0, submitSkipLen, submitSkipPrefix) == 0) {
                response.action = PromptAction::Submitted;
                response.password = token.substr(submitSkipLen);
                response.skipRemaining = true;
            } else {
                response.action = PromptAction::Submitted;
                response.password = std::move(token);
            }
            ZeroString(token);
            Trace(response.action == PromptAction::Submitted ? L"MANUAL_PROMPT_SUBMITTED"
                                                             : L"MANUAL_PROMPT_CANCELED");
            return response;
        }
        PromptDialogState state{request, response};
        state.hasTestAction = true;
        state.testAction = std::move(token);
        ZeroString(token);
        Trace(L"MANUAL_PROMPT_OPEN");
        if (!RunDialog(state)) {
            response.action = PromptAction::Unavailable;
            ZeroString(state.testAction);
            Trace(L"MANUAL_PROMPT_UNAVAILABLE");
            return response;
        }
        ZeroString(state.testAction);
        Trace(response.action == PromptAction::Submitted ? L"MANUAL_PROMPT_SUBMITTED"
                                                         : L"MANUAL_PROMPT_CANCELED");
        return response;
    }

    PromptDialogState state{request, response};
    Trace(L"MANUAL_PROMPT_OPEN");
    if (!RunDialog(state)) {
        response.action = PromptAction::Unavailable;
        Trace(L"MANUAL_PROMPT_UNAVAILABLE");
        return response;
    }
    Trace(response.action == PromptAction::Submitted ? L"MANUAL_PROMPT_SUBMITTED"
                                                     : L"MANUAL_PROMPT_CANCELED");
    return response;
}

void ResetPasswordPromptTestState() {
    testSequenceIndex.store(0);
}
} // namespace bzap
