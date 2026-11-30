#include "password_dialog.hpp"
#include "common.hpp"
#include "viewport.hpp"
#include <algorithm>
#include <atomic>
#include <mutex>
#include <shellapi.h>
#include <vector>

namespace bzap {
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
constexpr COLORREF Background = RGB(244, 246, 250), Ink = RGB(25, 34, 52), Muted = RGB(100, 111, 132),
                   ErrorInk = RGB(194, 48, 48), Accent = RGB(79, 70, 229);
constexpr int LogicalWidth = 480, LogicalHeight = 304;

enum DialogControlId {
    PasswordEdit = 201,
    ShowPasswordCheck = 202,
    SkipRemainingCheck = 203
};

std::mutex promptMutex;
std::atomic<size_t> testSequenceIndex{0};

bool HasEnv(const wchar_t *name, std::wstring *value = nullptr) {
    wchar_t buffer[32768];
    DWORD n = GetEnvironmentVariableW(name, buffer, 32768);
    if (!n || n >= 32768)
        return false;
    if (value)
        value->assign(buffer, n);
    return true;
}

bool HasUnattendedSwitch() {
    int argc = 0;
    auto argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    if (!argv)
        return false;
    bool unattended = false;
    for (int i = 1; i < argc; ++i) {
        if (_wcsicmp(argv[i], L"-y") == 0 || _wcsicmp(argv[i], L"-yyyy") == 0 ||
            _wcsicmp(argv[i], L"/y") == 0) {
            unattended = true;
            break;
        }
    }
    LocalFree(argv);
    return unattended;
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

struct ProcessWindowSearch {
    DWORD pid = GetCurrentProcessId();
    RECT rect{};
    bool found = false;
};

BOOL CALLBACK FindHostWindow(HWND hwnd, LPARAM param) {
    auto *search = (ProcessWindowSearch *)param;
    DWORD windowPid = 0;
    GetWindowThreadProcessId(hwnd, &windowPid);
    if (windowPid != search->pid || !IsWindowVisible(hwnd) || IsIconic(hwnd))
        return TRUE;
    RECT r{};
    if (GetWindowRect(hwnd, &r) && r.right - r.left >= 120 && r.bottom - r.top >= 80) {
        search->rect = r;
        search->found = true;
        return FALSE;
    }
    return TRUE;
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

struct PromptDialogState {
    const PromptRequest &request;
    PromptResponse &response;
    HWND window = nullptr;
    HWND edit = nullptr;
    HWND showCheck = nullptr;
    HWND skipCheck = nullptr;
    HWND okButton = nullptr;
    HWND cancelButton = nullptr;
    HFONT bodyFont = nullptr, smallFont = nullptr, headingFont = nullptr;
    HBRUSH whiteBrush = nullptr, bgBrush = nullptr;
    UINT dpi = 96;
    bool emptyWarning = false;
    bool hasTestAction = false;
    std::wstring testAction;
    bool done = false;

    int S(int n) const {
        return MulDiv(n, dpi, 96);
    }
    RECT R(int x, int y, int w, int h) const {
        return {S(x), S(y), S(x + w), S(y + h)};
    }
    void BuildFonts() {
        auto make = [&](int size, int weight) {
            return CreateFontW(-S(size), 0, 0, 0, weight, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                               OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH,
                               L"Microsoft YaHei UI");
        };
        HFONT newBody = make(15, FW_NORMAL);
        HFONT newSmall = make(12, FW_NORMAL);
        HFONT newHeading = make(18, FW_SEMIBOLD);
        if (edit)
            SendMessageW(edit, WM_SETFONT, (WPARAM)newBody, TRUE);
        for (HWND c : {showCheck, skipCheck, okButton, cancelButton})
            if (c)
                SendMessageW(c, WM_SETFONT, (WPARAM)newBody, TRUE);
        for (HFONT f : {bodyFont, smallFont, headingFont})
            if (f)
                DeleteObject(f);
        bodyFont = newBody;
        smallFont = newSmall;
        headingFont = newHeading;
    }
    void LayoutControls() {
        const struct {
            HWND control;
            int x, y, w, h;
        } items[] = {
            {edit, 40, 114, 400, 32},         {showCheck, 40, 158, 130, 26},
            {skipCheck, 184, 158, 256, 26},   {cancelButton, 236, 232, 96, 40},
            {okButton, 348, 232, 108, 40},
        };
        for (const auto &item : items) {
            if (item.control)
                MoveWindow(item.control, S(item.x), S(item.y), S(item.w), S(item.h), TRUE);
        }
    }
    void DrawTextLine(HDC dc, const std::wstring &text, RECT r, HFONT font, COLORREF color,
                      UINT flags = DT_LEFT | DT_VCENTER | DT_SINGLELINE) const {
        SelectObject(dc, font);
        SetTextColor(dc, color);
        SetBkMode(dc, TRANSPARENT);
        DrawTextW(dc, text.c_str(), -1, &r, flags);
    }
    void DrawCard(HDC dc, RECT r, COLORREF fill) const {
        auto brush = CreateSolidBrush(fill);
        auto oldBrush = SelectObject(dc, brush);
        auto oldPen = SelectObject(dc, GetStockObject(NULL_PEN));
        RoundRect(dc, r.left, r.top, r.right, r.bottom, S(16), S(16));
        SelectObject(dc, oldBrush);
        SelectObject(dc, oldPen);
        DeleteObject(brush);
    }
    void Paint(HDC dc) const {
        RECT client{};
        GetClientRect(window, &client);
        FillRect(dc, &client, bgBrush);
        DrawCard(dc, R(20, 16, 440, 200), RGB(255, 255, 255));
        auto name = BaseName(request.archivePath);
        if (name.empty())
            name = request.archivePath.empty() ? L"加密压缩包" : request.archivePath;
        DrawTextLine(dc, name, R(40, 32, 400, 28), headingFont, Ink,
                     DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
        std::wstring status;
        COLORREF statusColor = Muted;
        if (emptyWarning) {
            status = L"密码不能为空，请输入密码或点击“跳过”。";
            statusColor = ErrorInk;
        } else if (request.retryAfterFailure && request.crcAmbiguous) {
            status = L"密码校验未通过（密码错误或文件损坏），请重试或跳过：";
            statusColor = ErrorInk;
        } else if (request.retryAfterFailure) {
            status = L"刚才输入的密码不正确，请重新输入：";
            statusColor = ErrorInk;
        } else {
            status = L"已自动尝试 " + std::to_wstring(request.triedCount) + L" 个已保存密码均未匹配，请输入密码：";
        }
        DrawTextLine(dc, status, R(40, 68, 400, 36), smallFont, statusColor,
                     DT_LEFT | DT_WORDBREAK | DT_NOPREFIX);
        DrawTextLine(dc, L"仅本次解压使用，不写入密码库或日志", R(24, 240, 204, 24), smallFont, Muted);
    }
    void Submit() {
        int length = GetWindowTextLengthW(edit);
        if (length <= 0) {
            emptyWarning = true;
            InvalidateRect(window, nullptr, FALSE);
            SetFocus(edit);
            return;
        }
        std::wstring value((size_t)length + 1, L'\0');
        int copied = GetWindowTextW(edit, value.data(), length + 1);
        value.resize(copied > 0 ? (size_t)copied : 0);
        if (value.empty()) {
            emptyWarning = true;
            InvalidateRect(window, nullptr, FALSE);
            SetFocus(edit);
            return;
        }
        response.action = PromptAction::Submitted;
        response.password = std::move(value);
        response.skipRemaining = SendMessageW(skipCheck, BM_GETCHECK, 0, 0) == BST_CHECKED;
        SetWindowTextW(edit, L"");
        done = true;
        DestroyWindow(window);
    }
    void Cancel() {
        response.Clear();
        response.action = PromptAction::Canceled;
        response.skipRemaining = SendMessageW(skipCheck, BM_GETCHECK, 0, 0) == BST_CHECKED;
        SetWindowTextW(edit, L"");
        done = true;
        DestroyWindow(window);
    }
};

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
        state->dpi = getDpi ? getDpi(hwnd) : 96;
        state->whiteBrush = CreateSolidBrush(RGB(255, 255, 255));
        state->bgBrush = CreateSolidBrush(Background);
        state->BuildFonts();
        state->edit = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"",
                                      WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL | ES_PASSWORD, 0, 0,
                                      1, 1, hwnd, (HMENU)(INT_PTR)PasswordEdit, inst, nullptr);
        state->showCheck = CreateWindowExW(0, L"BUTTON", L"显示密码",
                                           WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTOCHECKBOX, 0, 0, 1, 1,
                                           hwnd, (HMENU)(INT_PTR)ShowPasswordCheck, inst, nullptr);
        state->skipCheck = CreateWindowExW(0, L"BUTTON", L"本次批量不再询问其他压缩包",
                                           WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTOCHECKBOX, 0, 0, 1, 1,
                                           hwnd, (HMENU)(INT_PTR)SkipRemainingCheck, inst, nullptr);
        state->cancelButton = CreateWindowExW(0, L"BUTTON", L"跳过",
                                              WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW, 0, 0, 1, 1,
                                              hwnd, (HMENU)(INT_PTR)IDCANCEL, inst, nullptr);
        state->okButton = CreateWindowExW(0, L"BUTTON", L"确定",
                                          WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW, 0, 0, 1, 1,
                                          hwnd, (HMENU)(INT_PTR)IDOK, inst, nullptr);
        state->BuildFonts();
        state->LayoutControls();
        SetFocus(state->edit);
        if (state->hasTestAction)
            SetTimer(hwnd, 1, 30, nullptr);
        return 0;
    }
    case WM_PAINT: {
        PAINTSTRUCT ps;
        HDC dc = BeginPaint(hwnd, &ps);
        state->Paint(dc);
        EndPaint(hwnd, &ps);
        return 0;
    }
    case WM_ERASEBKGND:
        return 1;
    case WM_CTLCOLORSTATIC:
    case WM_CTLCOLORBTN:
    case WM_CTLCOLOREDIT:
        SetTextColor((HDC)w, Ink);
        SetBkColor((HDC)w, RGB(255, 255, 255));
        return (LRESULT)state->whiteBrush;
    case WM_DRAWITEM: {
        auto *d = (DRAWITEMSTRUCT *)l;
        FillRect(d->hDC, &d->rcItem, state->bgBrush);
        bool primary = d->CtlID == IDOK;
        COLORREF fill = primary ? Accent : RGB(255, 255, 255);
        if (d->itemState & ODS_SELECTED)
            fill = primary ? RGB(59, 50, 190) : RGB(232, 235, 245);
        state->DrawCard(d->hDC, d->rcItem, fill);
        wchar_t label[64] = {};
        GetWindowTextW(d->hwndItem, label, 64);
        state->DrawTextLine(d->hDC, label, d->rcItem, state->bodyFont,
                            primary ? RGB(255, 255, 255) : Ink,
                            DT_CENTER | DT_SINGLELINE | DT_VCENTER);
        if (d->itemState & ODS_FOCUS) {
            RECT r = d->rcItem;
            InflateRect(&r, -state->S(4), -state->S(4));
            DrawFocusRect(d->hDC, &r);
        }
        return TRUE;
    }
    case WM_DPICHANGED: {
        state->dpi = HIWORD(w);
        state->BuildFonts();
        auto *r = (RECT *)l;
        MONITORINFO monitor{sizeof(MONITORINFO)};
        GetMonitorInfoW(MonitorFromRect(r, MONITOR_DEFAULTTONEAREST), &monitor);
        auto fitted = FitWindow(*r, monitor.rcWork);
        SetWindowPos(hwnd, nullptr, fitted.left, fitted.top, fitted.right - fitted.left,
                     fitted.bottom - fitted.top, SWP_NOZORDER | SWP_NOACTIVATE);
        state->LayoutControls();
        InvalidateRect(hwnd, nullptr, TRUE);
        return 0;
    }
    case WM_TIMER:
        if (w == 1 && state->hasTestAction) {
            KillTimer(hwnd, 1);
            if (state->testAction == L"#SKIP_ALL") {
                SendMessageW(state->skipCheck, BM_SETCHECK, BST_CHECKED, 0);
                state->Cancel();
            } else if (state->testAction == L"#SKIP") {
                state->Cancel();
            } else {
                SetWindowTextW(state->edit, state->testAction.c_str());
                SendMessageW(state->showCheck, BM_SETCHECK, BST_CHECKED, 0);
                SendMessageW(hwnd, WM_COMMAND, MAKEWPARAM(ShowPasswordCheck, BN_CLICKED),
                             (LPARAM)state->showCheck);
                state->Submit();
            }
            return 0;
        }
        break;
    case WM_COMMAND:
        if (HIWORD(w) == EN_CHANGE && LOWORD(w) == PasswordEdit && state->emptyWarning) {
            state->emptyWarning = false;
            InvalidateRect(hwnd, nullptr, FALSE);
            return 0;
        }
        if (HIWORD(w) == BN_CLICKED) {
            switch (LOWORD(w)) {
            case ShowPasswordCheck: {
                bool show = SendMessageW(state->showCheck, BM_GETCHECK, 0, 0) == BST_CHECKED;
                SendMessageW(state->edit, EM_SETPASSWORDCHAR, show ? 0 : (WPARAM)L'*', 0);
                InvalidateRect(state->edit, nullptr, TRUE);
                return 0;
            }
            case IDOK:
                state->Submit();
                return 0;
            case IDCANCEL:
                state->Cancel();
                return 0;
            }
        }
        break;
    case WM_CLOSE:
        state->Cancel();
        return 0;
    case WM_DESTROY:
        if (!state->done) {
            state->response.Clear();
            state->response.action = PromptAction::Canceled;
        }
        for (HFONT f : {state->bodyFont, state->smallFont, state->headingFont})
            if (f)
                DeleteObject(f);
        if (state->whiteBrush)
            DeleteObject(state->whiteBrush);
        if (state->bgBrush)
            DeleteObject(state->bgBrush);
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(hwnd, msg, w, l);
}

bool RunDialog(PromptDialogState &state) {
    DpiScope dpiScope;
    HINSTANCE instance = CurrentModule();
    static constexpr wchar_t ClassName[] = L"BandizipAutoPassword.Prompt";
    WNDCLASSW cls{};
    cls.lpfnWndProc = PromptWindowProc;
    cls.hInstance = instance;
    cls.lpszClassName = ClassName;
    cls.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    cls.hIcon = LoadIconW(nullptr, IDI_APPLICATION);
    RegisterClassW(&cls);

    ProcessWindowSearch host;
    EnumWindows(FindHostWindow, (LPARAM)&host);
    POINT cursor{};
    GetCursorPos(&cursor);
    HMONITOR monitor =
        host.found ? MonitorFromRect(&host.rect, MONITOR_DEFAULTTONEAREST)
                   : MonitorFromPoint(cursor, MONITOR_DEFAULTTONEAREST);
    MONITORINFO mi{sizeof(MONITORINFO)};
    GetMonitorInfoW(monitor, &mi);

    HMODULE user32 = GetModuleHandleW(L"user32.dll");
    using GetDpiForMonitorOrSysFn = UINT(WINAPI *)();
    auto getSysDpi = user32 ? (GetDpiForMonitorOrSysFn)GetProcAddress(user32, "GetDpiForSystem") : nullptr;
    UINT dpi = getSysDpi ? getSysDpi() : 96;
    RECT desired{0, 0, MulDiv(LogicalWidth, dpi, 96), MulDiv(LogicalHeight, dpi, 96)};
    DWORD style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU;
    using AdjustExFn = BOOL(WINAPI *)(LPRECT, DWORD, BOOL, DWORD, UINT);
    auto adjustEx = user32 ? (AdjustExFn)GetProcAddress(user32, "AdjustWindowRectExForDpi") : nullptr;
    if (adjustEx)
        adjustEx(&desired, style, FALSE, 0, dpi);
    else
        AdjustWindowRect(&desired, style, FALSE);

    int width = desired.right - desired.left;
    int height = desired.bottom - desired.top;
    int cx = host.found ? (host.rect.left + host.rect.right) / 2
                        : (mi.rcWork.left + mi.rcWork.right) / 2;
    int cy = host.found ? (host.rect.top + host.rect.bottom) / 2
                        : (mi.rcWork.top + mi.rcWork.bottom) / 2;
    RECT placed{cx - width / 2, cy - height / 2, cx - width / 2 + width, cy - height / 2 + height};
    placed = FitWindow(placed, mi.rcWork);

    HWND window = CreateWindowExW(WS_EX_DLGMODALFRAME, ClassName, L"Bandizip 自动密码 — 输入解压密码", style,
                                  placed.left, placed.top, placed.right - placed.left,
                                  placed.bottom - placed.top, nullptr, nullptr, instance, &state);
    if (!window)
        return false;
    ShowWindow(window, state.hasTestAction ? SW_SHOWNOACTIVATE : SW_SHOWNORMAL);
    UpdateWindow(window);
    if (!state.hasTestAction)
        SetForegroundWindow(window);

    MSG msg;
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        if (msg.message == WM_KEYDOWN && msg.wParam == VK_RETURN) {
            HWND focus = GetFocus();
            int targetId = focus == state.cancelButton ? IDCANCEL : IDOK;
            SendMessageW(window, WM_COMMAND, MAKEWPARAM(targetId, BN_CLICKED), 0);
            continue;
        }
        if (msg.message == WM_KEYDOWN && msg.wParam == VK_ESCAPE) {
            SendMessageW(window, WM_COMMAND, MAKEWPARAM(IDCANCEL, BN_CLICKED), 0);
            continue;
        }
        if (!IsDialogMessageW(window, &msg)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    return true;
}
} // namespace

bool CanPromptForPassword(bool promptSettingEnabled) {
    if (!promptSettingEnabled)
        return false;
    if (HasEnv(L"BZAP_NO_UI"))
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
        size_t index = testSequenceIndex.fetch_add(1);
        std::wstring token = index < tokens.size() ? tokens[index] : L"#SKIP";
        if (!HasEnv(L"BZAP_TEST_PROMPT_UI")) {
            if (token == L"#SKIP_ALL") {
                response.action = PromptAction::Canceled;
                response.skipRemaining = true;
            } else if (token == L"#SKIP" || token.empty()) {
                response.action = PromptAction::Canceled;
            } else {
                response.action = PromptAction::Submitted;
                response.password = std::move(token);
            }
            Trace(response.action == PromptAction::Submitted ? L"MANUAL_PROMPT_SUBMITTED"
                                                             : L"MANUAL_PROMPT_CANCELED");
            return response;
        }
        PromptDialogState state{request, response};
        state.hasTestAction = true;
        state.testAction = std::move(token);
        Trace(L"MANUAL_PROMPT_OPEN");
        if (!RunDialog(state))
            response.action = PromptAction::Unavailable;
        Trace(response.action == PromptAction::Submitted ? L"MANUAL_PROMPT_SUBMITTED"
                                                         : L"MANUAL_PROMPT_CANCELED");
        return response;
    }

    PromptDialogState state{request, response};
    Trace(L"MANUAL_PROMPT_OPEN");
    if (!RunDialog(state)) {
        response.action = PromptAction::Unavailable;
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
