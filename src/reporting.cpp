#include "reporting.hpp"
#include "common.hpp"
#include "output_snapshot.hpp"
#include <algorithm>
#include <atomic>
#include <commctrl.h>
#include <mutex>
#include <objbase.h>
#include <shellapi.h>
#include <vector>

namespace bzap {
namespace {
struct ComStaScope {
    HRESULT hr;
    ComStaScope() : hr(CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED)) {}
    ~ComStaScope() {
        if (SUCCEEDED(hr))
            CoUninitialize();
    }
};
std::mutex pendingMutex;
std::vector<Result> pending;
std::atomic<unsigned> activeOperations{0};
std::atomic<bool> exiting{false};
bool notifierActive = false;
HANDLE changed = nullptr, notifierDone = nullptr;
INIT_ONCE eventsOnce = INIT_ONCE_STATIC_INIT;
BOOL CALLBACK CreateEvents(PINIT_ONCE, void *, void **) {
    changed = CreateEventW(nullptr, FALSE, FALSE, nullptr);
    notifierDone = CreateEventW(nullptr, TRUE, TRUE, nullptr);
    return changed && notifierDone;
}
HANDLE OpenAppendHandle(const std::wstring &path) {
    HANDLE file = CreateFileW(path.c_str(), FILE_APPEND_DATA,
                              FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_ALWAYS,
                              FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file != INVALID_HANDLE_VALUE)
        return file;
    DWORD err = GetLastError();
    if (path.size() >= 240 || err == ERROR_PATH_NOT_FOUND || err == ERROR_FILENAME_EXCED_RANGE) {
        auto extended = OutputPath(path);
        if (!extended.empty())
            file = CreateFileW(extended.c_str(), FILE_APPEND_DATA,
                               FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_ALWAYS,
                               FILE_ATTRIBUTE_NORMAL, nullptr);
    }
    return file;
}
void Append(const std::wstring &path, const std::string &line, bool writeUtf8BomIfEmpty = false) {
    HANDLE file = OpenAppendHandle(path);
    if (file == INVALID_HANDLE_VALUE)
        return;
    LARGE_INTEGER size;
    bool hasSize = GetFileSizeEx(file, &size) != FALSE;
    if (hasSize && size.QuadPart > 5 * 1024 * 1024) {
        CloseHandle(file);
        auto rotated = path + L".previous";
        if (!MoveFileExW(path.c_str(), rotated.c_str(), MOVEFILE_REPLACE_EXISTING)) {
            auto extPath = OutputPath(path);
            auto extRotated = OutputPath(rotated);
            if (!extPath.empty() && !extRotated.empty())
                MoveFileExW(extPath.c_str(), extRotated.c_str(), MOVEFILE_REPLACE_EXISTING);
        }
        file = OpenAppendHandle(path);
        hasSize = file != INVALID_HANDLE_VALUE && GetFileSizeEx(file, &size) != FALSE;
    }
    if (file != INVALID_HANDLE_VALUE) {
        DWORD done;
        if (writeUtf8BomIfEmpty && hasSize && size.QuadPart == 0) {
            static constexpr unsigned char bom[3] = {0xEF, 0xBB, 0xBF};
            WriteFile(file, bom, sizeof(bom), &done, nullptr);
        }
        WriteFile(file, line.data(), (DWORD)line.size(), &done, nullptr);
        FlushFileBuffers(file);
        CloseHandle(file);
    }
}
std::string FormatErrorCode(ark::Error err) {
    if (err == 0)
        return "0";
    char buf[48];
    snprintf(buf, sizeof(buf), "0x%08x (%u)", (unsigned)err, (unsigned)err);
    return buf;
}
std::wstring Description(const Result &r) {
    if (r.outcome == L"success")
        return L"已解压";
    if (r.outcome == L"skipped_items")
        return L"已完成所选操作，部分项目已跳过";
    if (r.outcome == L"output_changed")
        return L"无法确认重试目标，已停止写入并保留压缩包";
    if (r.outcome == L"recycled")
        return L"已解压，压缩包已移入回收站（" + std::to_wstring(r.recycledVolumes) + L" 个文件）";
    if (r.outcome == L"recycle_failed")
        return L"已解压，回收未全部完成（" + std::to_wstring(r.recycledVolumes) + L"/" +
               std::to_wstring(r.sourceVolumes) + L"）；未回收的原文件已保留";
    if (r.outcome == L"recycle_unconfirmed")
        return L"已解压，无法确认完整原文件列表，已保留压缩包";
    if (r.outcome == L"canceled")
        return L"已取消";
    if (r.outcome == L"passwords_exhausted")
        return L"已有密码全部尝试后仍未成功";
    if (r.outcome == L"password_or_data_error")
        return L"已有密码未能完成校验，可能是密码不匹配或压缩包损坏";
    if (r.outcome == L"data_error")
        return L"压缩包内容校验失败";
    return L"发生其他解压错误";
}
HRESULT CALLBACK NotifyCallback(HWND window, UINT notice, WPARAM elapsed, LPARAM, LONG_PTR) {
    if (notice == TDN_CREATED)
        Trace(L"NOTIFICATION_CREATED");
    if (notice == TDN_TIMER) {
        wchar_t value[32];
        DWORD n = GetEnvironmentVariableW(L"BZAP_TEST_AUTOCLOSE_MS", value, 32);
        if (n && n < 32) {
            unsigned limit = wcstoul(value, nullptr, 10);
            if (limit && elapsed >= limit)
                SendMessageW(window, TDM_CLICK_BUTTON, IDCLOSE, 0);
        }
    }
    return S_OK;
}
bool CanShowNotification() {
    wchar_t value[32];
    if (GetEnvironmentVariableW(L"BZAP_NO_UI", value, 32))
        return false;
    if (!IsInteractiveDesktop())
        return false;
    if (GetEnvironmentVariableW(L"BZAP_TEST_AUTOCLOSE_MS", value, 32))
        return true;
    return !HasUnattendedSwitch();
}
void Display(std::vector<Result> &list) {
    if (list.empty())
        return;
    bool onlyRecycleWarnings = std::all_of(list.begin(), list.end(), [](const Result &r) {
        return r.outcome == L"recycle_failed" || r.outcome == L"recycle_unconfirmed";
    });
    std::wstring instruction =
        std::to_wstring(list.size()) +
        (onlyRecycleWarnings ? L" 个压缩包已解压，但回收未完成" : L" 个压缩包未能完成处理");
    std::wstring content;
    for (size_t i = 0; i < list.size() && i < 8; i++) {
        content += list[i].archive + L"\n" + Description(list[i]);
        if (list[i].attempts > 0 && list[i].outcome != L"recycle_failed" &&
            list[i].outcome != L"recycle_unconfirmed")
            content += L"（自动尝试 " + std::to_wstring(list[i].attempts) + L" 次）";
        content += L"\n\n";
    }
    if (list.size() > 8)
        content += L"其余 " + std::to_wstring(list.size() - 8) + L" 项请查看记录。";
    TASKDIALOG_BUTTON buttons[] = {{100, L"查看解压记录"}};
    TASKDIALOGCONFIG config = {};
    config.cbSize = sizeof(config);
    config.dwFlags = TDF_SIZE_TO_CONTENT | TDF_CALLBACK_TIMER | TDF_ALLOW_DIALOG_CANCELLATION;
    config.pszWindowTitle = L"Bandizip 自动密码";
    config.pszMainInstruction = instruction.c_str();
    config.pszContent = content.c_str();
    config.pszMainIcon = TD_WARNING_ICON;
    config.dwCommonButtons = TDCBF_CLOSE_BUTTON;
    config.cButtons = 1;
    config.pButtons = buttons;
    config.pfCallback = NotifyCallback;
    // Keep passive forwarding usable in shell/COM hosts with comctl32 v5 too.
    // Bandizip normally supplies the v6 activation context for TaskDialog.
    HMODULE controls = LoadLibraryW(L"comctl32.dll");
    using Dialog = HRESULT(WINAPI *)(const TASKDIALOGCONFIG *, int *, int *, BOOL *);
    auto dialog = controls ? (Dialog)GetProcAddress(controls, "TaskDialogIndirect") : nullptr;
    int chosen = 0;
    HRESULT hr = dialog ? dialog(&config, &chosen, nullptr, nullptr) : E_NOTIMPL;
    if (controls)
        FreeLibrary(controls);
    if (FAILED(hr)) {
        wchar_t autoClose[32];
        if (!GetEnvironmentVariableW(L"BZAP_TEST_AUTOCLOSE_MS", autoClose, 32)) {
            std::wstring fallbackText =
                content + (list.size() > 8 ? L"\n\n" : L"") + L"是否立即打开解压记录？";
            if (MessageBoxW(nullptr, fallbackText.c_str(), instruction.c_str(),
                            MB_YESNO | MB_ICONWARNING | MB_SETFOREGROUND) == IDYES)
                chosen = 100;
        }
    }
    if (chosen == 100)
        ShowRecords(nullptr);
}
DWORD WINAPI NotifyThread(void *reference) {
    {
        ComStaScope com;
        for (;;) {
            DWORD wait = WaitForSingleObject(changed, 600);
            if (exiting.load())
                break;
            if (wait == WAIT_TIMEOUT && activeOperations.load() == 0) {
                std::vector<Result> list;
                {
                    std::lock_guard<std::mutex> guard(pendingMutex);
                    list.swap(pending);
                }
                Display(list);
                bool done;
                {
                    std::lock_guard<std::mutex> guard(pendingMutex);
                    done = pending.empty();
                    if (done) {
                        notifierActive = false;
                        SetEvent(notifierDone);
                    }
                }
                if (done)
                    break;
            }
        }
        std::lock_guard<std::mutex> guard(pendingMutex);
        notifierActive = false;
        SetEvent(notifierDone);
    }
    FreeLibraryAndExitThread((HMODULE)reference, 0);
}
void Schedule() {
    if (!CanShowNotification())
        return;
    if (!InitOnceExecuteOnce(&eventsOnce, CreateEvents, nullptr, nullptr))
        return;
    std::lock_guard<std::mutex> guard(pendingMutex);
    if (notifierActive || pending.empty() || exiting.load())
        return;
    HMODULE reference = nullptr;
    if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, (LPCWSTR)&NotifyThread, &reference))
        return;
    notifierActive = true;
    ResetEvent(notifierDone);
    HANDLE thread = CreateThread(nullptr, 0, NotifyThread, reference, 0, nullptr);
    if (thread)
        CloseHandle(thread);
    else {
        notifierActive = false;
        SetEvent(notifierDone);
        FreeLibrary(reference);
    }
}
} // namespace
void OperationStarted() {
    InitOnceExecuteOnce(&eventsOnce, CreateEvents, nullptr, nullptr);
    activeOperations.fetch_add(1);
    if (changed)
        SetEvent(changed);
}
void OperationFinished() {
    unsigned cur = activeOperations.load();
    while (cur > 0 && !activeOperations.compare_exchange_weak(cur, cur - 1)) {
    }
    if (changed)
        SetEvent(changed);
    Schedule();
}
void RecordResult(const Result &r, bool notify) {
    auto directory = DataDirectory();
    HANDLE mutex = CreateMutexW(nullptr, FALSE, L"Local\\BandizipAutoPassword.History.v1");
    DWORD acquired = mutex ? WaitForSingleObject(mutex, 3000) : WAIT_FAILED;
    if (acquired == WAIT_OBJECT_0 || acquired == WAIT_ABANDONED) {
        if (!directory.empty()) {
            auto time = UtcNow();
            auto localTime = LocalNow();
            auto json = "{\"time\":\"" + time + "\",\"pid\":" + std::to_string(GetCurrentProcessId()) +
                        ",\"archive\":" + Json(r.archive) + ",\"outcome\":" + Json(r.outcome) +
                        ",\"error\":" + std::to_string(r.error) +
                        ",\"attempts\":" + std::to_string(r.attempts) +
                        ",\"saved_password_count\":" + std::to_string(r.savedCount) +
                        ",\"completed_files\":" + std::to_string(r.completedFiles) +
                        ",\"opening\":" + (r.opening ? "true" : "false") +
                        ",\"source_volumes\":" + std::to_string(r.sourceVolumes) +
                        ",\"recycled_volumes\":" + std::to_string(r.recycledVolumes) + "}\r\n";
            Append(Join(directory, L"history.jsonl"), json, false);
            bool isRecycleOutcome = r.outcome == L"recycled" || r.outcome == L"recycle_failed" ||
                                    r.outcome == L"recycle_unconfirmed";
            std::string detailLine =
                isRecycleOutcome
                    ? "已回收分卷：" + std::to_string(r.recycledVolumes) + "/" +
                          std::to_string(r.sourceVolumes) + "；状态码：" + FormatErrorCode(r.error)
                    : "自动尝试：" + std::to_string(r.attempts) + " 次；错误码：" + FormatErrorCode(r.error);
            auto line = localTime + "  " + Utf8(Description(r)) + "\r\n" + Utf8(r.archive) + "\r\n" + detailLine +
                        "\r\n\r\n";
            Append(Join(directory, L"解压记录.txt"), line, true);
        }
        ReleaseMutex(mutex);
    }
    if (mutex)
        CloseHandle(mutex);
    Trace(L"RESULT " + r.outcome + L" " + r.archive);
    if (notify && CanShowNotification() && r.outcome != L"success" && r.outcome != L"recycled" &&
        r.outcome != L"canceled" && r.outcome != L"skipped_items") {
        {
            std::lock_guard<std::mutex> guard(pendingMutex);
            pending.push_back(r);
        }
        Schedule();
    }
}
void FinishNotifications() {
    exiting.store(true);
    if (changed)
        SetEvent(changed);
    if (notifierDone)
        WaitForSingleObject(notifierDone, INFINITE);
    std::vector<Result> list;
    {
        std::lock_guard<std::mutex> guard(pendingMutex);
        list.swap(pending);
    }
    if (CanShowNotification())
        Display(list);
}
void ShowRecords(HWND owner) {
    ComStaScope com;
    auto directory = DataDirectory();
    if (directory.empty()) {
        MessageBoxW(owner, L"无法访问解压记录目录。", L"解压记录", MB_OK | MB_ICONWARNING);
        return;
    }
    auto file = Join(directory, L"解压记录.txt");
    if (!Exists(file)) {
        auto previous = Join(directory, L"解压记录.txt.previous");
        if (Exists(previous)) {
            file = std::move(previous);
        } else {
            MessageBoxW(owner, L"尚无解压记录。", L"解压记录", MB_OK | MB_ICONINFORMATION);
            return;
        }
    }
    SHELLEXECUTEINFOW info = {sizeof(info)};
    info.fMask = SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI;
    info.hwnd = owner;
    info.lpVerb = L"open";
    info.lpFile = file.c_str();
    info.nShow = SW_SHOWNORMAL;
    if (!ShellExecuteExW(&info)) {
        auto message = L"无法打开解压记录文件：\n" + file + L"\n" + SystemError(GetLastError());
        MessageBoxW(owner, message.c_str(), L"解压记录", MB_OK | MB_ICONWARNING);
    }
}
} // namespace bzap
