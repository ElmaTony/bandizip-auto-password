#include "ark_abi.hpp"
#include "ark_compat.hpp"
#include "common.hpp"
#include "output_snapshot.hpp"
#include "password_dialog.hpp"
#include "password_store.hpp"
#include "recycle.hpp"
#include "reporting.hpp"
#include <algorithm>
#include <atomic>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace bzap {
namespace {
HMODULE ownModule = nullptr, originalModule = nullptr;
INIT_ONCE originalOnce = INIT_ONCE_STATIC_INIT, enableOnce = INIT_ONCE_STATIC_INIT;
using Factory = void *(__cdecl *)(unsigned);
Factory originalCreate = nullptr, originalCompressor = nullptr;
bool enabledBuild = false;
ArkAbiInfo runtimeAbi;
std::uintptr_t dragGateReturnRva = 0;
using ExitFunction = void(WINAPI *)(UINT);
std::atomic<ExitFunction> originalExit{nullptr};
std::mutex contextMutex, sessionPasswordMutex;
std::vector<std::wstring> sessionManualPasswords;
std::atomic<bool> skipRemainingPrompts{false};
struct Context;
std::unordered_map<void *, std::shared_ptr<Context>> contexts;
thread_local std::unordered_map<Context *, const ark::FileItem *> currentItems;

void RememberManualPassword(const std::wstring &password) {
    if (password.empty())
        return;
    std::lock_guard<std::mutex> guard(sessionPasswordMutex);
    if (sessionManualPasswords.size() >= 256)
        return;
    if (std::find(sessionManualPasswords.begin(), sessionManualPasswords.end(), password) ==
        sessionManualPasswords.end())
        sessionManualPasswords.push_back(password);
}
std::vector<std::wstring> SnapshotSessionPasswords() {
    std::lock_guard<std::mutex> guard(sessionPasswordMutex);
    return sessionManualPasswords;
}
void ClearSessionPasswords(bool nonBlocking = false) {
    std::unique_lock<std::mutex> guard(sessionPasswordMutex, std::defer_lock);
    if (nonBlocking) {
        if (!guard.try_lock())
            return;
    } else {
        guard.lock();
    }
    for (auto &s : sessionManualPasswords)
        if (!s.empty())
            SecureZeroMemory(s.data(), s.size() * sizeof(wchar_t));
    sessionManualPasswords.clear();
}
struct ScopedZeroWString {
    std::wstring value;
    ScopedZeroWString() = default;
    ScopedZeroWString(const ScopedZeroWString &) = delete;
    ScopedZeroWString &operator=(const ScopedZeroWString &) = delete;
    ~ScopedZeroWString() {
        Clear();
    }
    void Clear() {
        if (!value.empty()) {
            SecureZeroMemory(value.data(), value.size() * sizeof(wchar_t));
            value.clear();
        }
    }
};
#ifdef BZAP_CORE_TESTS
void ResetSessionStateForTests() {
    ClearSessionPasswords();
    skipRemainingPrompts.store(false);
    ResetPasswordPromptTestState();
}
#endif

std::wstring AnsiToWide(const char *s) {
    if (!s || !*s)
        return {};
    int n = MultiByteToWideChar(CP_ACP, MB_ERR_INVALID_CHARS, s, -1, nullptr, 0);
    if (n <= 0)
        n = MultiByteToWideChar(CP_ACP, 0, s, -1, nullptr, 0);
    if (n <= 1)
        return {};
    std::wstring w((size_t)n, L'\0');
    if (MultiByteToWideChar(CP_ACP, 0, s, -1, w.data(), n) <= 0)
        return {};
    w.pop_back();
    return w;
}

DWORD FileItemAttributes(const ark::FileItem *item) {
    DWORD attributes = 0;
    if (item) {
        std::size_t offset = runtimeAbi.valid ? runtimeAbi.fileItemAttribOffset : ark::DefaultFileItemAttribOffset;
        memcpy(&attributes, reinterpret_cast<const BYTE *>(item) + offset, sizeof(attributes));
    }
    return attributes;
}

BOOL CALLBACK LoadOriginal(PINIT_ONCE, void *, void **) {
    auto dir = Directory(ModulePath(ownModule));
    if (dir.empty())
        return FALSE;
    auto path = Join(dir, OriginalDllName);
    originalModule = LoadLibraryExW(path.c_str(), nullptr,
                                    LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (!originalModule)
        return FALSE;
    if (originalModule == ownModule || GetProcAddress(originalModule, "BzapPluginVersion") != nullptr) {
        Trace(L"ORIGINAL_IS_PROXY_ABORT");
        FreeLibrary(originalModule);
        originalModule = nullptr;
        return FALSE;
    }
    originalCreate = (Factory)GetProcAddress(originalModule, "CreateArk");
    originalCompressor = (Factory)GetProcAddress(originalModule, "CreateArkCompressor");
    return originalCreate && originalCompressor;
}
void WINAPI ExitHook(UINT code) {
    Trace(L"EXIT_HOOK");
    try {
        FinishNotifications();
    } catch (...) {
    }
    ClearSessionPasswords();
    if (auto fn = originalExit.load(std::memory_order_acquire))
        fn(code);
    else
        TerminateProcess(GetCurrentProcess(), code);
}
void HookExit() {
    auto base = (BYTE *)GetModuleHandleW(nullptr);
    if (!base)
        return;
    MEMORY_BASIC_INFORMATION mbi{};
    if (!VirtualQuery(base, &mbi, sizeof(mbi)) || mbi.State != MEM_COMMIT ||
        (mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD)))
        return;
    std::size_t regionAvail = (std::size_t)mbi.RegionSize - (std::size_t)(base - (BYTE *)mbi.BaseAddress);
    if (regionAvail < sizeof(IMAGE_DOS_HEADER))
        return;
    auto dos = (IMAGE_DOS_HEADER *)base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew < (LONG)sizeof(*dos) || (dos->e_lfanew & 3) != 0 ||
        (std::size_t)dos->e_lfanew + sizeof(IMAGE_NT_HEADERS64) > regionAvail)
        return;
    auto nt = (IMAGE_NT_HEADERS64 *)(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE || nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC)
        return;
    std::size_t imageSize = nt->OptionalHeader.SizeOfImage;
    if (imageSize == 0 || imageSize > 256 * 1024 * 1024)
        return;
    const auto &importDir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (!importDir.VirtualAddress || importDir.Size < sizeof(IMAGE_IMPORT_DESCRIPTOR) ||
        importDir.VirtualAddress >= imageSize || importDir.Size > imageSize - importDir.VirtualAddress)
        return;
    std::size_t importEnd = (std::size_t)importDir.VirtualAddress + importDir.Size;
    for (std::size_t descOff = importDir.VirtualAddress;
         descOff + sizeof(IMAGE_IMPORT_DESCRIPTOR) <= importEnd;
         descOff += sizeof(IMAGE_IMPORT_DESCRIPTOR)) {
        auto descriptor = (IMAGE_IMPORT_DESCRIPTOR *)(base + descOff);
        if (!descriptor->Name)
            break;
        if (descriptor->Name >= imageSize)
            continue;
        const char *dllName = (const char *)(base + descriptor->Name);
        std::size_t maxDllLen = std::min<std::size_t>(256, imageSize - descriptor->Name);
        if (strnlen(dllName, maxDllLen) == maxDllLen)
            continue;
        if (_stricmp(dllName, "KERNEL32.dll") != 0 &&
            _strnicmp(dllName, "api-ms-win-core-processthreads-", 31) != 0)
            continue;
        if (!descriptor->OriginalFirstThunk || !descriptor->FirstThunk ||
            descriptor->OriginalFirstThunk >= imageSize || descriptor->FirstThunk >= imageSize)
            continue;
        std::size_t nameOff = descriptor->OriginalFirstThunk;
        std::size_t addrOff = descriptor->FirstThunk;
        while (nameOff + sizeof(IMAGE_THUNK_DATA64) <= imageSize &&
               addrOff + sizeof(IMAGE_THUNK_DATA64) <= imageSize) {
            auto name = (IMAGE_THUNK_DATA64 *)(base + nameOff);
            auto address = (IMAGE_THUNK_DATA64 *)(base + addrOff);
            if (!name->u1.AddressOfData)
                break;
            if (!IMAGE_SNAP_BY_ORDINAL64(name->u1.Ordinal)) {
                std::size_t byNameOff = (std::size_t)name->u1.AddressOfData;
                std::size_t nameStartOff = byNameOff + offsetof(IMAGE_IMPORT_BY_NAME, Name);
                if (byNameOff < imageSize && nameStartOff < imageSize) {
                    auto imported = (IMAGE_IMPORT_BY_NAME *)(base + byNameOff);
                    std::size_t maxFnLen = std::min<std::size_t>(64, imageSize - nameStartOff);
                    if (strnlen((const char *)imported->Name, maxFnLen) < maxFnLen &&
                        strcmp((const char *)imported->Name, "ExitProcess") == 0) {
                        if (address->u1.Function == (ULONG_PTR)&ExitHook)
                            return;
                        DWORD protection;
                        if (!VirtualProtect(&address->u1.Function, sizeof(void *), PAGE_READWRITE, &protection))
                            return;
                        originalExit.store((ExitFunction)address->u1.Function, std::memory_order_release);
                        InterlockedExchangePointer(reinterpret_cast<PVOID *>(&address->u1.Function),
                                                   reinterpret_cast<PVOID>(&ExitHook));
                        DWORD unused;
                        VirtualProtect(&address->u1.Function, sizeof(void *), protection, &unused);
                        return;
                    }
                }
            }
            nameOff += sizeof(IMAGE_THUNK_DATA64);
            addrOff += sizeof(IMAGE_THUNK_DATA64);
        }
    }
}
BOOL CALLBACK EnableBuild(PINIT_ONCE, void *vtable, void **) {
    auto host = ModulePath();
    if (_wcsicmp(BaseName(host).c_str(), L"Bandizip.exe") != 0)
        return TRUE;
    if (!IsSupportedBandizipVersion(FileVersion(host)) || !IsAmd64Image(host)) {
        Trace(L"UNSUPPORTED_BUILD_PASSTHROUGH");
        return TRUE;
    }
    if (!InspectArkModule(originalModule, reinterpret_cast<void *const *>(vtable), runtimeAbi) ||
        runtimeAbi.slotCount < ark::MinPublicSlots || runtimeAbi.slotCount > ark::MaxSupportedSlots) {
        Trace(L"UNSUPPORTED_BUILD_PASSTHROUGH " + runtimeAbi.reason);
        return TRUE;
    }
    dragGateReturnRva = FindDragPasswordGateReturnRva(GetModuleHandleW(nullptr));
    if (!dragGateReturnRva)
        Trace(L"DRAG_GATE_NOT_FOUND");
    // ExitProcess's IAT entry must never outlive this DLL. Pin only in Bandizip,
    // never in Explorer/COM hosts. Lifetime ends with the existing application.
    HMODULE pin = nullptr;
    if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_PIN,
                            (LPCWSTR)&EnableBuild, &pin))
        return TRUE;
    enabledBuild = true;
    HookExit();
    Trace(L"SUPPORTED_BUILD_ENABLED slots=" + std::to_wstring(runtimeAbi.slotCount) +
          L" attrib_off=" + std::to_wstring(runtimeAbi.fileItemAttribOffset));
    return TRUE;
}
struct Candidate {
    std::wstring password;
    int savedIndex = -1; // >= 0: 0-based index in store.passwords; -1: manual/session
};
struct Plan {
    size_t next = 0, offeredCount = 0;
    size_t lastVerificationRetry = SIZE_MAX, lastDiskRetry = SIZE_MAX;
    int last = -1, confirmed = -1;
    bool confirmedOffered = false, manualPrompted = false;
    bool implicitCacheRetry = false, implicitDiskRetried = false;
    std::wstring pendingManualPassword;
    void ClearPending() {
        if (!pendingManualPassword.empty()) {
            SecureZeroMemory(pendingManualPassword.data(), pendingManualPassword.size() * sizeof(wchar_t));
            pendingManualPassword.clear();
        }
    }
    ~Plan() {
        ClearPending();
    }
};
struct EventProxy;
struct Context {
    void *object = nullptr;
    void **original = nullptr;
    std::vector<void *> storage;
    std::mutex mutex;
    std::vector<std::unique_ptr<EventProxy>> eventObjects;
    PasswordStore store;
    std::vector<Candidate> candidates;
    std::wstring preferredPassword;
    Settings settings;
    std::unordered_map<const ark::FileItem *, Plan> plans;
    std::wstring path;
    std::map<std::wstring, SourceFile, SourcePathLess> observedSources;
    std::set<std::wstring, SourcePathLess> usedSources;
    std::vector<SourceFile> pendingSources;
    std::atomic<bool> rootObservedAtOpen{false};
    std::unordered_set<const ark::FileItem *> requiredItems, writtenItems;
    std::unordered_set<const ark::FileItem *> successfulItems, skippedItems, retryItems, dataErrorItems;
    std::unordered_map<const ark::FileItem *, std::wstring> outputPaths;
    std::unordered_map<const ark::FileItem *, OutputOwner> outputOwners;
    std::unordered_map<const ark::FileItem *, OutputSnapshot> retryOutputs;
    std::wstring outputRoot;
    std::atomic<bool> canResume{false};
    std::vector<int> selection;
    std::atomic<bool> recycleBlocked{false};
    std::atomic<bool> preflight{false}, exhausted{false}, canceled{false}, ambiguous{false};
    std::atomic<bool> promptCanceled{false};
    std::atomic<bool> hadDataError{false};
    std::atomic<bool> archiveDataError{false};
    std::atomic<bool> outputChanged{false};
    std::atomic<ark::Error> verificationError{0}, terminalError{0};
    std::atomic<unsigned> attempts{0}, completed{0};
    std::atomic<unsigned> extractionDepth{0};
    std::atomic<bool> openingRejected{false};
    std::atomic<bool> passThrough{false};
    std::atomic<unsigned> openingAttempts{0};
    std::atomic<bool> explicitOpenTry{false};
    std::atomic<ark::Error> lastError{0}, overrideError{0};
    bool reported = false;
    ~Context() {
        ClearPreferredPasswordLocked();
        ClearCandidatesLocked();
    }
    void ClearPreferredPasswordLocked() {
        if (!preferredPassword.empty()) {
            SecureZeroMemory(preferredPassword.data(), preferredPassword.size() * sizeof(wchar_t));
            preferredPassword.clear();
        }
    }
    void ClearPreferredPassword() {
        std::lock_guard<std::mutex> guard(mutex);
        ClearPreferredPasswordLocked();
    }
    bool ArchiveEncrypted() const {
        return ark::Method<int(WINAPI *)(void *)>(original, 17)(object) != 0;
    }
    bool ObserveSource(const wchar_t *name, bool used = false) {
        if (!name || !*name)
            return false;
        SourceFile file;
        if (!CaptureSource(name, file))
            return false;
        std::lock_guard<std::mutex> guard(mutex);
        if (used)
            usedSources.insert(file.path);
        observedSources.try_emplace(file.path, file);
        return true;
    }
    std::vector<std::wstring> EngineSources() {
        auto count = ark::Method<size_t(WINAPI *)(void *)>(original, 49)(object);
        auto style = ark::Method<int(WINAPI *)(void *)>(original, 48)(object);
        if (count > 10000 ||
            (style != 0 && style != 1 && style != 2 && style != 6 && style != 7 && style != 8))
            return {};
        std::vector<std::wstring> files;
        if (count == 0 && style == 0) {
            std::lock_guard<std::mutex> guard(mutex);
            files.push_back(path);
        } else {
            for (size_t i = 0; i < count; ++i) {
                auto name = ark::Method<const wchar_t *(WINAPI *)(void *, size_t)>(original, 50)(object, i);
                if (!name || !*name)
                    return {};
                files.emplace_back(name);
            }
        }
        return files;
    }
    void ObserveEngineSources() {
        for (const auto &name : EngineSources())
            ObserveSource(name.c_str());
    }
    void FinishRecycle(bool closing) {
        {
            std::lock_guard<std::mutex> guard(mutex);
            if (pendingSources.empty())
                return;
        }
        auto latest = LoadSettings();
        std::vector<SourceFile> files;
        std::wstring archivePath;
        {
            std::lock_guard<std::mutex> guard(mutex);
            if (pendingSources.empty())
                return;
            if (!latest.recycle) {
                pendingSources.clear();
                return;
            }
            if (!closing && SourcesInUse(pendingSources)) {
                Trace(L"RECYCLE_WAITING_FOR_CLOSE " + path);
                return;
            }
            files = std::move(pendingSources);
            pendingSources.clear();
            archivePath = path;
        }
        auto recycled = RecycleSources(files);
        Result result;
        result.archive = archivePath;
        result.sourceVolumes = (unsigned)files.size();
        result.recycledVolumes = recycled.moved;
        result.error = (ark::Error)recycled.error;
        result.outcome =
            SUCCEEDED(recycled.error) && recycled.moved == files.size() ? L"recycled" : L"recycle_failed";
        RecordResult(result, latest.notify);
    }
    void FinishBeforeOpen() {
        bool hasPending = false;
        {
            std::lock_guard<std::mutex> guard(mutex);
            hasPending = !pendingSources.empty();
        }
        if (!hasPending)
            return;
        ark::Method<void(WINAPI *)(void *)>(original, 6)(object);
        FinishRecycle(true);
    }
    void PrepareRecycle(bool diskExtraction, int selectedCount, const std::unordered_set<int> &selected) {
        bool doRecycle = false;
        {
            std::lock_guard<std::mutex> guard(mutex);
            requiredItems.clear();
            writtenItems.clear();
            doRecycle = settings.recycle;
        }
        recycleBlocked = false;
        if (!doRecycle || !diskExtraction)
            return;
        if (ark::Method<int(WINAPI *)(void *)>(original, 16)(object)) {
            recycleBlocked = true;
            return;
        }
        int count = ark::Method<int(WINAPI *)(void *)>(original, 13)(object);
        if (count <= 0 || count > 10000000 ||
            (selectedCount != 0 && (selectedCount != count || selected.size() != (size_t)count))) {
            recycleBlocked = true;
            return;
        }
        ObserveEngineSources();
        std::unordered_set<const ark::FileItem *> required;
        for (int i = 0; i < count; ++i) {
            if (selectedCount && !selected.count(i)) {
                recycleBlocked = true;
                return;
            }
            auto item = ark::Method<const ark::FileItem *(WINAPI *)(void *, int)>(original, 14)(object, i);
            if (!item) {
                recycleBlocked = true;
                return;
            }
            if (!(FileItemAttributes(item) & FILE_ATTRIBUTE_DIRECTORY))
                required.insert(item);
        }
        std::lock_guard<std::mutex> guard(mutex);
        requiredItems = std::move(required);
    }
    void QueueRecycle(bool success) {
        if (!success || recycleBlocked || canceled)
            return;
        std::map<std::wstring, SourceFile, SourcePathLess> observedCopy;
        std::set<std::wstring, SourcePathLess> usedCopy;
        std::wstring archivePath;
        bool rootAtOpen = false;
        bool notifyEnabled = false;
        {
            std::lock_guard<std::mutex> guard(mutex);
            if (!settings.recycle || requiredItems.empty() || writtenItems.size() != requiredItems.size())
                return;
            for (auto item : requiredItems)
                if (!writtenItems.count(item))
                    return;
            observedCopy = observedSources;
            usedCopy = usedSources;
            archivePath = path;
            rootAtOpen = rootObservedAtOpen;
            notifyEnabled = settings.notify;
        }
        auto names = EngineSources();
        std::vector<SourceFile> files;
        bool rootIncluded = false;
        SourceFile root;
        bool confirmed = rootAtOpen && CaptureSource(archivePath, root) && !names.empty();
        std::set<std::wstring, SourcePathLess> included;
        auto style = ark::Method<int(WINAPI *)(void *)>(original, 48)(object);
        for (const auto &name : names) {
            SourceFile current;
            if (!CaptureSource(name, current)) {
                confirmed = false;
                break;
            }
            // Some engine versions enumerate similarly named RAR files even
            // after the actual last volume. Only recycle volumes it consumed.
            if ((style == 6 || style == 7 || style == 8) && !usedCopy.count(current.path))
                continue;
            auto observed = observedCopy.find(current.path);
            if (observed == observedCopy.end() || !SameSourceIdentity(observed->second.identity, current.identity)) {
                confirmed = false;
                break;
            }
            if (PathEquals(root.path, current.path))
                rootIncluded = true;
            if (included.insert(current.path).second)
                files.push_back(observed->second);
        }
        if (!confirmed || !rootIncluded || !TrimSplitSources(style, root.path, files) ||
            (names.size() > 1 && files.size() < 2)) {
            Result result;
            result.archive = archivePath;
            result.outcome = L"recycle_unconfirmed";
            RecordResult(result, notifyEnabled);
            return;
        }
        const auto queuedCount = files.size();
        {
            std::lock_guard<std::mutex> guard(mutex);
            pendingSources = std::move(files);
        }
        Trace(L"RECYCLE_QUEUED count=" + std::to_wstring(queuedCount) + L" " + archivePath);
        FinishRecycle(false);
    }
    void ClearCandidatesLocked() {
        for (auto &c : candidates)
            if (!c.password.empty())
                SecureZeroMemory(c.password.data(), c.password.size() * sizeof(wchar_t));
        candidates.clear();
    }
    void ClearCandidates() {
        std::lock_guard<std::mutex> guard(mutex);
        ClearCandidatesLocked();
    }
    int FindCandidateLocked(const std::wstring &pw) const {
        for (size_t i = 0; i < candidates.size(); ++i)
            if (candidates[i].password == pw)
                return (int)i;
        return -1;
    }
    void BuildCandidatesLocked() {
        ClearCandidatesLocked();
        if (passThrough || !settings.enabled)
            return;
        if (!preferredPassword.empty()) {
            int savedIdx = -1;
            for (size_t i = 0; i < store.passwords.size(); ++i) {
                if (store.passwords[i] == preferredPassword) {
                    savedIdx = (int)i;
                    break;
                }
            }
            candidates.push_back({preferredPassword, savedIdx});
        }
        if (store.status == StoreStatus::Ready) {
            for (size_t i = 0; i < store.passwords.size(); ++i) {
                const auto &p = store.passwords[i];
                if (!p.empty() && FindCandidateLocked(p) < 0)
                    candidates.push_back({p, (int)i});
            }
        }
        if (store.status == StoreStatus::Ready || store.status == StoreStatus::Empty) {
            auto session = SnapshotSessionPasswords();
            for (auto &p : session) {
                if (!p.empty() && FindCandidateLocked(p) < 0)
                    candidates.push_back({std::move(p), -1});
                else if (!p.empty())
                    SecureZeroMemory(p.data(), p.size() * sizeof(wchar_t));
            }
        }
    }
    void BuildCandidates() {
        std::lock_guard<std::mutex> guard(mutex);
        BuildCandidatesLocked();
    }
    int AdoptManualPasswordLocked(const std::wstring &password) {
        if (password.empty())
            return -1;
        RememberManualPassword(password);
        int existing = FindCandidateLocked(password);
        if (existing >= 0)
            return existing;
        candidates.push_back({password, -1});
        return (int)candidates.size() - 1;
    }
    int AdoptManualPassword(const std::wstring &password) {
        std::lock_guard<std::mutex> guard(mutex);
        return AdoptManualPasswordLocked(password);
    }
    void Refresh() {
        auto latestSettings = LoadSettings();
        PasswordStore latestStore;
        if (latestSettings.enabled && !passThrough)
            latestStore = ReadPasswordStore();
        std::lock_guard<std::mutex> guard(mutex);
        settings = latestSettings;
        store = std::move(latestStore);
        BuildCandidatesLocked();
    }
    bool CanInteractivePromptLocked() const {
        return !passThrough && settings.enabled && !skipRemainingPrompts.load() &&
               (store.status == StoreStatus::Ready || store.status == StoreStatus::Empty) &&
               CanPromptForPassword(settings.prompt);
    }
    bool CanInteractivePrompt() {
        std::lock_guard<std::mutex> guard(mutex);
        return CanInteractivePromptLocked();
    }
    bool CanMatchLocked() const {
        return !passThrough && settings.enabled &&
               (store.status == StoreStatus::Ready || store.status == StoreStatus::Empty) &&
               (!candidates.empty() || CanInteractivePromptLocked());
    }
    bool CanMatch() {
        std::lock_guard<std::mutex> guard(mutex);
        return CanMatchLocked();
    }
    bool CanRetry(ark::Error error, const ark::FileItem *item) {
        if (!item || !canResume.load() || preflight.load() || exhausted.load() || canceled.load() ||
            (error != ark::CrcError && error != ark::PasswordOrData))
            return false;
        std::lock_guard<std::mutex> guard(mutex);
        if (!CanMatchLocked())
            return false;
        auto plan = plans.find(item);
        if (plan != plans.end()) {
            if ((plan->second.last >= 0 || plan->second.last == -2) &&
                (plan->second.next < candidates.size() || CanInteractivePromptLocked()))
                return true;
            return !plan->second.implicitDiskRetried && plan->second.implicitCacheRetry &&
                   plan->second.offeredCount == 0;
        }
        return (attempts.load() > 0 || ArchiveEncrypted()) &&
               (!candidates.empty() || CanInteractivePromptLocked());
    }
    bool MarkExhaustedIfNoMoreCandidates(const ark::FileItem *item) {
        if (!item)
            return false;
        std::lock_guard<std::mutex> guard(mutex);
        auto found = plans.find(item);
        if (found == plans.end())
            return false;
        auto &plan = found->second;
        if ((plan.last >= 0 || plan.last == -2) &&
            plan.next >= candidates.size() && !CanInteractivePromptLocked()) {
            plan.ClearPending();
            plan.confirmed = -1;
            exhausted = true;
            return true;
        }
        return false;
    }
    ark::Error RawError() {
        return ark::Method<ark::Error(WINAPI *)(void *)>(original, 36)(object);
    }
    void SyncHadDataErrorLocked() {
        hadDataError = archiveDataError.load() || !dataErrorItems.empty();
    }
    void MarkDataErrorLocked(const ark::FileItem *item) {
        if (item) {
            dataErrorItems.insert(item);
            SyncHadDataErrorLocked();
        } else {
            archiveDataError = true;
            hadDataError = true;
        }
    }
    void VerificationFailed(ark::Error error, const ark::FileItem *item) {
        verificationError = error;
        if (error != ark::CrcError && error != ark::PasswordOrData)
            return;
        if (!item)
            return;
        std::lock_guard<std::mutex> guard(mutex);
        MarkDataErrorLocked(item);
        auto found = plans.find(item);
        if (found == plans.end()) {
            if ((attempts.load() > 0 || ArchiveEncrypted()) && CanMatchLocked()) {
                auto &plan = plans[item];
                plan.implicitCacheRetry = true;
                ambiguous = true;
            }
            return;
        }
        auto &plan = found->second;
        if (plan.last < 0 && plan.last != -2)
            return;
        plan.confirmed = -1;
        if (plan.next >= candidates.size() && !CanInteractivePromptLocked()) {
            exhausted = true;
        } else if (plan.lastVerificationRetry != plan.offeredCount) {
            plan.lastVerificationRetry = plan.offeredCount;
            ambiguous = true;
        }
    }
    void RejectChangedOutput() {
        outputChanged = true;
        canceled = true;
        recycleBlocked = true;
    }
    ark::Error FailureCode() {
        if (canceled)
            return ark::Canceled;
        if (exhausted)
            return hadDataError ? ark::PasswordOrData : ark::PasswordWrong;
        if (auto code = terminalError.load())
            return code;
        if (auto code = verificationError.load())
            return code;
        if (auto code = RawError())
            return code;
        return lastError ? lastError.load() : ark::CannotOpen;
    }
    void ClearEnginePassword() {
        ark::Method<void(WINAPI *)(void *, const wchar_t *)>(original, 11)(object, nullptr);
    }
    void ResetOffers() {
        std::lock_guard<std::mutex> guard(mutex);
        for (auto &p : plans)
            p.second.confirmedOffered = false;
    }
    void Reset(const wchar_t *file, bool nativeOnly = false) {
        FinishBeforeOpen();
        currentItems.erase(this);
        {
            std::lock_guard<std::mutex> guard(mutex);
            path = file ? file : L"（内存中的压缩包）";
            if (extractionDepth == 0 && eventObjects.size() > 1) {
                auto latest = std::move(eventObjects.back());
                eventObjects.clear();
                eventObjects.push_back(std::move(latest));
            }
            observedSources.clear();
            usedSources.clear();
            requiredItems.clear();
            writtenItems.clear();
            successfulItems.clear();
            skippedItems.clear();
            retryItems.clear();
            dataErrorItems.clear();
            outputPaths.clear();
            outputOwners.clear();
            retryOutputs.clear();
            plans.clear();
            ClearPreferredPasswordLocked();
            selection.clear();
            reported = false;
        }
        recycleBlocked = false;
        canResume = false;
        rootObservedAtOpen = file && ObserveSource(file, true);
        attempts = 0;
        completed = 0;
        openingAttempts = 0;
        passThrough = nativeOnly;
        exhausted = false;
        canceled = false;
        promptCanceled = false;
        ambiguous = false;
        hadDataError = false;
        archiveDataError = false;
        outputChanged = false;
        terminalError = verificationError = 0;
        lastError = 0;
        overrideError = 0;
        openingRejected = false;
        explicitOpenTry = false;
        Refresh();
    }
    void Record(bool success, bool opening) {
        if (passThrough)
            return;
        if (success && attempts.load() == 0)
            return;
        if (!success && attempts.load() == 0 && !outputChanged && !exhausted && !promptCanceled)
            return;
        Result result;
        bool shouldNotify = false;
        {
            std::lock_guard<std::mutex> guard(mutex);
            if (reported || !settings.enabled)
                return;
            result.archive = path.empty() ? L"（未能识别名称的压缩包）" : path;
            result.error = success ? 0 : FailureCode();
            result.attempts = attempts;
            result.savedCount = store.passwords.size();
            result.completedFiles = completed;
            result.opening = opening;
            if (success)
                result.outcome = !opening && !skippedItems.empty() ? L"skipped_items" : L"success";
            else if (outputChanged) {
                result.outcome = L"output_changed";
                result.error = HRESULT_FROM_WIN32(ERROR_FILE_INVALID);
            } else if (exhausted)
                result.outcome = hadDataError ? L"password_or_data_error" : L"passwords_exhausted";
            else if (canceled)
                result.outcome = L"canceled";
            else if (result.error == ark::CrcError || result.error == ark::PasswordOrData)
                result.outcome = attempts ? L"password_or_data_error" : L"data_error";
            else
                result.outcome = L"error";
            reported = true;
            shouldNotify = settings.notify && !success &&
                           (outputChanged || exhausted || (hadDataError && attempts.load() > 0));
        }
        RecordResult(result, shouldNotify);
    }
};
std::shared_ptr<Context> Find(void *object) {
    std::lock_guard<std::mutex> guard(contextMutex);
    auto p = contexts.find(object);
    return p == contexts.end() ? nullptr : p->second;
}
struct Activity {
    Activity() {
        OperationStarted();
    }
    ~Activity() {
        OperationFinished();
    }
};
// The backend dynamically casts output streams to its optional Ex interface.
// GNU C++ RTTI cannot be consumed by MSVC's __RTDynamicCast. Supply a valid
// single-class MSVC x64 descriptor for the public stream interface; the Ex cast
// correctly returns null and the backend uses the seven public methods.
// Layout reference: LLVM clang/lib/CodeGen/MicrosoftCXXABI.cpp (MS RTTI).
struct StreamRtti {
    struct Type {
        void *vtable;
        void *spare;
        char name[32];
    } type{};
    struct Base {
        int type, count, mdisp, pdisp, vdisp, attributes, hierarchy;
    } base{};
    int bases[1]{};
    struct Hierarchy {
        int signature, attributes, count, bases;
    } hierarchy{};
    struct Locator {
        int signature, offset, constructorOffset, type, hierarchy, self;
    } locator{};
    void *table[8]{};
};
StreamRtti streamRtti;
INIT_ONCE streamOnce = INIT_ONCE_STATIC_INIT;
BOOL CALLBACK InitStreamRtti(PINIT_ONCE, void *input, void **) {
    HMODULE moduleBase = ownModule;
    if (!moduleBase)
        GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                           (LPCWSTR)&InitStreamRtti, &moduleBase);
    if (!moduleBase)
        moduleBase = GetModuleHandleW(nullptr);
    auto rva = [&](const void *p) { return (int)((const BYTE *)p - (const BYTE *)moduleBase); };
    strcpy(streamRtti.type.name, ".?AUIArkSimpleOutStream@@");
    streamRtti.base = {rva(&streamRtti.type), 0, 0, -1, 0, 0x40, rva(&streamRtti.hierarchy)};
    streamRtti.bases[0] = rva(&streamRtti.base);
    streamRtti.hierarchy = {0, 0, 1, rva(&streamRtti.bases)};
    streamRtti.locator = {
        1, 0, 0, rva(&streamRtti.type), rva(&streamRtti.hierarchy), rva(&streamRtti.locator)};
    streamRtti.table[0] = &streamRtti.locator;
    std::copy_n(*(void ***)input, 7, streamRtti.table + 1);
    return TRUE;
}
struct DiscardOutput : ark::Output {
    DiscardOutput() {
        InitOnceExecuteOnce(&streamOnce, InitStreamRtti, this, nullptr);
        *(void ***)this = streamRtti.table + 1;
    }
    int WINAPI Open(const wchar_t *) override {
        return TRUE;
    }
    int WINAPI SetSize(std::int64_t n) override {
        return n >= 0;
    }
    int WINAPI Write(const void *, std::uint32_t) override {
        return TRUE;
    }
    int WINAPI Close() override {
        return TRUE;
    }
    int WINAPI CreateFolder(const wchar_t *) override {
        return TRUE;
    }
    std::int64_t WINAPI SetPos(std::int64_t n) override {
        return n;
    }
    const wchar_t *WINAPI GetFilePathName() const override {
        return L"";
    }
};
struct EventProxy : ark::Events {
    Context *context;
    ark::Events *target;
    EventProxy(Context *c, ark::Events *t) : context(c), target(t) {}
    struct OutputName : ark::SetString {
        ark::SetString *destination;
        std::wstring name;
        OutputName(ark::SetString *d, const wchar_t *p) : destination(d), name(p ? p : L"") {}
        void WINAPI Set(const wchar_t *value) override {
            name = value ? value : L"";
            if (destination)
                destination->Set(value);
        }
    };
    void WINAPI OpeningVolume(const char *a, const wchar_t *w, int n, int &stop) override {
        if (w) {
            Trace(L"VOLUME_OPEN " + std::wstring(w));
            context->ObserveSource(w);
        } else if (a) {
            int size = MultiByteToWideChar(CP_ACP, 0, a, -1, nullptr, 0);
            if (size > 0) {
                std::wstring name((size_t)size, L'\0');
                if (MultiByteToWideChar(CP_ACP, 0, a, -1, name.data(), size) > 0)
                    context->ObserveSource(name.c_str());
            }
        }
        if (target)
            target->OpeningVolume(a, w, n, stop);
    }
    void WINAPI Opening(const ark::FileItem *item, float p, int &stop) override {
        if (target)
            target->Opening(item, p, stop);
    }
    void WINAPI StartFile(const ark::FileItem *item, int &stop, int &all, int index, const wchar_t *path,
                          ark::SetString *changed) override {
        currentItems[context] = item;
        if (context->preflight && item) {
            bool clearImplicitCache = false;
            {
                std::lock_guard<std::mutex> guard(context->mutex);
                auto plan = context->plans.find(item);
                clearImplicitCache =
                    plan != context->plans.end() && plan->second.implicitCacheRetry &&
                    plan->second.offeredCount == 0;
            }
            if (clearImplicitCache)
                context->ClearEnginePassword();
        }
        if (!context->preflight) {
            OutputName output(changed, path);
            if (target)
                target->StartFile(item, stop, all, index, path, changed ? &output : nullptr);
            std::lock_guard<std::mutex> guard(context->mutex);
            auto retry = context->retryOutputs.find(item);
            if (retry != context->retryOutputs.end() && !stop && !all) {
                const auto &snapshot = retry->second;
                bool redirect = !SameOutputPath(output.name, snapshot.path);
                // For a missing retry destination, CREATE_NEW both checks the
                // expected absence and takes ownership. Never adopt a new arrival.
                bool owned = WithinOutputRoot(context->outputRoot, snapshot.path) && (!redirect || changed) &&
                             (snapshot.existed ? SameOutput(snapshot)
                                               : ReserveNewOutput(snapshot.path, context->outputOwners[item]));
                if (!owned) {
                    context->RejectChangedOutput();
                    all = TRUE;
                } else if (redirect)
                    output.Set(snapshot.path.c_str());
            }
            context->outputPaths[item] = output.name;
            if (stop) context->skippedItems.insert(item);
            DWORD attributes = FileItemAttributes(item);
            if (!stop && !all && item && !(attributes & FILE_ATTRIBUTE_DIRECTORY) &&
                context->canResume && retry == context->retryOutputs.end() &&
                WithinOutputRoot(context->outputRoot, output.name)) {
                OutputOwner owner;
                if (ReserveOutput(output.name, owner, context->outputRoot))
                    context->outputOwners[item] = std::move(owner);
            }
        }
        if (!context->preflight && (stop || all))
            context->recycleBlocked = true;
        if (all)
            context->canceled = true;
    }
    void WINAPI ProgressFile(const ark::Progress *info, int &stop, int &all) override {
        // Native progress also carries the existing Cancel button's state.
        if (target)
            target->ProgressFile(info, stop, all);
        if (all || (stop && context->preflight))
            context->canceled = true;
        if (stop && !context->preflight) {
            context->recycleBlocked = true;
            auto file = currentItems.find(context);
            if (file != currentItems.end()) {
                std::lock_guard<std::mutex> guard(context->mutex);
                context->skippedItems.insert(file->second);
            }
        }
    }
    void WINAPI CompleteFile(const ark::Progress *info, ark::Error error) override {
        auto item = currentItems.find(context);
        const ark::FileItem *key = item == currentItems.end() ? nullptr : item->second;
        // The native completion callback may re-enter the adapter. Do not keep
        // a thread-local map iterator alive across that callback.
        if (item != currentItems.end())
            currentItems.erase(item);
        if (error == 0) {
            std::lock_guard<std::mutex> guard(context->mutex);
            auto p = context->plans.find(key);
            if (p != context->plans.end()) {
                if (p->second.last == -2 && !p->second.pendingManualPassword.empty()) {
                    int adopted = context->AdoptManualPasswordLocked(p->second.pendingManualPassword);
                    p->second.ClearPending();
                    if (adopted >= 0) {
                        p->second.last = adopted;
                        p->second.next = context->candidates.size();
                    }
                }
                if (p->second.last >= 0)
                    p->second.confirmed = p->second.last;
            }
            if (key && context->dataErrorItems.erase(key) > 0)
                context->SyncHadDataErrorLocked();
            if (key)
                context->retryOutputs.erase(key);
        } else {
            std::lock_guard<std::mutex> guard(context->mutex);
            if (error == ark::CrcError || error == ark::PasswordOrData)
                context->MarkDataErrorLocked(key);
            auto p = context->plans.find(key);
            if (p != context->plans.end())
                p->second.ClearPending();
        }
        bool retry = context->CanRetry(error, key);
        if (error && context->preflight)
            context->VerificationFailed(error, key);
        if (!context->preflight && !retry &&
            (error == ark::CrcError || error == ark::PasswordOrData) &&
            context->MarkExhaustedIfNoMoreCandidates(key)) {
            context->lastError = ark::PasswordOrData;
        }
        if (retry) {
            std::lock_guard<std::mutex> guard(context->mutex);
            context->retryItems.insert(key);
        }
        if (!context->preflight && !retry) {
            if (error && error != ark::UserSkip)
                context->terminalError = error;
            if (error != 0)
                context->recycleBlocked = true;
            if (error == ark::UserSkip && key) {
                std::lock_guard<std::mutex> guard(context->mutex);
                context->skippedItems.insert(key);
            } else if (error == 0) {
                std::lock_guard<std::mutex> guard(context->mutex);
                if (key && context->settings.recycle && context->requiredItems.count(key))
                    context->writtenItems.insert(key);
                context->successfulItems.insert(key);
                context->completed++;
            }
            if (target)
                target->CompleteFile(info, error);
        }
    }
    void WINAPI OnError(ark::Error error, const ark::FileItem *item, int warning, int &stop) override {
        if (!item) {
            auto current = currentItems.find(context);
            if (current != currentItems.end())
                item = current->second;
        }
        if (context->CanRetry(error, item)) {
            std::lock_guard<std::mutex> guard(context->mutex);
            context->retryItems.insert(item);
            context->MarkDataErrorLocked(item);
            stop = TRUE;
            return;
        }
        if (!context->preflight && (error == ark::CrcError || error == ark::PasswordOrData)) {
            {
                std::lock_guard<std::mutex> guard(context->mutex);
                context->MarkDataErrorLocked(item);
            }
            if (context->MarkExhaustedIfNoMoreCandidates(item)) {
                context->lastError = ark::PasswordOrData;
                stop = TRUE;
                return;
            }
        }
        if (!context->preflight && error && !warning && error != ark::UserSkip)
            context->terminalError = error;
        if (!context->preflight && error)
            context->recycleBlocked = true;
        context->lastError = error;
        if (error == ark::CrcError || error == ark::PasswordOrData) {
            std::lock_guard<std::mutex> guard(context->mutex);
            context->MarkDataErrorLocked(item);
        }
        if (error == ark::Canceled && !context->exhausted)
            context->canceled = true;
        if (context->preflight) {
            if (error)
                context->VerificationFailed(error, item);
            stop = TRUE;
            return;
        }
        if (context->exhausted || context->promptCanceled) {
            stop = TRUE;
            return;
        }
        if (target)
            target->OnError(error, item, warning, stop);
    }
    void WINAPI VolumeChanged(const wchar_t *p) override {
        context->ObserveSource(p, true);
        if (p)
            Trace(L"VOLUME_READ " + std::wstring(p));
        if (target)
            target->VolumeChanged(p);
    }
    void WINAPI AskOverwrite(const ark::FileItem *item, const wchar_t *path, int &mode,
                             ark::SetString *changed) override {
        if (context->preflight) {
            mode = 0;
            return;
        }
        {
            std::lock_guard<std::mutex> guard(context->mutex);
            auto owner = context->outputOwners.find(item);
            if (owner != context->outputOwners.end() && owner->second.placeholder && path &&
                SameOutputPath(path, owner->second.first.path) && SameOutput(owner->second.first)) {
                if (!WithinOutputRoot(context->outputRoot, path)) {
                    context->RejectChangedOutput();
                    mode = 3;
                    return;
                }
                mode = 0;
                return;
            }
            auto retry = context->retryOutputs.find(item);
            if (retry != context->retryOutputs.end()) {
                mode = retry->second.existed && path &&
                               WithinOutputRoot(context->outputRoot, path) &&
                               SameOutputPath(path, retry->second.path) && SameOutput(retry->second)
                           ? 0
                           : 3;
                if (mode == 3)
                    context->RejectChangedOutput();
                return;
            }
        }
        OutputName output(changed, path);
        if (target)
            target->AskOverwrite(item, path, mode, changed ? &output : nullptr);
        {
            std::lock_guard<std::mutex> guard(context->mutex);
            context->outputPaths[item] = output.name;
            if (mode == 1 || mode == 3) {
                context->skippedItems.insert(item);
            } else if (context->canResume && WithinOutputRoot(context->outputRoot, output.name)) {
                auto oldOwnerIt = context->outputOwners.find(item);
                if (oldOwnerIt == context->outputOwners.end() ||
                    !SameOutputPath(oldOwnerIt->second.first.path, output.name)) {
                    OutputOwner owner;
                    if (ReserveOutput(output.name, owner, context->outputRoot)) {
                        if (oldOwnerIt != context->outputOwners.end()) {
                            RemoveEmptyReservation(oldOwnerIt->second);
                            oldOwnerIt->second = std::move(owner);
                        } else {
                            context->outputOwners.emplace(item, std::move(owner));
                        }
                    } else if (oldOwnerIt != context->outputOwners.end()) {
                        RemoveEmptyReservation(oldOwnerIt->second);
                        context->outputOwners.erase(oldOwnerIt);
                    }
                }
            }
        }
        if (mode == 1 || mode == 3)
            context->recycleBlocked = true;
        if (mode == 3)
            context->canceled = true;
    }
    void WINAPI AskPassword(const ark::FileItem *item, int why, int &answer,
                            ark::SetString *destination) override {
        if (context->explicitOpenTry.load()) {
            answer = 1;
            return;
        }
        if (!context->CanMatch()) {
            if (target)
                target->AskPassword(item, why, answer, destination);
            return;
        }
        try {
            ScopedZeroWString chosen;
            bool needPrompt = false;
            PromptRequest promptRequest;
            const ark::FileItem *key = item;
            if (!key) {
                auto current = currentItems.find(context);
                if (current != currentItems.end())
                    key = current->second;
            }
            {
                std::lock_guard<std::mutex> guard(context->mutex);
                if (context->canceled.load() || context->exhausted.load()) {
                    answer = 1;
                    return;
                }
                auto &plan = context->plans[key];
                int index = -1;
                bool usingConfirmed = false;
                if (plan.confirmed >= 0 && !plan.confirmedOffered &&
                    (size_t)plan.confirmed < context->candidates.size()) {
                    index = plan.confirmed;
                    plan.confirmedOffered = true;
                    usingConfirmed = true;
                } else if (why == 1) {
                    plan.confirmed = -1;
                    plan.ClearPending();
                }
                if (index < 0) {
                    if (plan.next < context->candidates.size()) {
                        index = (int)plan.next++;
                    } else if (context->CanInteractivePromptLocked()) {
                        needPrompt = true;
                        promptRequest.archivePath = context->path;
                        promptRequest.triedCount = plan.offeredCount;
                        promptRequest.retryAfterFailure = plan.manualPrompted;
                        promptRequest.crcAmbiguous =
                            context->archiveDataError.load() || context->dataErrorItems.count(key) > 0;
                    } else {
                        plan.ClearPending();
                        context->exhausted = true;
                        context->lastError = ark::PasswordWrong;
                        answer = 1;
                        Trace(L"PASSWORDS_EXHAUSTED " + context->path);
                        return;
                    }
                }
                if (!needPrompt) {
                    plan.last = index;
                    if (!usingConfirmed) {
                        plan.offeredCount++;
                        context->attempts++;
                    }
                    const auto &cand = context->candidates[(size_t)index];
                    chosen.value = cand.password;
                    Trace(cand.savedIndex >= 0
                              ? (usingConfirmed ? L"REUSE_SAVED index=" + std::to_wstring(cand.savedIndex + 1)
                                                : L"TRY_SAVED index=" + std::to_wstring(cand.savedIndex + 1))
                              : (usingConfirmed ? L"REUSE_SESSION_MANUAL" : L"TRY_SESSION_MANUAL"));
                }
            }
            if (needPrompt) {
                auto response = PromptForPassword(promptRequest);
                std::lock_guard<std::mutex> guard(context->mutex);
                auto &plan = context->plans[key];
                if (context->canceled.load()) {
                    response.Clear();
                    plan.ClearPending();
                    answer = 1;
                    return;
                }
                if (response.action == PromptAction::Submitted && !response.password.empty()) {
                    if (response.skipRemaining)
                        skipRemainingPrompts = true;
                    plan.pendingManualPassword = std::move(response.password);
                    plan.last = -2;
                    plan.offeredCount++;
                    plan.manualPrompted = true;
                    chosen.value = plan.pendingManualPassword;
                    context->attempts++;
                    Trace(L"TRY_MANUAL");
                } else {
                    plan.ClearPending();
                    if (response.skipRemaining) {
                        skipRemainingPrompts = true;
                        context->exhausted = true;
                        context->lastError = ark::PasswordWrong;
                    } else if (response.action == PromptAction::Canceled) {
                        context->promptCanceled = true;
                        context->canceled = true;
                        context->recycleBlocked = true;
                        context->lastError = ark::Canceled;
                    } else {
                        context->exhausted = true;
                        context->lastError = ark::PasswordWrong;
                    }
                    answer = 1;
                    Trace(response.skipRemaining ? L"PASSWORDS_EXHAUSTED " + context->path
                                                 : L"MANUAL_PROMPT_SKIPPED " + context->path);
                    return;
                }
            }
            if (!destination) {
                chosen.Clear();
                answer = 1;
                return;
            }
            destination->Set(chosen.value.c_str());
            chosen.Clear();
            answer = 0;
        } catch (...) {
            if (target)
                target->AskPassword(item, why, answer, destination);
        }
    }
};
int WINAPI SetEventHook(void *object, ark::Events *events) {
    auto c = Find(object);
    if (!c)
        return FALSE;
    try {
        auto proxy = std::make_unique<EventProxy>(c.get(), events);
        auto pointer = proxy.get();
        int ret = ark::Method<int(WINAPI *)(void *, ark::Events *)>(c->original, 35)(object, pointer);
        if (ret) {
            std::lock_guard<std::mutex> guard(c->mutex);
            c->eventObjects.push_back(std::move(proxy));
        }
        return ret;
    } catch (...) {
        return FALSE;
    }
}
void WINAPI ReleaseHook(void *object) {
    std::shared_ptr<Context> c;
    {
        std::lock_guard<std::mutex> guard(contextMutex);
        auto p = contexts.find(object);
        if (p == contexts.end())
            return;
        c = p->second;
        contexts.erase(p);
    }
    *(void ***)object = c->original;
    ark::Method<void(WINAPI *)(void *)>(c->original, 0)(object);
    c->FinishRecycle(true);
    c->ClearPreferredPassword();
    c->ClearCandidates();
    {
        std::lock_guard<std::mutex> guard(c->mutex);
        c->store.Clear();
    }
    currentItems.erase(c.get());
    Trace(L"CONTEXT_RELEASED");
}
ark::Error WINAPI ErrorHook(void *object) {
    auto c = Find(object);
    return c ? (c->overrideError.load() ? c->overrideError.load() : c->RawError()) : ark::CannotOpen;
}
void WINAPI CloseHook(void *object) {
    auto c = Find(object);
    if (!c)
        return;
    ark::Method<void(WINAPI *)(void *)>(c->original, 6)(object);
    c->FinishRecycle(true);
}
int OpenWithRetry(const std::shared_ptr<Context> &c, const wchar_t *file,
                  const std::function<int()> &firstOpen,
                  const std::function<int(const wchar_t *)> &openWide) {
    Activity activity;
    c->Reset(file);
    std::wstring archivePath;
    {
        std::lock_guard<std::mutex> guard(c->mutex);
        archivePath = c->path;
    }
    Trace(L"OPEN " + archivePath);
    int result = firstOpen();
    struct ExplicitOpenScope {
        std::atomic<bool> &flag;
        explicit ExplicitOpenScope(std::atomic<bool> &f) : flag(f) {
            flag.store(true);
        }
        ~ExplicitOpenScope() {
            flag.store(false);
        }
    };
    if (!result && c->CanMatch()) {
        for (;;) {
            auto error = c->RawError();
            c->lastError = error;
            if (error == ark::CrcError || error == ark::PasswordOrData) {
                std::lock_guard<std::mutex> guard(c->mutex);
                c->MarkDataErrorLocked(nullptr);
            }
            if (!ark::PasswordError(error) || c->exhausted || c->canceled)
                break;
            ScopedZeroWString candidate;
            int candSavedIndex = -1;
            {
                std::lock_guard<std::mutex> guard(c->mutex);
                auto &plan = c->plans[nullptr];
                if (plan.next >= c->candidates.size())
                    break;
                auto index = plan.next++;
                plan.last = (int)index;
                plan.offeredCount++;
                const auto &cand = c->candidates[index];
                candidate.value = cand.password;
                candSavedIndex = cand.savedIndex;
                c->attempts++;
                Trace(candSavedIndex >= 0
                          ? L"TRY_SAVED index=" + std::to_wstring(candSavedIndex + 1) + L" opening"
                          : L"TRY_SESSION_MANUAL opening");
            }
            {
                ExplicitOpenScope explicitTry(c->explicitOpenTry);
                result = openWide(candidate.value.c_str());
            }
            if (result) {
                std::lock_guard<std::mutex> guard(c->mutex);
                c->preferredPassword = candidate.value;
            }
            candidate.Clear();
            if (result)
                break;
        }
        if (!result && ark::PasswordError(c->RawError()) && !c->exhausted && !c->canceled) {
            if (!c->CanInteractivePrompt()) {
                c->exhausted = true;
            } else {
                bool retryAfterFailure = false;
                for (;;) {
                    auto error = c->RawError();
                    c->lastError = error;
                    if (error == ark::CrcError || error == ark::PasswordOrData) {
                        std::lock_guard<std::mutex> guard(c->mutex);
                        c->MarkDataErrorLocked(nullptr);
                    }
                    if (!ark::PasswordError(error))
                        break;
                    PromptRequest req{archivePath, c->attempts.load(), retryAfterFailure,
                                      c->archiveDataError.load()};
                    auto response = PromptForPassword(req);
                    if (response.action != PromptAction::Submitted || response.password.empty()) {
                        if (response.skipRemaining) {
                            skipRemainingPrompts = true;
                            c->exhausted = true;
                        } else if (response.action == PromptAction::Canceled) {
                            c->promptCanceled = true;
                            c->canceled = true;
                        } else {
                            c->exhausted = true;
                        }
                        break;
                    }
                    if (response.skipRemaining)
                        skipRemainingPrompts = true;
                    retryAfterFailure = true;
                    c->attempts++;
                    Trace(L"TRY_MANUAL opening");
                    {
                        ExplicitOpenScope explicitTry(c->explicitOpenTry);
                        result = openWide(response.password.c_str());
                    }
                    if (result) {
                        std::lock_guard<std::mutex> guard(c->mutex);
                        c->preferredPassword = response.password;
                        int idx = c->AdoptManualPasswordLocked(response.password);
                        auto &plan = c->plans[nullptr];
                        plan.last = idx;
                        plan.confirmed = idx;
                        plan.next = c->candidates.size();
                        plan.offeredCount++;
                        break;
                    }
                    if (skipRemainingPrompts.load() && ark::PasswordError(c->RawError())) {
                        c->exhausted = true;
                        break;
                    }
                }
            }
        }
    }
    if (result) {
        std::lock_guard<std::mutex> guard(c->mutex);
        auto it = c->plans.find(nullptr);
        if (it != c->plans.end()) {
            auto &plan = it->second;
            if (plan.last == -2 && !plan.pendingManualPassword.empty()) {
                int idx = c->AdoptManualPasswordLocked(plan.pendingManualPassword);
                if (c->preferredPassword.empty())
                    c->preferredPassword = plan.pendingManualPassword;
                plan.ClearPending();
                if (idx >= 0) {
                    plan.last = idx;
                    plan.confirmed = idx;
                    plan.next = c->candidates.size();
                }
            } else if (c->preferredPassword.empty() && plan.last >= 0 &&
                       (size_t)plan.last < c->candidates.size()) {
                c->preferredPassword = c->candidates[(size_t)plan.last].password;
                plan.confirmed = plan.last;
            }
        }
    }
    if (result)
        c->ObserveEngineSources();
    if (result)
        c->openingAttempts = c->attempts.load();
    Trace(result ? L"OPEN_SUCCEEDED" : L"OPEN_FAILED");
    if (!result) {
        // Tell the native host this archive was skipped, so it does not open an
        // extra password dialog after our saved-password list is exhausted.
        if (c->exhausted || c->promptCanceled) {
            c->overrideError = ark::Canceled;
            c->openingRejected = true;
        }
        c->Record(false, true);
    }
    return result;
}
int WINAPI OpenWHook(void *object, const wchar_t *path, const wchar_t *password) {
    auto c = Find(object);
    if (!c)
        return FALSE;
    auto open = ark::Method<int(WINAPI *)(void *, const wchar_t *, const wchar_t *)>(c->original, 4);
    return OpenWithRetry(
        c, path, [=] { return open(object, path, password); },
        [=](const wchar_t *p) { return open(object, path, p); });
}
int WINAPI OpenAHook(void *object, const char *path, const char *password) {
    auto c = Find(object);
    if (!c)
        return FALSE;
    auto openA = ark::Method<int(WINAPI *)(void *, const char *, const char *)>(c->original, 5);
    auto openW = ark::Method<int(WINAPI *)(void *, const wchar_t *, const wchar_t *)>(c->original, 4);
    std::wstring w;
    if (path && *path) {
        w = AnsiToWide(path);
        if (w.empty()) {
            c->Reset(nullptr, true);
            return openA(object, path, password);
        }
    }
    const wchar_t *widePath = path ? (*path ? w.c_str() : L"") : nullptr;
    return OpenWithRetry(
        c, widePath, [=] { return openA(object, path, password); },
        [=](const wchar_t *p) { return openW(object, widePath, p); });
}
bool Verify(const std::shared_ptr<Context> &c, const std::function<int(ark::Output *)> &verify) {
    struct Phase {
        Context &c;
        Phase(Context &value) : c(value) {
            c.preflight = true;
        }
        ~Phase() {
            c.preflight = false;
        }
    } phase(*c);
    for (;;) {
        c->ambiguous = false;
        c->verificationError = 0;
        c->ResetOffers();
        DiscardOutput discard;
        bool success = verify(&discard) != 0;
        if (c->canceled || c->exhausted)
            return false;
        if (!c->ambiguous)
            return success && !c->verificationError;
        Trace(L"RETRY_AFTER_PASSWORD_OR_CRC_ERROR");
        c->ClearEnginePassword();
    }
}
int WINAPI OpenStreamHook(void *o, void *stream, const wchar_t *password) {
    auto c = Find(o);
    if (!c)
        return FALSE;
    c->Reset(nullptr, true);
    return ark::Method<int(WINAPI *)(void *, void *, const wchar_t *)>(c->original, 2)(o, stream, password);
}
int WINAPI OpenBytesHook(void *o, unsigned char *bytes, int length, const wchar_t *password) {
    auto c = Find(o);
    if (!c)
        return FALSE;
    c->Reset(nullptr, true);
    return ark::Method<int(WINAPI *)(void *, unsigned char *, int, const wchar_t *)>(c->original, 3)(
        o, bytes, length, password);
}
int WINAPI AddSelectionHook(void *object, int index) {
    auto c = Find(object);
    if (!c)
        return FALSE;
    int before = ark::Method<int(WINAPI *)(void *)>(c->original, 31)(object);
    int result = ark::Method<int(WINAPI *)(void *, int)>(c->original, 29)(object, index);
    if (result) {
        int after = ark::Method<int(WINAPI *)(void *)>(c->original, 31)(object);
        std::lock_guard<std::mutex> guard(c->mutex);
        if (after > before &&
            std::find(c->selection.begin(), c->selection.end(), index) == c->selection.end())
            c->selection.push_back(index);
    }
    return result;
}
int WINAPI EncryptedHook(void *object) {
    auto c = Find(object);
    if (!c)
        return FALSE;
    int result = ark::Method<int(WINAPI *)(void *)>(c->original, 17)(object);
    auto hostBase = (uintptr_t)GetModuleHandleW(nullptr);
    auto retAddr = (uintptr_t)__builtin_return_address(0);
    // The native drag dispatcher asks for a password before it calls any
    // extraction method. Defer only that UI gate to the engine's password
    // callback. All ordinary encryption queries still return the real value.
    if (result && dragGateReturnRva != 0 && hostBase && retAddr >= hostBase &&
        retAddr - hostBase == dragGateReturnRva && !c->extractionDepth && !c->openingRejected) {
        c->Refresh();
        if (c->CanMatch()) {
            Trace(L"DRAG_PASSWORD_DEFERRED_TO_ENGINE");
            return FALSE;
        }
    }
    return result;
}
void WINAPI ClearSelectionHook(void *object) {
    auto c = Find(object);
    if (!c)
        return;
    ark::Method<void(WINAPI *)(void *)>(c->original, 30)(object);
    std::lock_guard<std::mutex> guard(c->mutex);
    c->selection.clear();
}
int Execute(const std::shared_ptr<Context> &c, void *object, const std::function<int()> &extract,
            const std::function<int(ark::Output *)> &verify, bool diskExtraction = false,
            bool selectedExtraction = false,
            const std::function<int(const std::vector<int> &)> &resume = {},
            const wchar_t *destination = nullptr) {
    if (!c)
        return FALSE;
    struct Depth {
        std::atomic<unsigned> &value;
        unsigned previous;
        Depth(std::atomic<unsigned> &v) : value(v), previous(v.fetch_add(1)) {}
        ~Depth() {
            value--;
        }
    } depth(c->extractionDepth);
    if (depth.previous || c->preflight || c->passThrough)
        return extract();
    // The host can still request extraction after a canceled Open. Never treat
    // this empty engine state as success (including native delete-after-extract).
    if (c->openingRejected)
        return FALSE;
    struct CurrentItemScope {
        Context *ctx;
        CurrentItemScope(Context *ptr) : ctx(ptr) {
            currentItems.erase(ctx);
        }
        ~CurrentItemScope() {
            currentItems.erase(ctx);
        }
    } itemScope(c.get());
    Activity activity;
    auto latestSettings = LoadSettings();
    PasswordStore latestStore;
    if (latestSettings.enabled)
        latestStore = ReadPasswordStore();
    c->completed = 0;
    c->canceled = false;
    c->promptCanceled = false;
    c->overrideError = 0;
    c->attempts = c->openingAttempts.exchange(0);
    c->lastError = 0;
    c->hadDataError = false;
    c->archiveDataError = false;
    c->outputChanged = false;
    c->terminalError = c->verificationError = 0;
    c->exhausted = false;
    bool enabledOrRecycle = false;
    bool doVerify = false;
    std::vector<int> selected;
    {
        std::lock_guard<std::mutex> guard(c->mutex);
        c->settings = latestSettings;
        c->store = std::move(latestStore);
        c->reported = false;
        c->BuildCandidatesLocked();
        enabledOrRecycle = c->settings.enabled || c->settings.recycle;
        doVerify = c->settings.verify;
        if (enabledOrRecycle) {
            c->plans.clear();
            c->successfulItems.clear();
            c->skippedItems.clear();
            c->retryItems.clear();
            c->dataErrorItems.clear();
            c->outputPaths.clear();
            c->outputOwners.clear();
            c->retryOutputs.clear();
            selected = c->selection;
        }
    }
    if (!enabledOrRecycle)
        return extract();
    int selectedCount = selectedExtraction ? ark::Method<int(WINAPI *)(void *)>(c->original, 31)(object) : 0;
    if (!selectedCount)
        selected.clear();
    const std::unordered_set<int> selectedIndices(selected.begin(), selected.end());
    c->PrepareRecycle(diskExtraction, selectedCount, selectedIndices);
    bool selectionKnown = !selectedExtraction || selectedCount == (int)selected.size();
    auto isEncrypted = ark::Method<int(WINAPI *)(void *)>(c->original, 17);
    bool encrypted = isEncrypted(object) != 0;
    std::wstring resolvedRoot = destination && *destination ? OutputPath(destination) : std::wstring{};
    bool canMatchNow = false;
    {
        std::lock_guard<std::mutex> guard(c->mutex);
        c->outputRoot = resolvedRoot;
        canMatchNow = c->CanMatchLocked();
    }
    c->canResume = bool(resume) && !resolvedRoot.empty() && selectionKnown && canMatchNow && encrypted;
    struct ResumeState {
        Context &c;
        bool isOuter;
        ~ResumeState() {
            c.canResume = false;
            std::lock_guard<std::mutex> guard(c.mutex);
            c.retryOutputs.clear();
            std::vector<std::wstring> createdDirs;
            for (const auto &entry : c.outputOwners) {
                if (!c.successfulItems.count(entry.first) &&
                    WithinOutputRoot(c.outputRoot, entry.second.first.path)) {
                    RemoveEmptyPlaceholderFile(entry.second);
                    createdDirs.insert(createdDirs.end(), entry.second.createdDirectories.begin(),
                                       entry.second.createdDirectories.end());
                }
            }
            if (!createdDirs.empty()) {
                std::sort(createdDirs.begin(), createdDirs.end(),
                          [](const std::wstring &a, const std::wstring &b) {
                              if (a.size() != b.size())
                                  return a.size() > b.size();
                              return a > b;
                          });
                createdDirs.erase(
                    std::unique(createdDirs.begin(), createdDirs.end(),
                                [](const std::wstring &a, const std::wstring &b) { return PathEquals(a, b); }),
                    createdDirs.end());
                for (const auto &dir : createdDirs)
                    RemoveDirectoryW(dir.c_str());
            }
            c.outputOwners.clear();
            c.outputRoot.clear();
            if (isOuter && c.eventObjects.size() > 1) {
                auto latest = std::move(c.eventObjects.back());
                c.eventObjects.clear();
                c.eventObjects.push_back(std::move(latest));
            }
        }
    } resumeState{*c, depth.previous == 0};
    auto restoreSelection = [&] {
        if (!selectedExtraction)
            return true;
        ark::Method<void(WINAPI *)(void *)>(c->original, 30)(object);
        for (int index : selected)
            if (!ark::Method<int(WINAPI *)(void *, int)>(c->original, 29)(object, index))
                return false;
        return true;
    };
    if (doVerify && canMatchNow && encrypted && selectionKnown) {
        Trace(L"VERIFY_BEFORE_EXTRACT");
        bool verified =
            Verify(c, [&](ark::Output *sink) { return restoreSelection() ? verify(sink) : FALSE; });
        // Multi-file extraction consumes the native selection. Replay it before
        // every validation pass and before writing, or an empty list means ALL.
        if (!restoreSelection()) {
            c->canceled = true;
            verified = false;
        }
        if (!verified || c->canceled) {
            c->canResume = false;
            c->overrideError = c->FailureCode();
            c->Record(false, false);
            return FALSE;
        }
    }
    c->ResetOffers();
    int result = extract();
    for (;;) {
        std::unordered_set<const ark::FileItem *> failed;
        {
            std::lock_guard<std::mutex> guard(c->mutex);
            if (c->retryItems.empty() || !c->canResume || c->canceled || c->exhausted || c->terminalError)
                break;
            failed = std::move(c->retryItems);
            c->retryItems.clear();
        }
        std::vector<int> remaining;
        int count = ark::Method<int(WINAPI *)(void *)>(c->original, 13)(object);
        bool verified = true;
        for (int index = 0; index < count; ++index) {
            if (selectedExtraction && !selectedIndices.empty() && !selectedIndices.count(index))
                continue;
            auto item =
                ark::Method<const ark::FileItem *(WINAPI *)(void *, int)>(c->original, 14)(object, index);
            if (!item)
                continue;
            bool alreadyDone = false;
            {
                std::lock_guard<std::mutex> guard(c->mutex);
                alreadyDone = c->successfulItems.count(item) || c->skippedItems.count(item);
            }
            if (alreadyDone)
                continue;
            remaining.push_back(index);
            if (!failed.count(item))
                continue;
            OutputSnapshot output;
            bool outputConfirmed = false;
            bool alreadyRetriedThisCandidate = false;
            {
                std::lock_guard<std::mutex> guard(c->mutex);
                auto name = c->outputPaths.find(item);
                auto owner = c->outputOwners.find(item);
                outputConfirmed = name != c->outputPaths.end() && owner != c->outputOwners.end() &&
                                  CaptureFailedOutput(owner->second, name->second, output);
                if (outputConfirmed) {
                    auto &plan = c->plans[item];
                    if (plan.offeredCount == 0) {
                        if (plan.implicitDiskRetried) {
                            alreadyRetriedThisCandidate = true;
                        } else {
                            plan.implicitDiskRetried = true;
                            plan.implicitCacheRetry = true;
                            plan.confirmed = -1;
                        }
                    } else if (plan.lastDiskRetry == plan.offeredCount) {
                        alreadyRetriedThisCandidate = true;
                    } else {
                        plan.lastDiskRetry = plan.offeredCount;
                        plan.confirmed = -1;
                    }
                }
            }
            // Retry either the exact partial output or a path the decoder has
            // removed. Both states must remain unchanged through validation.
            if (!outputConfirmed) {
                Trace(L"RETRY_OUTPUT_UNCONFIRMED");
                c->RejectChangedOutput();
                verified = false;
                break;
            }
            if (alreadyRetriedThisCandidate) {
                c->terminalError = ark::PasswordOrData;
                verified = false;
                break;
            }
            c->ClearEnginePassword();
            Trace(L"VERIFY_FAILED_ITEM_ONLY index=" + std::to_wstring(index));
            if (!output.existed)
                Trace(L"RETRY_REMOVED_OUTPUT");
            verified = Verify(c, [&](ark::Output *sink) {
                return ark::Method<int(WINAPI *)(void *, int, ark::Output *)>(c->original, 25)(object, index,
                                                                                               sink);
            });
            if (!verified)
                break;
            std::lock_guard<std::mutex> guard(c->mutex);
            c->retryOutputs[item] = std::move(output);
        }
        if (!verified || remaining.empty()) {
            result = FALSE;
            break;
        }
        c->ResetOffers();
        Trace(L"RESUME_UNFINISHED_ITEMS count=" + std::to_wstring(remaining.size()));
        result = resume(remaining);
    }
    c->canResume = false;
    {
        std::lock_guard<std::mutex> guard(c->mutex);
        c->retryOutputs.clear();
        if (selectedExtraction && !ark::Method<int(WINAPI *)(void *)>(c->original, 31)(object))
            c->selection.clear();
    }
    Trace(L"EXTRACT_RETURN " + std::to_wstring(result));
    if (!result || c->canceled || c->exhausted || c->terminalError) {
        result = FALSE;
        c->overrideError = c->FailureCode();
    }
    c->Record(result != 0, false);
    if (diskExtraction)
        c->QueueRecycle(result != 0);
    return result;
}
// Slots inside overloaded groups are in MSVC order, deliberately independent
// of the C++ compiler used to build this proxy (including Zig/Clang).
int ResumeTo(const std::shared_ptr<Context> &c, const wchar_t *path, const wchar_t *remove,
             const std::vector<int> &indices, bool preservePending) {
    auto clear = ark::Method<void(WINAPI *)(void *)>(c->original, 30);
    auto add = ark::Method<int(WINAPI *)(void *, int)>(c->original, 29);
    std::vector<int> saved;
    if (preservePending) {
        int count = ark::Method<int(WINAPI *)(void *)>(c->original, 31)(c->object);
        std::lock_guard<std::mutex> guard(c->mutex);
        if (count && count != (int)c->selection.size())
            return FALSE;
        if (count)
            saved = c->selection;
    }
    auto select = [&](const std::vector<int> &items) {
        clear(c->object);
        {
            std::lock_guard<std::mutex> guard(c->mutex);
            c->selection.clear();
        }
        for (int index : items) {
            if (!add(c->object, index)) {
                clear(c->object);
                return false;
            }
        }
        std::lock_guard<std::mutex> guard(c->mutex);
        c->selection = items;
        return true;
    };
    int result = FALSE;
    if (select(indices))
        result = ark::Method<int(WINAPI *)(void *, const wchar_t *, const wchar_t *)>(c->original, 33)(
            c->object, path, remove);
    // An all-files operation borrows the native selection. A selected-files
    // operation consumes it. Never expose a half-built internal retry list.
    return select(saved) ? result : FALSE;
}
int WINAPI AllWHook(void *o, const wchar_t *path, const wchar_t *remove) {
    auto c = Find(o);
    if (!c)
        return FALSE;
    return Execute(
        c, o,
        [=] {
            return ark::Method<int(WINAPI *)(void *, const wchar_t *, const wchar_t *)>(c->original,
                                                                                        22)(o, path, remove);
        },
        [=](ark::Output *sink) {
            return ark::Method<int(WINAPI *)(void *, ark::Output *, const wchar_t *)>(c->original,
                                                                                      21)(o, sink, remove);
        },
        true, false, [=](const std::vector<int> &indices) { return ResumeTo(c, path, remove, indices, true); }, path);
}
int WINAPI AllAHook(void *o, const char *path, const wchar_t *remove) {
    auto c = Find(o);
    if (!c)
        return FALSE;
    std::wstring widePath = AnsiToWide(path);
    std::function<int(const std::vector<int> &)> resume;
    if (!widePath.empty())
        resume = [=](const std::vector<int> &indices) {
            return ResumeTo(c, widePath.c_str(), remove, indices, true);
        };
    return Execute(
        c, o,
        [=] {
            return ark::Method<int(WINAPI *)(void *, const char *, const wchar_t *)>(c->original, 23)(o, path,
                                                                                                      remove);
        },
        [=](ark::Output *sink) {
            return ark::Method<int(WINAPI *)(void *, ark::Output *, const wchar_t *)>(c->original,
                                                                                      21)(o, sink, remove);
        },
        true, false, resume, widePath.empty() ? nullptr : widePath.c_str());
}
int WINAPI AllStreamHook(void *o, ark::Output *stream, const wchar_t *remove) {
    auto c = Find(o);
    if (!c)
        return FALSE;
    return Execute(
        c, o,
        [=] {
            return ark::Method<int(WINAPI *)(void *, ark::Output *, const wchar_t *)>(c->original,
                                                                                      21)(o, stream, remove);
        },
        [=](ark::Output *sink) {
            return ark::Method<int(WINAPI *)(void *, ark::Output *, const wchar_t *)>(c->original,
                                                                                      21)(o, sink, remove);
        });
}
int WINAPI MultiWHook(void *o, const wchar_t *path, const wchar_t *remove) {
    auto c = Find(o);
    if (!c)
        return FALSE;
    return Execute(
        c, o,
        [=] {
            return ark::Method<int(WINAPI *)(void *, const wchar_t *, const wchar_t *)>(c->original,
                                                                                        33)(o, path, remove);
        },
        [=](ark::Output *sink) {
            return ark::Method<int(WINAPI *)(void *, ark::Output *)>(c->original, 32)(o, sink);
        },
        true, true, [=](const std::vector<int> &indices) { return ResumeTo(c, path, remove, indices, false); }, path);
}
int WINAPI MultiAHook(void *o, const char *path) {
    auto c = Find(o);
    if (!c)
        return FALSE;
    std::wstring widePath = AnsiToWide(path);
    std::function<int(const std::vector<int> &)> resume;
    if (!widePath.empty())
        resume = [=](const std::vector<int> &indices) {
            return ResumeTo(c, widePath.c_str(), nullptr, indices, false);
        };
    return Execute(
        c, o, [=] { return ark::Method<int(WINAPI *)(void *, const char *)>(c->original, 34)(o, path); },
        [=](ark::Output *sink) {
            return ark::Method<int(WINAPI *)(void *, ark::Output *)>(c->original, 32)(o, sink);
        },
        true, true, resume, widePath.empty() ? nullptr : widePath.c_str());
}
int WINAPI MultiStreamHook(void *o, ark::Output *stream) {
    auto c = Find(o);
    if (!c)
        return FALSE;
    return Execute(
        c, o, [=] { return ark::Method<int(WINAPI *)(void *, ark::Output *)>(c->original, 32)(o, stream); },
        [=](ark::Output *sink) {
            return ark::Method<int(WINAPI *)(void *, ark::Output *)>(c->original, 32)(o, sink);
        },
        false, true);
}
int WINAPI OneWHook(void *o, int index, const wchar_t *path) {
    auto c = Find(o);
    if (!c)
        return FALSE;
    return Execute(
        c, o,
        [=] {
            return ark::Method<int(WINAPI *)(void *, int, const wchar_t *)>(c->original, 27)(o, index, path);
        },
        [=](ark::Output *sink) {
            return ark::Method<int(WINAPI *)(void *, int, ark::Output *)>(c->original, 25)(o, index, sink);
        });
}
int WINAPI OneAHook(void *o, int index, const char *path) {
    auto c = Find(o);
    if (!c)
        return FALSE;
    return Execute(
        c, o,
        [=] {
            return ark::Method<int(WINAPI *)(void *, int, const char *)>(c->original, 26)(o, index, path);
        },
        [=](ark::Output *sink) {
            return ark::Method<int(WINAPI *)(void *, int, ark::Output *)>(c->original, 25)(o, index, sink);
        });
}
int WINAPI OneStreamHook(void *o, int index, ark::Output *stream) {
    auto c = Find(o);
    if (!c)
        return FALSE;
    return Execute(
        c, o,
        [=] {
            return ark::Method<int(WINAPI *)(void *, int, ark::Output *)>(c->original, 25)(o, index, stream);
        },
        [=](ark::Output *sink) {
            return ark::Method<int(WINAPI *)(void *, int, ark::Output *)>(c->original, 25)(o, index, sink);
        });
}
int WINAPI OneBufferHook(void *o, int index, unsigned char *data, int length) {
    auto c = Find(o);
    if (!c)
        return FALSE;
    return Execute(
        c, o,
        [=] {
            return ark::Method<int(WINAPI *)(void *, int, unsigned char *, int)>(c->original,
                                                                                 24)(o, index, data, length);
        },
        [=](ark::Output *sink) {
            return ark::Method<int(WINAPI *)(void *, int, ark::Output *)>(c->original, 25)(o, index, sink);
        });
}
int WINAPI OneAsHook(void *o, int index, const wchar_t *path, wchar_t *result, int length) {
    auto c = Find(o);
    if (!c)
        return FALSE;
    return Execute(
        c, o,
        [=] {
            return ark::Method<int(WINAPI *)(void *, int, const wchar_t *, wchar_t *, int)>(c->original, 28)(
                o, index, path, result, length);
        },
        [=](ark::Output *sink) {
            return ark::Method<int(WINAPI *)(void *, int, ark::Output *)>(c->original, 25)(o, index, sink);
        });
}

bool AttachContext(void *object, const ArkAbiInfo &abi, bool enableMatching = true) {
    auto c = std::make_shared<Context>();
    c->object = object;
    c->original = *(void ***)object;
    std::size_t slots = abi.valid ? abi.slotCount : ark::MinPublicSlots;
    c->storage.resize(slots + 1);
    std::copy_n(c->original - 1, slots + 1, c->storage.begin());
    c->settings = LoadSettings();
    c->passThrough = !enableMatching;
    auto table = c->storage.data() + 1;
    table[0] = (void *)&ReleaseHook;
    table[2] = (void *)&OpenStreamHook;
    table[3] = (void *)&OpenBytesHook;
    table[4] = (void *)&OpenWHook;
    table[5] = (void *)&OpenAHook;
    table[6] = (void *)&CloseHook;
    table[17] = (void *)&EncryptedHook;
    table[21] = (void *)&AllStreamHook;
    table[22] = (void *)&AllWHook;
    table[23] = (void *)&AllAHook;
    table[24] = (void *)&OneBufferHook;
    table[25] = (void *)&OneStreamHook;
    table[26] = (void *)&OneAHook;
    table[27] = (void *)&OneWHook;
    table[28] = (void *)&OneAsHook;
    table[29] = (void *)&AddSelectionHook;
    table[30] = (void *)&ClearSelectionHook;
    table[32] = (void *)&MultiStreamHook;
    table[33] = (void *)&MultiWHook;
    table[34] = (void *)&MultiAHook;
    table[35] = (void *)&SetEventHook;
    table[36] = (void *)&ErrorHook;
    {
        std::lock_guard<std::mutex> guard(contextMutex);
        contexts.emplace(object, c);
    }
    *(void ***)object = table;
    SetEventHook(object, nullptr);
    return true;
}
} // namespace
} // namespace bzap
extern "C" __declspec(dllexport) const wchar_t *__cdecl BzapPluginVersion() {
    return bzap::ProductVersion;
}
extern "C" __declspec(dllexport) void *__cdecl CreateArk(unsigned version) {
    using namespace bzap;
    if (!InitOnceExecuteOnce(&originalOnce, LoadOriginal, nullptr, nullptr))
        return nullptr;
    void *object = originalCreate(version);
    if (!object)
        return nullptr;
    try {
        void **vtable = *(void ***)object;
        InitOnceExecuteOnce(&enableOnce, EnableBuild, vtable, nullptr);
        if (!enabledBuild)
            return object;
        AttachContext(object, runtimeAbi);
        Trace(L"CONTEXT_ATTACHED");
    } catch (...) {
        Trace(L"ATTACH_FAILED_PASSTHROUGH");
    }
    return object;
}
extern "C" __declspec(dllexport) void *__cdecl CreateArkCompressor(unsigned version) {
    using namespace bzap;
    if (!InitOnceExecuteOnce(&originalOnce, LoadOriginal, nullptr, nullptr))
        return nullptr;
    return originalCompressor(version);
}
BOOL WINAPI DllMain(HINSTANCE module, DWORD reason, void *reserved) {
    if (reason == DLL_PROCESS_ATTACH) {
        bzap::ownModule = module;
        DisableThreadLibraryCalls(module);
    } else if (reason == DLL_PROCESS_DETACH) {
        bzap::ClearSessionPasswords(reserved != nullptr);
    }
    return TRUE;
}
