// Exercise the real proxy state machine with a fake backend. No Ark DLL is
// loaded and the real password registry is never read, including in CI.
#include "password_dialog.hpp"
#include "password_store.hpp"
namespace bzap {
PasswordStore ReadTestStore();
PromptRequest lastPromptRequest;
int promptCalls = 0;
PromptResponse InterceptPromptForPassword(const PromptRequest &request) {
    ++promptCalls;
    lastPromptRequest = request;
    return PromptForPassword(request);
}
}
#define ReadPasswordStore ReadTestStore
#define PromptForPassword InterceptPromptForPassword
#define BZAP_CORE_TESTS
#include "../src/proxy.cpp"
#undef BZAP_CORE_TESTS
#undef PromptForPassword
#undef ReadPasswordStore
#include "viewport.hpp"
#include <cstdio>

namespace bzap {
int dummyStoreReads = 0;
PasswordStore ReadTestStore() {
    ++dummyStoreReads;
    PasswordStore store;
    store.status = StoreStatus::Ready;
    store.passwords = {L"dummy-first", L"dummy-second"};
    return store;
}
}
using namespace bzap;
namespace {
int checks = 0, itemCount = 2, selectedCount = 0;
unsigned char items[3][64]{};
std::function<void()> duringVerify;
void Check(bool ok, const char *name) {
    if (!ok) { fprintf(stderr, "FAIL core: %s\n", name); ExitProcess(1); }
    ++checks;
}
int WINAPI Count(void *) { return itemCount; }
int WINAPI SelectedCount(void *) { return selectedCount; }
std::vector<int> nativeSelection;
int rejectedIndex = -1;
bool dedupSelection = false;
int clearPasswordCalls = 0;
int WINAPI AddIndex(void *, int index) {
    if (index == rejectedIndex)
        return FALSE;
    if (dedupSelection &&
        std::find(nativeSelection.begin(), nativeSelection.end(), index) != nativeSelection.end())
        return TRUE;
    nativeSelection.push_back(index);
    selectedCount = (int)nativeSelection.size();
    return TRUE;
}
void WINAPI ClearIndices(void *) { nativeSelection.clear(); selectedCount = 0; }
int WINAPI ExtractSelected(void *, const wchar_t *, const wchar_t *) {
    return nativeSelection == std::vector<int>{1};
}
int WINAPI Encrypted(void *) { return TRUE; }
ark::Error mockRawError = ark::CrcError;
ark::Error WINAPI Error(void *) { return mockRawError; }
const ark::FileItem *WINAPI Item(void *, int index) { return (const ark::FileItem *)items[index]; }
void WINAPI SetPassword(void *, const wchar_t *pw) {
    if (!pw)
        ++clearPasswordCalls;
}
int WINAPI ArchiveStyle(void *) { return 0; }
size_t WINAPI SourceCount(void *) { return 0; }
const wchar_t *WINAPI SourcePath(void *, size_t) { return nullptr; }
void WINAPI CloseArchive(void *) {}
int WINAPI VerifyOne(void *, int, ark::Output *) { if (duringVerify) duringVerify(); return TRUE; }
bool WriteOutput(const std::wstring &path, const char *text) {
    HANDLE file = CreateFileW(path.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr,
                              CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;
    DWORD written = 0;
    bool ok = WriteFile(file, text, (DWORD)strlen(text), &written, nullptr) && written == strlen(text);
    CloseHandle(file);
    return ok;
}
bool OutputEquals(const std::wstring &path, const char *text) {
    std::vector<unsigned char> bytes;
    return ReadFileBytes(path, bytes) && std::string(bytes.begin(), bytes.end()) == text;
}
struct NativeEvents : ark::Events {
    int overwrite = 1, overwriteCalls = 0;
    void WINAPI OpeningVolume(const char *, const wchar_t *, int, int &) override {}
    void WINAPI Opening(const ark::FileItem *, float, int &) override {}
    void WINAPI StartFile(const ark::FileItem *, int &, int &, int, const wchar_t *, ark::SetString *) override {}
    void WINAPI ProgressFile(const ark::Progress *, int &, int &) override {}
    void WINAPI CompleteFile(const ark::Progress *, ark::Error) override {}
    void WINAPI OnError(ark::Error, const ark::FileItem *, int, int &) override {}
    void WINAPI VolumeChanged(const wchar_t *) override {}
    void WINAPI AskOverwrite(const ark::FileItem *, const wchar_t *, int &mode, ark::SetString *) override {
        ++overwriteCalls; mode = overwrite;
    }
    void WINAPI AskPassword(const ark::FileItem *, int, int &, ark::SetString *) override {}
};
}
int wmain() {
    wchar_t temporary[MAX_PATH]; GetTempPathW(MAX_PATH, temporary);
    auto directory = Join(temporary, L"bzap-core-" + std::to_wstring(GetCurrentProcessId()));
    Check(EnsureDirectory(directory), "isolated output folder");
    SetEnvironmentVariableW(L"BZAP_NO_UI", L"1");
    SetEnvironmentVariableW(L"BZAP_DATA_DIR", directory.c_str());
    auto settings = Join(directory, L"settings.ini"), output = Join(directory, L"proof.txt");
    auto configure = [&](bool verify) {
        Check(AtomicWrite(settings, std::string("[General]\nEnabled=1\nNotifyFailures=0\nFullPreflight=") +
                                    (verify ? "1\n" : "0\n")), "write dummy settings");
    };
    void *table[82]{};
    table[6] = (void *)&CloseArchive;
    table[11] = (void *)&SetPassword; table[13] = (void *)&Count;
    table[14] = (void *)&Item; table[17] = (void *)&Encrypted;
    table[25] = (void *)&VerifyOne; table[36] = (void *)&Error;
    table[31] = (void *)&SelectedCount;
    table[29] = (void *)&AddIndex;
    table[30] = (void *)&ClearIndices;
    table[33] = (void *)&ExtractSelected;
    table[48] = (void *)&ArchiveStyle;
    table[49] = (void *)&SourceCount;
    table[50] = (void *)&SourcePath;
    auto object = table;
    auto c = std::make_shared<Context>(); c->object = &object; c->original = table;
    c->path = L"synthetic-core.zip"; contexts[&object] = c;
    EventProxy events(c.get(), nullptr);
    auto start = [&](int index, int stop = 0) {
        int all = 0; events.StartFile(Item(nullptr, index), stop, all, index, output.c_str(), nullptr);
        return all;
    };
    auto fail = [&](int index) {
        c->plans[Item(nullptr, index)].last = 0; c->plans[Item(nullptr, index)].next = 1;
        int stop = 0; events.OnError(ark::CrcError, Item(nullptr, index), 0, stop);
        events.CompleteFile(nullptr, ark::CrcError);
    };
    auto execute = [&](const std::function<int()> &extract, const std::function<int(ark::Output *)> &verify,
                       bool disk = false, bool selected = false,
                       const std::function<int(const std::vector<int> &)> &resume = {}) {
        return Execute(c, &object, extract, verify, disk, selected, resume, directory.c_str());
    };
    auto verified = [](ark::Output *) { return TRUE; };
    int extracted = 0, resumed = 0;
    configure(true);
    int result = execute([&] { ++extracted; return TRUE; }, [&](ark::Output *) {
        c->canceled = true; return TRUE;
    });
    Check(!result && extracted == 0 && ErrorHook(&object) == ark::Canceled, "preflight cancel prevents extraction");
    Check(!c->canResume, "preflight early exit resets retry state");
    int validations = 0;
    result = execute([&] { ++extracted; return TRUE; }, [&](ark::Output *) {
        if (++validations == 1) {
            ++c->attempts;
            fail(0);
        }
        return TRUE;
    });
    Check(result && validations == 2 && extracted == 1,
          "a positive backend return cannot hide a failed preflight item");
    validations = extracted = 0;
    result = execute([&] { ++extracted; return TRUE; }, [&](ark::Output *) {
        ++validations;
        // Other files may progress while the failing item's candidate stays the same.
        ++c->attempts;
        if (validations < 4) fail(0);
        return TRUE;
    });
    Check(!result && validations == 2 && extracted == 0, "stalled verification stops without disk extraction");
    configure(false);
    result = execute([&] { c->exhausted = true; c->lastError = ark::PasswordWrong; return TRUE; }, verified);
    Check(!result && ErrorHook(&object) != 0, "exhaustion overrides a positive extraction return");
    result = execute([&] {
        start(0); Check(WriteOutput(output, "partial"), "write owned partial output");
        fail(0); AtomicWrite(output, "unrelated replacement"); return FALSE;
    }, verified, true, false, [&](const std::vector<int> &) { ++resumed; return TRUE; });
    Check(!result && resumed == 0 && c->canceled, "replacement before failure snapshot rejects retry");
    Check(OutputEquals(output, "unrelated replacement"), "unrelated replacement preserved");
    std::vector<unsigned char> history;
    Check(ReadFileBytes(Join(directory, L"history.jsonl"), history) &&
          std::string(history.begin(), history.end()).find("\"output_changed\"") != std::string::npos,
          "history distinguishes output conflict from user cancellation");
    DeleteFileW(output.c_str());
    duringVerify = [&] { AtomicWrite(output, "replacement during verification"); };
    result = execute([&] { start(0); WriteOutput(output, "partial"); fail(0); return FALSE; },
                     verified, true, false, [&](const std::vector<int> &) {
        Check(start(0) != 0, "replacement during verification cancels native write"); return TRUE;
    });
    Check(!result, "canceled retry is not success");
    Check(OutputEquals(output, "replacement during verification"), "verification replacement preserved");
    duringVerify = {}; DeleteFileW(output.c_str());
    duringVerify = [&] { c->canceled = true; };
    resumed = 0;
    result = execute([&] { start(0); WriteOutput(output, "partial"); fail(0); return FALSE; },
                     verified, true, false, [&](const std::vector<int> &) { ++resumed; return TRUE; });
    Check(!result && !resumed && ErrorHook(&object) == ark::Canceled,
          "canceled retry verification never resumes extraction");
    duringVerify = {}; DeleteFileW(output.c_str());
    result = execute([&] {
        start(0, 1); events.CompleteFile(nullptr, ark::UserSkip);
        start(1); WriteOutput(output, "partial"); fail(1); DeleteFileW(output.c_str()); return FALSE;
    }, verified, true, false, [&](const std::vector<int> &indices) {
        Check(indices == std::vector<int>{1}, "skip retained across retry");
        Check(!start(1), "removed failed output can be recreated");
        int mode = -1; events.AskOverwrite(Item(nullptr, 1), output.c_str(), mode, nullptr);
        Check(mode == 0, "own empty reservation bypasses overwrite prompt");
        WriteOutput(output, "verified output"); events.CompleteFile(nullptr, 0); return TRUE;
    });
    Check(result && !c->canResume && c->outputOwners.empty(), "retry succeeds and releases state");
    DeleteFileW(output.c_str());
    c->selection = {1}; selectedCount = 1;
    result = execute([&] { start(1); WriteOutput(output, "partial"); fail(1); return FALSE; },
                     verified, true, true, [&](const std::vector<int> &indices) {
        Check(indices == std::vector<int>{1}, "selected retry excludes unselected items");
        Check(!start(1), "selected retry retains owned output");
        WriteOutput(output, "selected output"); events.CompleteFile(nullptr, 0); return TRUE;
    });
    Check(result && OutputEquals(output, "selected output"), "selected retry succeeds");
    c->selection.clear(); selectedCount = 0;
    AddIndex(nullptr, 0); c->selection = {0};
    Check(ResumeTo(c, nullptr, nullptr, {1}, true) && nativeSelection == std::vector<int>{0} &&
          c->selection == nativeSelection, "whole archive retry preserves pending native selection");
    rejectedIndex = 2;
    Check(!ResumeTo(c, nullptr, nullptr, {1, 2}, true) && nativeSelection == std::vector<int>{0} &&
          c->selection == nativeSelection, "failed selection setup restores pending items");
    rejectedIndex = -1;
    Check(ResumeTo(c, nullptr, nullptr, {1}, false) && nativeSelection.empty() && c->selection.empty(),
          "selected archive retry consumes its internal selection");
    OutputSnapshot regular, extended;
    Check(CaptureOutput(output, regular) && CaptureOutput(OutputPath(output), extended) &&
              SameOutputIdentity(regular, extended), "extended output paths preserve identity");
    Check(OutputPath(L"\\\\server\\share\\file") == L"\\\\?\\UNC\\server\\share\\file", "UNC normalization");
    NativeEvents native;
    EventProxy nativeProxy(c.get(), &native);
    c->canResume = true; c->store = ReadTestStore();
    int stop = 0, all = 0, mode = -1;
    nativeProxy.StartFile(Item(nullptr, 0), stop, all, 0, output.c_str(), nullptr);
    nativeProxy.AskOverwrite(Item(nullptr, 0), output.c_str(), mode, nullptr);
    Check(mode == 1 && native.overwriteCalls == 1 && c->skippedItems.count(Item(nullptr, 0)),
          "preexisting output keeps native skip policy");
    DeleteFileW(output.c_str());
    OutputOwner owner;
    Check(ReserveOutput(output, owner), "reserve empty output");
    RemoveEmptyReservation(owner);
    Check(!Exists(output), "unused empty reservation cleaned");
    Check(ReserveOutput(output, owner), "reserve for replacement check");
    AtomicWrite(output, "replacement survives cleanup"); RemoveEmptyReservation(owner);
    Check(OutputEquals(output, "replacement survives cleanup"), "cleanup preserves replacement");
    auto longRoot = Join(directory, L"long-path-test");
    auto longOutput = Join(Join(Join(longRoot, std::wstring(120, L'a')), std::wstring(120, L'b')), L"proof.txt");
    Check(longOutput.size() > MAX_PATH && ReserveOutput(longOutput, owner), "reserve beyond MAX_PATH");
    Check(CaptureFailedOutput(owner, OutputPath(longOutput), extended) && SameOutput(extended),
          "long-path failure identity remains retryable");
    RemoveEmptyReservation(owner);
    Check(!Exists(OutputPath(longOutput)), "long-path reservation cleanup");
    std::error_code cleanupError;
    std::filesystem::remove_all(OutputPath(longRoot), cleanupError);
    Check(!cleanupError, "long-path test directory cleanup");
    for (UINT dpi : {96u, 144u, 192u, 288u}) {
        RECT desired{0, 0, MulDiv(920, dpi, 96), MulDiv(750, dpi, 96) + 70};
        RECT work{0, 0, 1366, 728}; auto fitted = FitWindow(desired, work);
        Check(fitted.right <= work.right && fitted.bottom <= work.bottom, "window fits work area");
        Check(ScrollPosition(100000, desired.bottom, 500) == desired.bottom - 500,
              "scroll reaches bottom at each DPI");
    }
    auto root = OutputPath(directory);
    Check(WithinOutputRoot(root, Join(directory, L"folder\\proof.txt")), "nested output belongs to selection");
    Check(WithinOutputRoot(L"c:\\temp\\CaseCheck", L"C:\\Temp\\casecheck\\proof.txt"),
          "case-insensitive drive and directory ownership");
    Check(!WithinOutputRoot(root, Join(directory + L"-different", L"proof.txt")), "sibling prefix not owned");
    Check(!WithinOutputRoot(root, L"proof.txt"), "unspecified destination is not owned");
    int reads = dummyStoreReads;
    c->Reset(nullptr, true);
    Check(c->passThrough && dummyStoreReads == reads && c->store.passwords.empty(),
          "native-only stream does not read the password store");

    struct StringSink : ark::SetString {
        std::wstring value;
        void WINAPI Set(const wchar_t *text) override { value = text ? text : L""; }
    };
    c->Reset(L"synthetic-manual.zip", false);
    ResetSessionStateForTests();
    SetEnvironmentVariableW(L"BZAP_NO_UI", nullptr);
    SetEnvironmentVariableW(L"BZAP_TEST_MANUAL_PASSWORDS", L"wrong-manual;right-manual");
    SetEnvironmentVariableW(L"BZAP_TEST_PROMPT_UI", nullptr);
    configure(false);
    result = execute([&] {
        start(1, 1);
        events.CompleteFile(nullptr, ark::UserSkip);
        start(0);
        StringSink sink;
        std::vector<std::wstring> tried;
        for (int pass = 0; pass < 4; ++pass) {
            int answer = -1;
            events.AskPassword(Item(nullptr, 0), pass == 0 ? 0 : 1, answer, &sink);
            if (answer != 0)
                return FALSE;
            tried.push_back(sink.value);
        }
        Check(tried == std::vector<std::wstring>{L"dummy-first", L"dummy-second", L"wrong-manual", L"right-manual"},
              "manual prompt retries after saved passwords fail");
        WriteOutput(output, "manual ok");
        events.CompleteFile(nullptr, 0);
        return TRUE;
    }, verified);
    Check(result && c->attempts == 4 && !c->exhausted && !c->canceled && OutputEquals(output, "manual ok"),
          "manual password extraction succeeds without saving wrong password");
    DeleteFileW(output.c_str());

    SetEnvironmentVariableW(L"BZAP_TEST_MANUAL_PASSWORDS", L"#SKIP");
    result = execute([&] {
        start(1, 1);
        events.CompleteFile(nullptr, ark::UserSkip);
        start(0);
        StringSink sink;
        std::vector<std::wstring> tried;
        for (int pass = 0; pass < 3; ++pass) {
            int answer = -1;
            events.AskPassword(Item(nullptr, 0), pass == 0 ? 0 : 1, answer, &sink);
            Check(answer == 0, "session manual password reused before prompt");
            tried.push_back(sink.value);
        }
        Check(tried == std::vector<std::wstring>{L"dummy-first", L"dummy-second", L"right-manual"},
              "only confirmed manual password is reused in session");
        WriteOutput(output, "reused ok");
        events.CompleteFile(nullptr, 0);
        return TRUE;
    }, verified);
    Check(result && OutputEquals(output, "reused ok"), "session manual password succeeds without reprompt");
    DeleteFileW(output.c_str());

    ResetSessionStateForTests();
    SetEnvironmentVariableW(L"BZAP_TEST_MANUAL_PASSWORDS", L"manual-fix");
    int verifyAttempt = 0;
    duringVerify = [&] {
        ++verifyAttempt;
        start(0);
        StringSink sink;
        int answer = -1;
        events.AskPassword(Item(nullptr, 0), 0, answer, &sink);
        Check(answer == 0 && sink.value == L"manual-fix", "last-saved collision prompts for manual password");
        events.CompleteFile(nullptr, 0);
    };
    result = execute([&] {
        start(1, 1);
        events.CompleteFile(nullptr, ark::UserSkip);
        start(0);
        StringSink sink;
        for (int pass = 0; pass < 2; ++pass) {
            int answer = -1;
            events.AskPassword(Item(nullptr, 0), pass == 0 ? 0 : 1, answer, &sink);
            Check(answer == 0, "saved candidates tried before collision");
        }
        WriteOutput(output, "partial collision");
        int stop = 0;
        events.OnError(ark::CrcError, Item(nullptr, 0), 0, stop);
        events.CompleteFile(nullptr, ark::CrcError);
        return FALSE;
    }, verified, true, false, [&](const std::vector<int> &indices) {
        Check(indices == std::vector<int>{0} && !start(0), "resumes collision item after manual fix");
        StringSink sink;
        int answer = -1;
        events.AskPassword(Item(nullptr, 0), 0, answer, &sink);
        Check(answer == 0 && sink.value == L"manual-fix", "confirmed manual password writes resumed output");
        WriteOutput(output, "manual fixed");
        events.CompleteFile(nullptr, 0);
        return TRUE;
    });
    duringVerify = {};
    Check(result && verifyAttempt == 1 && OutputEquals(output, "manual fixed"),
          "last saved password collision recovers via manual prompt");
    DeleteFileW(output.c_str());

    ResetSessionStateForTests();
    SetEnvironmentVariableW(L"BZAP_TEST_MANUAL_PASSWORDS", L"#SKIP;#SKIP_ALL;unused-after-skip-all");
    result = execute([&] {
        start(1, 1);
        events.CompleteFile(nullptr, ark::UserSkip);
        start(0);
        StringSink sink;
        for (int pass = 0; pass < 3; ++pass) {
            int answer = -1;
            events.AskPassword(Item(nullptr, 0), pass == 0 ? 0 : 1, answer, &sink);
            if (pass < 2)
                Check(answer == 0, "saved candidate provided before skip");
            else
                Check(answer == 1, "skip ends password prompt");
        }
        return FALSE;
    }, verified);
    Check(!result && c->promptCanceled && c->canceled && !c->exhausted && ErrorHook(&object) == ark::Canceled,
          "skip cancels current archive without marking exhausted");

    result = execute([&] {
        start(1, 1);
        events.CompleteFile(nullptr, ark::UserSkip);
        start(0);
        StringSink sink;
        for (int pass = 0; pass < 3; ++pass) {
            int answer = -1;
            events.AskPassword(Item(nullptr, 0), pass == 0 ? 0 : 1, answer, &sink);
            if (pass == 2)
                Check(answer == 1, "skip-all stops current prompt");
        }
        return FALSE;
    }, verified);
    Check(!result && c->exhausted && skipRemainingPrompts.load(), "skip-all suppresses subsequent prompts");

    result = execute([&] {
        start(1, 1);
        events.CompleteFile(nullptr, ark::UserSkip);
        start(0);
        StringSink sink;
        for (int pass = 0; pass < 3; ++pass) {
            int answer = -1;
            events.AskPassword(Item(nullptr, 0), pass == 0 ? 0 : 1, answer, &sink);
            if (pass == 2)
                Check(answer == 1, "subsequent archive skips prompt after skip-all");
        }
        return FALSE;
    }, verified);
    Check(!result && c->exhausted && !c->promptCanceled, "skip-all keeps exhausted state on next archive");

    ResetSessionStateForTests();
    SetEnvironmentVariableW(L"BZAP_TEST_MANUAL_PASSWORDS", nullptr);
    SetEnvironmentVariableW(L"BZAP_NO_UI", L"1");
    size_t historyBefore = 0;
    {
        std::vector<unsigned char> hb;
        if (ReadFileBytes(Join(directory, L"history.jsonl"), hb))
            historyBefore = std::count(hb.begin(), hb.end(), '\n');
    }
    c->Reset(L"corrupt-plain.zip", false);
    c->store.Clear();
    c->store.status = StoreStatus::Empty;
    c->BuildCandidates();
    int stopFlag = 0;
    events.OnError(ark::CrcError, Item(nullptr, 0), 0, stopFlag);
    events.CompleteFile(nullptr, ark::CrcError);
    c->Record(false, false);
    {
        std::vector<unsigned char> hb;
        size_t historyAfter = 0;
        if (ReadFileBytes(Join(directory, L"history.jsonl"), hb))
            historyAfter = std::count(hb.begin(), hb.end(), '\n');
        Check(historyAfter == historyBefore, "non-password data error with zero attempts is not reported");
    }

    // BUG-2 regression: even when saved password store is Ready (non-empty),
    // a plain damaged archive with 0 password attempts must not be recorded.
    c->Reset(L"corrupt-plain-ready-store.zip", false);
    Check(c->store.status == StoreStatus::Ready && !c->store.passwords.empty(), "store is ready");
    events.OnError(ark::CrcError, Item(nullptr, 0), 0, stopFlag);
    events.CompleteFile(nullptr, ark::CrcError);
    c->Record(false, false);
    {
        std::vector<unsigned char> hb;
        size_t historyAfter = 0;
        if (ReadFileBytes(Join(directory, L"history.jsonl"), hb))
            historyAfter = std::count(hb.begin(), hb.end(), '\n');
        Check(historyAfter == historyBefore,
              "non-password data error with ready store and zero attempts is not reported");
    }

    // BUG-1B & BUG-6 regression: null destination safety + checking skipRemaining while submitting password
    ResetSessionStateForTests();
    SetEnvironmentVariableW(L"BZAP_NO_UI", nullptr);
    SetEnvironmentVariableW(L"BZAP_TEST_MANUAL_PASSWORDS", L"#SUBMIT_SKIP_ALL:submit-and-mute");
    SetEnvironmentVariableW(L"BZAP_TEST_PROMPT_UI", nullptr);
    {
        c->Reset(L"null-dest.zip", false);
        int answer = -1;
        events.AskPassword(Item(nullptr, 0), 0, answer, nullptr);
        Check(answer == 1, "AskPassword handles null destination safely");

        c->Reset(L"submit-skip-all.zip", false);
        c->store.Clear();
        c->store.status = StoreStatus::Empty;
        c->BuildCandidates();
        start(0);
        StringSink sink;
        int answer2 = -1;
        events.AskPassword(Item(nullptr, 0), 0, answer2, &sink);
        Check(answer2 == 0 && sink.value == L"submit-and-mute" && skipRemainingPrompts.load(),
              "checking skipRemaining while submitting manual password suppresses later prompts");
        events.CompleteFile(nullptr, 0);
    }

    // Empty saved password store with interactive prompt enabled allows manual input & session reuse
    ResetSessionStateForTests();
    SetEnvironmentVariableW(L"BZAP_TEST_PROMPT_UI", nullptr);
    SetEnvironmentVariableW(L"BZAP_TEST_MANUAL_PASSWORDS", L"empty-store-secret");
    c->Reset(L"empty-store.zip", false);
    c->store.Clear();
    c->store.status = StoreStatus::Empty;
    c->BuildCandidates();
    Check(c->CanMatch() && c->CanInteractivePrompt(), "empty store allows manual prompt");
    {
        start(0);
        StringSink sink;
        int answer = -1;
        events.AskPassword(Item(nullptr, 0), 0, answer, &sink);
        Check(answer == 0 && sink.value == L"empty-store-secret",
              "empty store accepts manual password");
        events.CompleteFile(nullptr, 0);
        Check(!SnapshotSessionPasswords().empty() && SnapshotSessionPasswords()[0] == L"empty-store-secret",
              "manual password remembered in session even from empty store");
    }

    // Preferred password from header open is tried first during extraction
    ResetSessionStateForTests();
    c->Reset(L"header-preferred.7z", false);
    c->preferredPassword = L"dummy-second";
    c->BuildCandidates();
    Check(c->candidates.size() >= 2 && c->candidates[0].password == L"dummy-second",
          "preferred password from archive open is prioritized first");

    // currentItems cleared on Reset() so stale pointer never leaks across archives
    currentItems[c.get()] = Item(nullptr, 0);
    c->Reset(L"next-archive.zip", false);
    Check(currentItems.find(c.get()) == currentItems.end(), "Reset clears thread-local current item");

    // Dynamic vtable size support (e.g., 90 slots in newer Bandizip builds)
    {
        void *dynTable[91]{}; // [0]=RTTI, [1..90]=slots
        auto dummySlot = +[]() -> int { return 777; };
        dynTable[0] = (void *)(uintptr_t)0x12345678;
        for (int i = 1; i <= 90; ++i)
            dynTable[i] = (void *)dummySlot;
        dynTable[1 + 11] = (void *)&SetPassword;
        dynTable[1 + 13] = (void *)&Count;
        dynTable[1 + 14] = (void *)&Item;
        dynTable[1 + 17] = (void *)&Encrypted;
        dynTable[1 + 25] = (void *)&VerifyOne;
        dynTable[1 + 31] = (void *)&SelectedCount;
        dynTable[1 + 29] = (void *)&AddIndex;
        dynTable[1 + 30] = (void *)&ClearIndices;
        dynTable[1 + 33] = (void *)&ExtractSelected;
        dynTable[1 + 35] = (void *)+[](void *, ark::Events *) -> int { return TRUE; };
        dynTable[1 + 36] = (void *)&Error;
        void *dynObj = dynTable + 1;
        ArkAbiInfo bigAbi;
        bigAbi.valid = true;
        bigAbi.slotCount = 90;
        bigAbi.fileItemAttribOffset = 44;
        Check(AttachContext(&dynObj, bigAbi, true), "attach 90-slot vtable");
        auto dc = Find(&dynObj);
        Check(dc && dc->storage.size() == 91 && dc->storage[0] == dynTable[0] &&
                  dc->storage[1 + 89] == (void *)dummySlot,
              "dynamic 90-slot vtable preserves RTTI and private slots > 82");
        contexts.erase(&dynObj);
    }

    // Regression: implicit cached password collision (AskPassword never called for item 1) retries via Verify
    ResetSessionStateForTests();
    SetEnvironmentVariableW(L"BZAP_NO_UI", L"1");
    c->Reset(L"implicit-cache-collision.zip", false);
    c->store = ReadTestStore();
    c->BuildCandidates();
    configure(false);
    {
        int verifyRound = 0;
        duringVerify = [&] {
            ++verifyRound;
            start(1);
            StringSink sink;
            int answer = -1;
            events.AskPassword(Item(nullptr, 1), 0, answer, &sink);
            if (verifyRound == 1) {
                Check(answer == 0 && sink.value == L"dummy-first",
                      "implicit cache retry starts from first candidate");
                int stopFlag2 = 0;
                events.OnError(ark::CrcError, Item(nullptr, 1), 0, stopFlag2);
                events.CompleteFile(nullptr, ark::CrcError);
            } else {
                Check(answer == 0 && sink.value == L"dummy-second",
                      "implicit cache retry advances to second candidate");
                events.CompleteFile(nullptr, 0);
            }
        };
        result = execute(
            [&] {
                start(0);
                StringSink sink0;
                int ans0 = -1;
                events.AskPassword(Item(nullptr, 0), 0, ans0, &sink0);
                WriteOutput(output, "item0 ok");
                events.CompleteFile(nullptr, 0);

                // Item 1 fails due to implicit cached-password collision without calling AskPassword
                start(1);
                WriteOutput(output, "implicit partial");
                int stopFlag2 = 0;
                events.OnError(ark::CrcError, Item(nullptr, 1), 0, stopFlag2);
                events.CompleteFile(nullptr, ark::CrcError);
                return FALSE;
            },
            verified, true, false,
            [&](const std::vector<int> &indices) {
                Check(indices == std::vector<int>{1} && !start(1), "implicit collision resumes item 1");
                StringSink sink1;
                int ans1 = -1;
                events.AskPassword(Item(nullptr, 1), 0, ans1, &sink1);
                Check(ans1 == 0 && sink1.value == L"dummy-second",
                      "resumed item 1 uses confirmed second password");
                WriteOutput(output, "implicit collision fixed");
                events.CompleteFile(nullptr, 0);
                return TRUE;
            });
        duringVerify = {};
        Check(result && verifyRound == 2 && OutputEquals(output, "implicit collision fixed"),
              "implicit cached password collision recovers cleanly");
        DeleteFileW(output.c_str());
    }

    // Regression: unencrypted damaged item after prior attempts must not loop or set exhausted
    ResetSessionStateForTests();
    c->Reset(L"unencrypted-damaged-item.zip", false);
    c->store = ReadTestStore();
    c->BuildCandidates();
    {
        int unencVerifyCalls = 0;
        duringVerify = [&] {
            ++unencVerifyCalls;
            int stopFlag2 = 0;
            events.OnError(ark::CrcError, Item(nullptr, 1), 0, stopFlag2);
            events.CompleteFile(nullptr, ark::CrcError);
        };
        result = execute(
            [&] {
                start(0);
                StringSink sink0;
                int ans0 = -1;
                events.AskPassword(Item(nullptr, 0), 0, ans0, &sink0);
                events.CompleteFile(nullptr, 0);

                start(1);
                WriteOutput(output, "damaged plain item");
                int stopFlag2 = 0;
                events.OnError(ark::CrcError, Item(nullptr, 1), 0, stopFlag2);
                events.CompleteFile(nullptr, ark::CrcError);
                return FALSE;
            },
            verified, true, false, [&](const std::vector<int> &) { return FALSE; });
        duringVerify = {};
        Check(!result && unencVerifyCalls == 1 && !c->exhausted && c->hadDataError &&
                  ErrorHook(&object) == ark::CrcError,
              "damaged item without AskPassword stops after single check without marking exhausted");
        DeleteFileW(output.c_str());
    }

    // Regression: PromptRequest uses per-item offeredCount and passes crcAmbiguous on data errors
    ResetSessionStateForTests();
    SetEnvironmentVariableW(L"BZAP_NO_UI", nullptr);
    SetEnvironmentVariableW(L"BZAP_TEST_PROMPT_UI", nullptr);
    SetEnvironmentVariableW(L"BZAP_TEST_MANUAL_PASSWORDS", L"manual-for-item1");
    c->Reset(L"prompt-request-fields.zip", false);
    c->store = ReadTestStore();
    c->BuildCandidates();
    lastPromptRequest = {};
    result = execute(
        [&] {
            start(0);
            StringSink sink0;
            int ans0 = -1;
            events.AskPassword(Item(nullptr, 0), 0, ans0, &sink0);
            events.AskPassword(Item(nullptr, 0), 1, ans0, &sink0);
            events.CompleteFile(nullptr, 0);

            int stopFlag2 = 0;
            events.OnError(ark::CrcError, nullptr, 1, stopFlag2);

            start(1);
            StringSink sink1;
            int ans1 = -1;
            for (int pass = 0; pass < 3; ++pass)
                events.AskPassword(Item(nullptr, 1), pass == 0 ? 0 : 1, ans1, &sink1);
            Check(ans1 == 0 && sink1.value == L"manual-for-item1", "manual prompt succeeds on item 1");
            WriteOutput(output, "per-item tried ok");
            events.CompleteFile(nullptr, 0);
            return TRUE;
        },
        verified);
    Check(result && lastPromptRequest.triedCount == 2 && !lastPromptRequest.retryAfterFailure &&
              lastPromptRequest.crcAmbiguous,
          "PromptRequest reports per-item triedCount and propagates hadDataError to crcAmbiguous");
    DeleteFileW(output.c_str());

    // Regression: non-blocking ClearSessionPasswords skips safely if lock is held and clears once released
    ResetSessionStateForTests();
    RememberManualPassword(L"lock-held-secret");
    {
        std::unique_lock<std::mutex> lock(sessionPasswordMutex);
        ClearSessionPasswords(true);
    }
    Check(SnapshotSessionPasswords() == std::vector<std::wstring>{L"lock-held-secret"},
          "non-blocking session password clear does not deadlock or corrupt when locked");
    ClearSessionPasswords(true);
    Check(SnapshotSessionPasswords().empty(),
          "non-blocking session password clear zeros passwords when lock is free");

    // Regression 1: single-pass mode last-candidate ZIP collision with no prompt marks exhausted,
    // sets hadDataError, and suppresses native OnError callback
    {
        struct CountingEvents : NativeEvents {
            int errorCalls = 0;
            void WINAPI OnError(ark::Error, const ark::FileItem *, int, int &) override { ++errorCalls; }
        } counting;
        EventProxy guardedProxy(c.get(), &counting);
        ResetSessionStateForTests();
        SetEnvironmentVariableW(L"BZAP_NO_UI", L"1");
        c->Reset(L"single-pass-last-collision.zip", false);
        c->store = ReadTestStore();
        c->BuildCandidates();
        configure(false);
        result = execute(
            [&] {
                int stopFlag2 = 0, allFlag = 0;
                guardedProxy.StartFile(Item(nullptr, 0), stopFlag2, allFlag, 0, output.c_str(), nullptr);
                StringSink sink0;
                for (int pass = 0; pass < 2; ++pass) {
                    int ans = -1;
                    guardedProxy.AskPassword(Item(nullptr, 0), pass == 0 ? 0 : 1, ans, &sink0);
                    Check(ans == 0, "saved candidate offered");
                }
                WriteOutput(output, "partial-last");
                int errStop = 0;
                guardedProxy.OnError(ark::CrcError, Item(nullptr, 0), 0, errStop);
                Check(errStop == TRUE && counting.errorCalls == 0,
                      "last-candidate collision suppresses native OnError when unpromptable");
                guardedProxy.CompleteFile(nullptr, ark::CrcError);
                return FALSE;
            },
            verified, false, false);
        Check(!result && c->exhausted && c->hadDataError && ErrorHook(&object) == ark::PasswordOrData &&
                  counting.errorCalls == 0,
              "single-pass last-candidate collision sets exhausted and PasswordOrData");
        DeleteFileW(output.c_str());
    }

    // Regression 2: checking skipRemaining + submitting wrong manual password on collision suppresses native OnError
    {
        struct CountingEvents : NativeEvents {
            int errorCalls = 0;
            void WINAPI OnError(ark::Error, const ark::FileItem *, int, int &) override { ++errorCalls; }
        } counting;
        EventProxy guardedProxy(c.get(), &counting);
        ResetSessionStateForTests();
        SetEnvironmentVariableW(L"BZAP_NO_UI", nullptr);
        SetEnvironmentVariableW(L"BZAP_TEST_PROMPT_UI", nullptr);
        SetEnvironmentVariableW(L"BZAP_TEST_MANUAL_PASSWORDS", L"#SUBMIT_SKIP_ALL:wrong-manual-muted");
        c->Reset(L"submit-skip-collision.zip", false);
        configure(false);
        result = execute(
            [&] {
                int stopFlag2 = 0, allFlag = 0;
                guardedProxy.StartFile(Item(nullptr, 0), stopFlag2, allFlag, 0, output.c_str(), nullptr);
                StringSink sink0;
                for (int pass = 0; pass < 3; ++pass) {
                    int ans = -1;
                    guardedProxy.AskPassword(Item(nullptr, 0), pass == 0 ? 0 : 1, ans, &sink0);
                    Check(ans == 0, "candidate offered before submit-skip-all");
                }
                Check(sink0.value == L"wrong-manual-muted" && skipRemainingPrompts.load(),
                      "submit-skip-all offered");
                WriteOutput(output, "partial-muted");
                int errStop = 0;
                guardedProxy.OnError(ark::CrcError, Item(nullptr, 0), 0, errStop);
                Check(errStop == TRUE && counting.errorCalls == 0,
                      "muted manual collision suppresses native OnError");
                guardedProxy.CompleteFile(nullptr, ark::CrcError);
                return FALSE;
            },
            verified, false, false);
        Check(!result && c->exhausted && c->hadDataError && ErrorHook(&object) == ark::PasswordOrData &&
                  counting.errorCalls == 0,
              "muted wrong manual collision sets exhausted and PasswordOrData");
        DeleteFileW(output.c_str());
    }

    // Regression 3: FullPreflight=1 implicit cached password collision clears engine password on rerun
    ResetSessionStateForTests();
    SetEnvironmentVariableW(L"BZAP_NO_UI", L"1");
    c->Reset(L"preflight-implicit-cache.zip", false);
    c->store = ReadTestStore();
    c->BuildCandidates();
    configure(true);
    {
        int preflightRound = 0;
        clearPasswordCalls = 0;
        result = execute(
            [&] { return TRUE; },
            [&](ark::Output *) {
                ++preflightRound;
                if (preflightRound == 1) {
                    start(0);
                    StringSink sink0;
                    int ans0 = -1;
                    events.AskPassword(Item(nullptr, 0), 0, ans0, &sink0);
                    events.CompleteFile(nullptr, 0);

                    start(1);
                    int errStop = 0;
                    events.OnError(ark::CrcError, Item(nullptr, 1), 0, errStop);
                    events.CompleteFile(nullptr, ark::CrcError);
                    return FALSE;
                }
                int beforeClear = clearPasswordCalls;
                start(1);
                Check(clearPasswordCalls > beforeClear,
                      "preflight StartFile clears implicit engine cache before retrying item 1");
                StringSink sink1;
                int ans1 = -1;
                events.AskPassword(Item(nullptr, 1), 0, ans1, &sink1);
                Check(ans1 == 0 && sink1.value == L"dummy-first",
                      "preflight retry offers candidate after clearing engine password");
                events.CompleteFile(nullptr, 0);
                return TRUE;
            });
        Check(result && preflightRound == 2, "FullPreflight implicit cached password collision recovers");
    }
    configure(false);

    // Regression 4: CompleteFile reporting CrcError directly sets hadDataError and zeros pending manual password
    ResetSessionStateForTests();
    SetEnvironmentVariableW(L"BZAP_NO_UI", nullptr);
    SetEnvironmentVariableW(L"BZAP_TEST_PROMPT_UI", nullptr);
    SetEnvironmentVariableW(L"BZAP_TEST_MANUAL_PASSWORDS", L"secret-to-zero");
    c->Reset(L"direct-complete-crc.zip", false);
    result = execute(
        [&] {
            start(0);
            StringSink sink0;
            int ans0 = -1;
            for (int pass = 0; pass < 3; ++pass)
                events.AskPassword(Item(nullptr, 0), pass == 0 ? 0 : 1, ans0, &sink0);
            Check(ans0 == 0 && sink0.value == L"secret-to-zero", "manual password returned");
            events.CompleteFile(nullptr, ark::CrcError);
            return FALSE;
        },
        verified);
    Check(!result && c->hadDataError && c->plans[Item(nullptr, 0)].pendingManualPassword.empty(),
          "CompleteFile CrcError sets hadDataError and clears pending manual password");

    // Regression 5: OpenWithRetry adopts manual password offered via AskPassword during firstOpen()
    ResetSessionStateForTests();
    SetEnvironmentVariableW(L"BZAP_NO_UI", nullptr);
    SetEnvironmentVariableW(L"BZAP_TEST_PROMPT_UI", nullptr);
    SetEnvironmentVariableW(L"BZAP_TEST_MANUAL_PASSWORDS", L"open-callback-manual");
    {
        auto openRes = OpenWithRetry(
            c, L"open-callback.7z",
            [&] {
                c->store.Clear();
                c->store.status = StoreStatus::Empty;
                c->BuildCandidates();
                StringSink sinkOpen;
                int ansOpen = -1;
                events.AskPassword(nullptr, 0, ansOpen, &sinkOpen);
                return ansOpen == 0 && sinkOpen.value == L"open-callback-manual" ? TRUE : FALSE;
            },
            [](const wchar_t *) { return FALSE; });
        Check(openRes == TRUE && c->preferredPassword == L"open-callback-manual" &&
                  SnapshotSessionPasswords() == std::vector<std::wstring>{L"open-callback-manual"},
              "OpenWithRetry adopts manual password confirmed during firstOpen callback");
    }

    // Regression 6: two-phase cleanup removes shared newly created subdirectories across multiple failed items
    ResetSessionStateForTests();
    SetEnvironmentVariableW(L"BZAP_NO_UI", L"1");
    c->Reset(L"shared-dirs-fail.zip", false);
    c->store = ReadTestStore();
    c->BuildCandidates();
    configure(false);
    {
        auto sharedOutA = Join(directory, L"sub1\\sub2\\a.txt");
        auto sharedOutB = Join(directory, L"sub1\\b.txt");
        int stopA = 0, allA = 0, stopB = 0, allB = 0;
        result = execute(
            [&] {
                events.StartFile(Item(nullptr, 0), stopA, allA, 0, sharedOutA.c_str(), nullptr);
                Check(Exists(Join(directory, L"sub1\\sub2")) && Exists(sharedOutA),
                      "shared nested directory and first placeholder created before failure");
                events.CompleteFile(nullptr, ark::PasswordWrong);
                events.StartFile(Item(nullptr, 1), stopB, allB, 1, sharedOutB.c_str(), nullptr);
                Check(Exists(sharedOutB), "second placeholder created in shared parent directory");
                events.CompleteFile(nullptr, ark::PasswordWrong);
                return FALSE;
            },
            verified, true, false, [&](const std::vector<int> &) { return FALSE; });
        Check(!result && !Exists(Join(directory, L"sub1\\sub2")) && !Exists(Join(directory, L"sub1")),
              "two-phase cleanup removes shared newly created subdirectories after multiple failures");
    }

    // Regression 7: AddSelectionHook ignores duplicate index when engine deduplicates selection count
    {
        ClearIndices(nullptr);
        c->Reset(L"dedup-selection.zip", false);
        dedupSelection = true;
        Check(AddSelectionHook(&object, 1) == TRUE, "first AddSelectionHook succeeds");
        Check(AddSelectionHook(&object, 1) == TRUE, "duplicate AddSelectionHook passes through");
        dedupSelection = false;
        Check(c->selection == std::vector<int>{1} && selectedCount == 1,
              "AddSelectionHook keeps selection list synchronized with engine deduplicated count");
        ClearIndices(nullptr);
        c->selection.clear();
    }

    // Regression 8: OpenWithRetry suppresses re-entrant AskPassword inside openWide without poisoning session passwords
    ResetSessionStateForTests();
    SetEnvironmentVariableW(L"BZAP_NO_UI", nullptr);
    SetEnvironmentVariableW(L"BZAP_TEST_PROMPT_UI", nullptr);
    SetEnvironmentVariableW(L"BZAP_TEST_MANUAL_PASSWORDS", L"should-not-prompt");
    promptCalls = 0;
    mockRawError = ark::PasswordWrong;
    {
        int openWideStep = 0;
        auto openRes = OpenWithRetry(
            c, L"reentrant-open.7z",
            [&] {
                c->store = ReadTestStore();
                c->BuildCandidates();
                return FALSE;
            },
            [&](const wchar_t *pw) {
                ++openWideStep;
                if (openWideStep == 1) {
                    Check(std::wstring(pw) == L"dummy-first", "first explicit open uses first candidate");
                    StringSink reentrantSink;
                    int reentrantAns = -1;
                    events.AskPassword(nullptr, 0, reentrantAns, &reentrantSink);
                    Check(reentrantAns == 1 && reentrantSink.value.empty(),
                          "re-entrant AskPassword during openWide is suppressed");
                    return FALSE;
                }
                Check(std::wstring(pw) == L"dummy-second", "second explicit open advances to next candidate");
                return TRUE;
            });
        Check(openRes == TRUE && promptCalls == 0 && c->preferredPassword == L"dummy-second" &&
                  SnapshotSessionPasswords().empty(),
              "OpenWithRetry explicit open suppression avoids false prompts and session pollution");
    }

    // Regression 9: OpenWithRetry with skipRemaining stops cleanly without marking exhausted on non-password error
    ResetSessionStateForTests();
    SetEnvironmentVariableW(L"BZAP_NO_UI", nullptr);
    SetEnvironmentVariableW(L"BZAP_TEST_PROMPT_UI", nullptr);
    SetEnvironmentVariableW(L"BZAP_TEST_MANUAL_PASSWORDS", L"#SUBMIT_SKIP_ALL:manual-non-pw-err");
    promptCalls = 0;
    mockRawError = ark::PasswordWrong;
    {
        auto openRes = OpenWithRetry(
            c, L"non-pw-error-open.7z",
            [&] {
                c->store.Clear();
                c->store.status = StoreStatus::Empty;
                c->BuildCandidates();
                return FALSE;
            },
            [&](const wchar_t *pw) {
                Check(std::wstring(pw) == L"manual-non-pw-err", "manual password passed to openWide");
                mockRawError = ark::CannotOpen;
                return FALSE;
            });
        Check(openRes == FALSE && promptCalls == 1 && skipRemainingPrompts.load() &&
                  !c->exhausted && c->FailureCode() == ark::CannotOpen,
              "skipRemaining during manual open does not mark exhausted when engine reports non-password error");
    }
    mockRawError = ark::CrcError;

    // Regression 10: AskPassword immediately aborts without opening prompt when context is already canceled
    ResetSessionStateForTests();
    SetEnvironmentVariableW(L"BZAP_NO_UI", nullptr);
    SetEnvironmentVariableW(L"BZAP_TEST_PROMPT_UI", nullptr);
    SetEnvironmentVariableW(L"BZAP_TEST_MANUAL_PASSWORDS", L"should-not-prompt-after-cancel");
    promptCalls = 0;
    {
        c->Reset(L"canceled-ask-password.zip", false);
        c->store.Clear();
        c->store.status = StoreStatus::Empty;
        c->BuildCandidates();
        c->canceled = true;
        StringSink cancelSink;
        int cancelAns = -1;
        events.AskPassword(Item(nullptr, 0), 0, cancelAns, &cancelSink);
        Check(cancelAns == 1 && cancelSink.value.empty() && promptCalls == 0,
              "AskPassword returns immediately without prompting when context is canceled");
    }

    // Regression 11: resolved per-item ZIP collision must not pollute crcAmbiguous or outcome of another item
    ResetSessionStateForTests();
    SetEnvironmentVariableW(L"BZAP_NO_UI", nullptr);
    SetEnvironmentVariableW(L"BZAP_TEST_PROMPT_UI", nullptr);
    SetEnvironmentVariableW(L"BZAP_TEST_MANUAL_PASSWORDS", L"#SKIP");
    lastPromptRequest = {};
    c->Reset(L"isolated-collision.zip", false);
    c->store = ReadTestStore();
    c->BuildCandidates();
    configure(false);
    {
        result = execute(
            [&] {
                start(0);
                StringSink s0;
                int a0 = -1;
                events.AskPassword(Item(nullptr, 0), 0, a0, &s0);
                int stop0 = 0;
                events.OnError(ark::CrcError, Item(nullptr, 0), 0, stop0);
                events.AskPassword(Item(nullptr, 0), 1, a0, &s0);
                events.CompleteFile(nullptr, 0); // item 0 recovered cleanly!

                start(1);
                StringSink s1;
                int a1 = -1;
                events.AskPassword(Item(nullptr, 1), 0, a1, &s1);
                events.AskPassword(Item(nullptr, 1), 1, a1, &s1);
                events.AskPassword(Item(nullptr, 1), 1, a1, &s1); // prompts user and skips
                return FALSE;
            },
            verified);
        Check(!result && !lastPromptRequest.crcAmbiguous && !c->hadDataError,
              "recovered collision on item 0 does not pollute crcAmbiguous or hadDataError on item 1");
    }

    // Regression 12: reusing confirmed password does not double-increment attempts or offeredCount
    ResetSessionStateForTests();
    SetEnvironmentVariableW(L"BZAP_NO_UI", L"1");
    c->Reset(L"reuse-confirmed-count.zip", false);
    c->store = ReadTestStore();
    c->BuildCandidates();
    configure(false);
    {
        c->attempts = 0;
        start(0);
        StringSink sr;
        int ar = -1;
        events.AskPassword(Item(nullptr, 0), 0, ar, &sr);
        Check(ar == 0 && c->attempts == 1 && c->plans[Item(nullptr, 0)].offeredCount == 1,
              "first candidate offer increments attempts once");
        events.CompleteFile(nullptr, 0);
        c->ResetOffers();
        start(0);
        events.AskPassword(Item(nullptr, 0), 0, ar, &sr);
        Check(ar == 0 && c->attempts == 1 && c->plans[Item(nullptr, 0)].offeredCount == 1,
              "reusing confirmed password does not inflate attempts or offeredCount");
    }

    // Regression 13: Execute() clears stale dataErrorItems from a previous extraction on the same archive
    ResetSessionStateForTests();
    SetEnvironmentVariableW(L"BZAP_NO_UI", nullptr);
    SetEnvironmentVariableW(L"BZAP_TEST_PROMPT_UI", nullptr);
    SetEnvironmentVariableW(L"BZAP_TEST_MANUAL_PASSWORDS", L"#SKIP");
    c->Reset(L"stale-data-error-reset.zip", false);
    c->store = ReadTestStore();
    c->BuildCandidates();
    configure(false);
    {
        result = execute(
            [&] {
                start(0);
                int errStop = 0;
                events.OnError(ark::CrcError, Item(nullptr, 0), 0, errStop);
                events.CompleteFile(nullptr, ark::CrcError);
                return FALSE;
            },
            verified);
        Check(!result && c->hadDataError && !c->dataErrorItems.empty(),
              "first extraction records per-item data error");

        lastPromptRequest = {};
        result = execute(
            [&] {
                start(0);
                StringSink s;
                int a = -1;
                events.AskPassword(Item(nullptr, 0), 0, a, &s);
                events.AskPassword(Item(nullptr, 0), 1, a, &s);
                events.AskPassword(Item(nullptr, 0), 1, a, &s); // prompts and skips
                return FALSE;
            },
            verified);
        Check(!result && !lastPromptRequest.crcAmbiguous && !c->hadDataError && c->dataErrorItems.empty(),
              "second Execute clears stale dataErrorItems so next prompt is not falsely flagged");
    }

    ResetSessionStateForTests();
    contexts.clear();
    for (auto name : {L"proof.txt", L"settings.ini", L"history.jsonl", L"解压记录.txt"})
        DeleteFileW(Join(directory, name).c_str());
    RemoveDirectoryW(directory.c_str());
    printf("PASS %d core checks\n", checks);
    return 0;
}
