#include "ark_compat.hpp"
#include "common.hpp"
#include "installer.hpp"
#include "liquid_glass.hpp"
#include "output_snapshot.hpp"
#include "password_dialog.hpp"
#include "password_store.hpp"
#include "recycle.hpp"
#include "viewport.hpp"
#include <cstdio>
#include <filesystem>
#include <mbedtls/blowfish.h>
#include <string>
#include <vector>
using namespace bzap;
static int checks = 0;
static void Check(bool ok, const char *name) {
    if (!ok) {
        fprintf(stderr, "FAIL: %s\n", name);
        ExitProcess(1);
    }
    checks++;
}
static unsigned Crc(const std::string &s) {
    unsigned c = ~0u;
    for (unsigned char b : s) {
        c ^= b;
        for (int j = 0; j < 8; j++)
            c = (c >> 1) ^ (0xedb88320u & -(int)(c & 1));
    }
    return ~c;
}
static std::wstring Encode(std::string plain) {
    const std::string key = "the truth is over there";
    plain.resize((plain.size() + 7) / 8 * 8, '\0');
    char head[10];
    snprintf(head, sizeof(head), "1%08x", Crc(key));
    std::wstring encoded = Wide(head);
    mbedtls_blowfish_context cipher;
    mbedtls_blowfish_init(&cipher);
    mbedtls_blowfish_setkey(&cipher, (const unsigned char *)key.data(), (unsigned)key.size() * 8);
    const wchar_t *hex = L"0123456789abcdef";
    for (size_t i = 0; i < plain.size(); i += 8) {
        unsigned char in[8], out[8];
        for (int j = 0; j < 8; j++)
            in[j] = plain[i + (j / 4) * 4 + 3 - j % 4];
        mbedtls_blowfish_crypt_ecb(&cipher, MBEDTLS_BLOWFISH_ENCRYPT, in, out);
        for (int j = 0; j < 8; j++) {
            auto b = out[(j / 4) * 4 + 3 - j % 4];
            encoded += hex[b >> 4];
            encoded += hex[b & 15];
        }
    }
    mbedtls_blowfish_free(&cipher);
    return encoded;
}
int wmain() {
    mbedtls_blowfish_context bf;
    mbedtls_blowfish_init(&bf);
    unsigned char zero[8] = {}, cipher[8], clear[8];
    const unsigned char expected[] = {0x4e, 0xf9, 0x97, 0x45, 0x61, 0x98, 0xdd, 0x78};
    Check(mbedtls_blowfish_setkey(&bf, zero, 64) == 0, "Blowfish key");
    mbedtls_blowfish_crypt_ecb(&bf, 1, zero, cipher);
    Check(memcmp(cipher, expected, 8) == 0, "published Blowfish zero vector");
    mbedtls_blowfish_crypt_ecb(&bf, 0, cipher, clear);
    Check(memcmp(clear, zero, 8) == 0, "Blowfish decrypt");
    mbedtls_blowfish_free(&bf);
    Check(DecodePasswordStore(L"").status == StoreStatus::Empty, "missing store");
    auto data =
        Encode("[test]\nfirst\tFirst\n" + Utf8(L"中文密码🔑") + "\tUnicode\nfirst\tDuplicate\nlast\tLast\n");
    auto store = DecodePasswordStore(data);
    Check(store.status == StoreStatus::Ready, "store format");
    Check(store.passwords.size() == 3, "deduplicate");
    Check(store.passwords[0] == L"first" && store.passwords[1] == L"中文密码🔑" &&
              store.passwords[2] == L"last",
          "Unicode and order");
    auto master = data;
    master[1] = master[1] == L'0' ? L'1' : L'0';
    Check(DecodePasswordStore(master).status == StoreStatus::MasterPassword, "master password fallback");
    Check(DecodePasswordStore(L"2").status == StoreStatus::Unsupported, "future format fallback");
    Check(DecodePasswordStore(data + L"0").status == StoreStatus::Corrupt, "truncated block");
    auto invalid = data;
    invalid[10] = L'z';
    Check(DecodePasswordStore(invalid).status == StoreStatus::Corrupt, "bad hex");
    Check(DecodePasswordStore(Encode("not a password store")).status == StoreStatus::Corrupt,
          "bad plaintext");
    Check(DecodePasswordStore(Encode("[test]\n")).status == StoreStatus::Empty, "empty list");
    Check(DecodePasswordStore(Encode(std::string("[test]\n\xff\tbad\n"))).status == StoreStatus::Corrupt,
          "invalid UTF-8");
    auto crlf = DecodePasswordStore(Encode("[test]\r\nfirst\tLabel\r\nlast\tLabel\r\n"));
    Check(crlf.status == StoreStatus::Ready && crlf.passwords.size() == 2 && crlf.passwords[1] == L"last",
          "CRLF store parsing");
    Check(DecodePasswordStore(Encode("[test]\n" + std::string(17000, 'a') + "\ttoo long\n")).status ==
              StoreStatus::Corrupt,
          "oversize entry");
    std::wstring key = L"Software\\BandizipAutoPasswordTests\\unit-" + std::to_wstring(GetCurrentProcessId());
    HKEY root = nullptr, pass = nullptr;
    Check(RegCreateKeyExW(HKEY_CURRENT_USER, key.c_str(), 0, nullptr, 0, KEY_ALL_ACCESS, nullptr, &root,
                          nullptr) == ERROR_SUCCESS,
          "isolated profile");
    Check(RegCreateKeyExW(root, L"Software\\Bandizip\\passman", 0, nullptr, 0, KEY_ALL_ACCESS, nullptr, &pass,
                          nullptr) == ERROR_SUCCESS,
          "isolated password key");
    Check(RegSetValueExW(pass, L"data", 0, REG_SZ, (const BYTE *)data.c_str(),
                         (DWORD)(data.size() + 1) * 2) == ERROR_SUCCESS,
          "dummy store write");
    RegCloseKey(pass);
    Check(RegOverridePredefKey(HKEY_CURRENT_USER, root) == ERROR_SUCCESS, "registry isolation");
    auto registry = ReadPasswordStore();
    Check(registry.passwords == store.passwords, "registry reader");
    RegOverridePredefKey(HKEY_CURRENT_USER, nullptr);
    RegCloseKey(root);
    RegDeleteTreeW(HKEY_CURRENT_USER, key.c_str());
    wchar_t temp[MAX_PATH];
    GetTempPathW(MAX_PATH, temp);
    auto path = Join(temp, L"bzap-unit-" + std::to_wstring(GetCurrentProcessId()));
    Check(AtomicWrite(path, "abc"), "atomic write");
    Check(FileHash(path) == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
          "SHA256 reference");
    Check(!EnsureDirectory(path), "reject file as directory");
    Check(IsAmd64Image(ModulePath()) && !IsAmd64Image(path), "read AMD64 image headers");
    SourceFile original;
    Check(CaptureSource(path, original), "source identity capture");
    Check(SameSource(original), "unchanged source accepted");
    Check(AtomicWrite(path, "replaced"), "replace fixture");
    Check(!SameSource(original), "replaced source rejected");
    Check(!CaptureSource(Directory(path), original), "directory is not recyclable source");
    Check(!CaptureSource(L"\\\\server\\share\\archive.zip", original), "network source rejected");
    DeleteFileW(path.c_str());
    std::vector<unsigned char> oldBytes{42};
    Check(!ReadFileBytes(path, oldBytes) && oldBytes.empty(), "failed read clears previous bytes");
    OutputSnapshot output;
    Check(CaptureOutput(path, output) && !output.existed && SameOutput(output), "removed output can be retried");
    AtomicWrite(path, "new unrelated output");
    Check(!SameOutput(output), "new output after absence is protected");
    Check(CaptureOutput(path, output) && output.existed && SameOutput(output), "partial output identity captured");
    AtomicWrite(path, "replacement");
    Check(!SameOutput(output), "replaced partial output is protected");
    DeleteFileW(path.c_str());
    auto settingsDirectory = path + L"-settings";
    EnsureDirectory(settingsDirectory);
    wchar_t oldData[32768];
    DWORD oldDataLength = GetEnvironmentVariableW(L"BZAP_DATA_DIR", oldData, 32768);
    SetEnvironmentVariableW(L"BZAP_DATA_DIR", settingsDirectory.c_str());
    auto settingsFile = Join(settingsDirectory, L"settings.ini");
    Check(!LoadSettings().verify && !LoadSettings().recycle && LoadSettings().prompt,
          "single pass, prompt enabled, and keep archives by default");
    AtomicWrite(settingsFile, "[General]\nVerifyBeforeExtract=1\n");
    Check(!LoadSettings().verify, "legacy implicit preflight is not inherited");
    AtomicWrite(settingsFile, "[General]\nFullPreflight=1\nRecycleAfterExtract=1\nPromptOnExhausted=0\n");
    Check(LoadSettings().verify && LoadSettings().recycle && !LoadSettings().prompt,
          "explicit extraction preferences");
    SetEnvironmentVariableW(L"BZAP_DATA_DIR", settingsFile.c_str());
    Check(DataDirectory().empty() && !LoadSettings().recycle, "invalid data directory uses safe defaults");
    SetEnvironmentVariableW(L"BZAP_DATA_DIR", oldDataLength && oldDataLength < 32768 ? oldData : nullptr);
    DeleteFileW(settingsFile.c_str());
    RemoveDirectoryW(settingsDirectory.c_str());

    Check(Directory(L"C:\\foo.txt") == L"C:\\", "directory preserves drive root");
    Check(Directory(L"\\\\?\\C:\\foo.txt") == L"\\\\?\\C:\\", "directory preserves extended drive root");
    Check(Directory(L"C:\\a\\b\\") == L"C:\\a", "directory trims trailing separator");
    Check(Directory(L"C:\\") == L"C:\\", "directory keeps bare drive root");
    Check(Directory(L"\\\\?\\C:\\") == L"\\\\?\\C:\\", "directory keeps bare extended drive root");
    Check(Join(L"C:\\", L"file.txt") == L"C:\\file.txt", "join avoids duplicate separator");
    Check(Join(L"C:\\a\\", L"\\b.txt") == L"C:\\a\\b.txt", "join strips leading separator from right operand");
    Check(OutputPath(L"\\\\.\\NUL").empty(), "OutputPath rejects Win32 device namespace");
    Check(Sha256Hex(nullptr, 0) == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
          "Sha256Hex handles empty input");
    Check(Sha256Hex((const unsigned char *)"abc", 3) ==
              "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
          "Sha256Hex matches NIST vector");
    Check(WithinOutputRoot(L"c:\\Temp\\Out", L"C:\\temp\\out\\sub\\proof.txt"),
          "output root check is case-insensitive");
    auto deniedMessage = SystemError(ERROR_ACCESS_DENIED);
    Check(deniedMessage.find(L'\r') == std::wstring::npos &&
              deniedMessage.find(L'\n') == std::wstring::npos,
          "system error message trims trailing line breaks");
    auto longDir = Join(Join(Join(path + L"-longdir", std::wstring(120, L'a')), std::wstring(120, L'b')),
                        L"leaf");
    Check(longDir.size() > MAX_PATH && EnsureDirectory(longDir), "ensure directory supports long paths");
    std::error_code longDirError;
    std::filesystem::remove_all(OutputPath(path + L"-longdir"), longDirError);
    Check(!longDirError, "long directory test cleanup");

    wchar_t oldNoUi[32768], oldManual[32768], oldPromptUi[32768];
    DWORD oldNoUiLen = GetEnvironmentVariableW(L"BZAP_NO_UI", oldNoUi, 32768);
    DWORD oldManualLen = GetEnvironmentVariableW(L"BZAP_TEST_MANUAL_PASSWORDS", oldManual, 32768);
    DWORD oldPromptUiLen = GetEnvironmentVariableW(L"BZAP_TEST_PROMPT_UI", oldPromptUi, 32768);
    SetEnvironmentVariableW(L"BZAP_NO_UI", L"1");
    Check(!CanPromptForPassword(true) && !CanPromptForPassword(false), "no-ui blocks manual prompt");
    SetEnvironmentVariableW(L"BZAP_NO_UI", nullptr);
    Check(CanPromptForPassword(true) && !CanPromptForPassword(false), "prompt gating follows setting");
    ResetPasswordPromptTestState();
    SetEnvironmentVariableW(L"BZAP_TEST_MANUAL_PASSWORDS", L"manual-secret;#SKIP;#SKIP_ALL");
    SetEnvironmentVariableW(L"BZAP_TEST_PROMPT_UI", L"1");
    auto firstPrompt = PromptForPassword({L"C:\\tmp\\sample.zip", 5, false, false});
    Check(firstPrompt.action == PromptAction::Submitted && firstPrompt.password == L"manual-secret" &&
              !firstPrompt.skipRemaining,
          "manual password dialog submits password");
    auto secondPrompt = PromptForPassword({L"C:\\tmp\\sample.zip", 6, true, true});
    Check(secondPrompt.action == PromptAction::Canceled && !secondPrompt.skipRemaining,
          "manual password dialog supports skip");
    auto thirdPrompt = PromptForPassword({L"C:\\tmp\\other.zip", 3, false, false});
    Check(thirdPrompt.action == PromptAction::Canceled && thirdPrompt.skipRemaining,
          "manual password dialog supports batch skip remaining");
    ResetPasswordPromptTestState();
    SetEnvironmentVariableW(L"BZAP_TEST_MANUAL_PASSWORDS", L"empty-store-pw;#SKIP");
    auto emptyPrompt = PromptForPassword({L"C:\\tmp\\empty-hint.zip", 0, false, false});
    Check(emptyPrompt.action == PromptAction::Submitted && emptyPrompt.password == L"empty-store-pw",
          "manual password dialog works when triedCount is zero");
    auto crcHintPrompt = PromptForPassword({L"C:\\tmp\\crc-hint.zip", 2, false, true});
    Check(crcHintPrompt.action == PromptAction::Canceled && !crcHintPrompt.skipRemaining,
          "manual password dialog renders crcAmbiguous hint on initial prompt");
    ResetPasswordPromptTestState();
    SetEnvironmentVariableW(L"BZAP_NO_UI", oldNoUiLen && oldNoUiLen < 32768 ? oldNoUi : nullptr);
    SetEnvironmentVariableW(L"BZAP_TEST_MANUAL_PASSWORDS",
                            oldManualLen && oldManualLen < 32768 ? oldManual : nullptr);
    SetEnvironmentVariableW(L"BZAP_TEST_PROMPT_UI",
                            oldPromptUiLen && oldPromptUiLen < 32768 ? oldPromptUi : nullptr);

    const unsigned char header[] = {0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c, 0, 4, 0xef, 0x50, 0xd7,
                                    0x23, 0x60, 0,    0,    0,    0,    0, 0, 0,    4,    0,
                                    0,    0,    0,    0,    0,    0,    0, 0, 0,    0};
    std::vector<SourceFile> volumes;
    for (int i = 1; i <= 4; ++i) {
        auto part = path + L".7z.00" + std::to_wstring(i);
        std::string bytes(i <= 2 ? 64 : 4, 'x');
        if (i == 1)
            memcpy(bytes.data(), header, sizeof(header));
        AtomicWrite(part, bytes);
        SourceFile file;
        Check(CaptureSource(part, file), "split fixture identity");
        volumes.push_back(file);
    }
    auto bounded = volumes;
    Check(TrimSplitSources(1, volumes[0].path, bounded) && bounded.size() == 3,
          "7z next numbered decoy excluded");
    bounded = {volumes[0], volumes[1]};
    Check(!TrimSplitSources(1, volumes[0].path, bounded), "7z incomplete volume set refused");
    bounded = {volumes[0], volumes[1], volumes[3]};
    Check(!TrimSplitSources(1, volumes[0].path, bounded), "7z numbering gap keeps all sources");
    AtomicWrite(volumes[0].path, std::string(64, 'x'));
    CaptureSource(volumes[0].path, volumes[0]);
    bounded = volumes;
    Check(!TrimSplitSources(1, volumes[0].path, bounded), "unrecognized numbered archive kept");
    for (const auto &volume : volumes)
        DeleteFileW(volume.path.c_str());
    Check(Wide(Utf8(L"测试🔑")) == L"测试🔑", "UTF-8 round trip");
    Check(Wide(std::string("\xff\xfe", 2)).empty(), "invalid UTF-8 returns empty string");

    // Multi-version support & ABI verification checks
    Check(IsSupportedBandizipVersion(L"7.0.0.0") && IsSupportedBandizipVersion(L"7.47.0.1") &&
              IsSupportedBandizipVersion(L"8.1.2.3") && IsSupportedBandizipVersion(L"7.30.0"),
          "Bandizip 7.x+ versions accepted");
    Check(!IsSupportedBandizipVersion(L"6.25.0.1") && !IsSupportedBandizipVersion(L"") &&
              !IsSupportedBandizipVersion(L"7.0") && !IsSupportedBandizipVersion(L"abc"),
          "unsupported or malformed Bandizip versions rejected");

    ArkAbiInfo badAbi;
    Check(!VerifyArkFile(ModulePath(), badAbi) && !badAbi.valid && !badAbi.reason.empty(),
          "non-Ark executable rejected by ABI verifier");
    Check(!IsProxyArkFile(ModulePath()), "normal executable is not misidentified as proxy");

    // Trailing overlay and invalid PE checksum rejection
    auto overlayCopy = path + L"-overlay.exe";
    {
        std::vector<unsigned char> selfBytes;
        Check(ReadFileBytes(ModulePath(), selfBytes, 64 * 1024 * 1024), "read self bytes");
        auto overlay = selfBytes;
        overlay.insert(overlay.end(), {'o', 'v', 'e', 'r', 'l', 'a', 'y'});
        Check(AtomicWrite(overlayCopy, std::string(overlay.begin(), overlay.end())), "write overlay copy");
        Check(!VerifyArkFile(overlayCopy, badAbi), "PE with trailing overlay rejected");
        DeleteFileW(overlayCopy.c_str());

        if (selfBytes.size() > 512) {
            IMAGE_DOS_HEADER dos{};
            memcpy(&dos, selfBytes.data(), sizeof(dos));
            size_t checksumOff = (size_t)dos.e_lfanew + offsetof(IMAGE_NT_HEADERS64, OptionalHeader) +
                                 offsetof(IMAGE_OPTIONAL_HEADER64, CheckSum);
            if (checksumOff + 4 <= selfBytes.size()) {
                uint32_t badSum = 0x12345678u;
                memcpy(selfBytes.data() + checksumOff, &badSum, sizeof(badSum));
                auto badSumCopy = path + L"-badsum.exe";
                Check(AtomicWrite(badSumCopy, std::string(selfBytes.begin(), selfBytes.end())),
                      "write bad checksum copy");
                ArkAbiInfo sumAbi;
                Check(!VerifyArkFile(badSumCopy, sumAbi) && sumAbi.reason.find(L"校验和") != std::wstring::npos,
                      "PE with mismatched embedded checksum rejected");
                DeleteFileW(badSumCopy.c_str());
            }
        }
    }
    Check(FileVersion(ModulePath()) == std::wstring(ProductVersion) + L".0",
          "version resource embedded in executable");

    // Long path IsAmd64Image() & FileVersion() support
    {
        auto longExeRoot = path + L"-longexe";
        auto longExeDir = Join(Join(longExeRoot, std::wstring(120, L'm')), std::wstring(120, L'n'));
        auto longExe = Join(longExeDir, L"self-copy.exe");
        Check(longExe.size() > MAX_PATH && EnsureDirectory(longExeDir), "prepare long-path exe dir");
        std::error_code copyErr;
        Check(std::filesystem::copy_file(OutputPath(ModulePath()), OutputPath(longExe),
                                         std::filesystem::copy_options::overwrite_existing, copyErr),
              "copy self to long path");
        Check(IsAmd64Image(longExe), "IsAmd64Image supports paths exceeding MAX_PATH");
        Check(FileVersion(longExe) == std::wstring(ProductVersion) + L".0",
              "FileVersion supports paths exceeding MAX_PATH");
        std::filesystem::remove_all(OutputPath(longExeRoot), copyErr);
    }

    // ReserveOutput when outputRoot does not yet exist
    {
        auto absentRoot = path + L"-absent-root";
        auto absentChild = Join(absentRoot, L"sub1\\sub2\\file.txt");
        OutputOwner absentOwner;
        Check(!Exists(absentRoot) && ReserveOutput(absentChild, absentOwner, absentRoot),
              "ReserveOutput creates missing outputRoot and nested subdirectories");
        Check(Exists(absentChild), "reserved placeholder created inside previously absent root");
        RemoveEmptyReservation(absentOwner);
        Check(!Exists(absentChild) && !Exists(Join(absentRoot, L"sub1\\sub2")) &&
                  !Exists(Join(absentRoot, L"sub1")),
              "RemoveEmptyReservation removes empty subdirectories inside newly created root");
        RemoveDirectoryW(absentRoot.c_str());
    }

    // Long path Exists() & SameOutputPath() & empty directory reservation cleanup
    auto nestedRoot = path + L"-reserve-clean";
    EnsureDirectory(nestedRoot);
    auto nestedOutput = Join(Join(nestedRoot, L"sub1\\sub2"), L"fail.txt");
    OutputOwner nestedOwner;
    Check(ReserveOutput(nestedOutput, nestedOwner, nestedRoot), "reserve nested output inside root");
    Check(Exists(Join(nestedRoot, L"sub1\\sub2")), "nested subdirectory created before write");
    RemoveEmptyReservation(nestedOwner);
    Check(!Exists(nestedOutput) && !Exists(Join(nestedRoot, L"sub1\\sub2")) &&
              !Exists(Join(nestedRoot, L"sub1")),
          "failed reservation removes empty created subdirectories");
    auto blockingFile = Join(nestedRoot, L"file-as-dir");
    Check(AtomicWrite(blockingFile, "keep"), "write blocking file");
    OutputOwner blockedOwner;
    Check(!ReserveOutput(Join(blockingFile, L"child.txt"), blockedOwner, nestedRoot),
          "ReserveOutput refuses path whose parent is a file");
    Check(Exists(blockingFile), "blocking file preserved after refused reservation");
    DeleteFileW(blockingFile.c_str());
    Check(WithinOutputRoot(L"C:\\", L"C:\\bzap-root-test\\proof.txt"), "drive root ownership check");
    // Preserve non-empty directory if another file exists inside
    auto keepOutput = Join(Join(nestedRoot, L"keep1\\keep2"), L"fail.txt");
    auto siblingKeep = Join(Join(nestedRoot, L"keep1"), L"existing.txt");
    OutputOwner keepOwner;
    Check(ReserveOutput(keepOutput, keepOwner, nestedRoot), "reserve second nested output");
    Check(AtomicWrite(siblingKeep, "keep"), "write sibling file");
    RemoveEmptyReservation(keepOwner);
    Check(!Exists(Join(nestedRoot, L"keep1\\keep2")) && Exists(siblingKeep),
          "reservation cleanup keeps non-empty parent directory");
    std::error_code reserveErr;
    std::filesystem::remove_all(OutputPath(nestedRoot), reserveErr);
    Check(!reserveErr, "reservation test cleanup");

    Check(SameOutputPath(L"c:\\Temp\\Sub\\File.txt", L"C:\\temp\\sub\\file.txt"),
          "case-insensitive output path equality");

    // Long path Exists() check
    auto longExistsDir = Join(Join(Join(path + L"-longexists", std::wstring(120, L'x')), std::wstring(120, L'y')),
                              L"z");
    Check(longExistsDir.size() > MAX_PATH && EnsureDirectory(longExistsDir) && Exists(longExistsDir),
          "Exists() supports paths exceeding MAX_PATH");
    std::filesystem::remove_all(OutputPath(path + L"-longexists"), reserveErr);

    // TrimSplitSources: spanned ZIP starting from .z01 & out-of-order 7z starting from .002
    {
        auto zipPrefix = path + L"-span";
        auto z01 = zipPrefix + L".z01", z02 = zipPrefix + L".z02", z03 = zipPrefix + L".z03",
             zipMain = zipPrefix + L".zip";
        AtomicWrite(z01, "part1");
        AtomicWrite(z02, "part2");
        AtomicWrite(z03, "decoy3");
        // EOCD declaring disk 2 (0-based disk index = 2 -> total 3 disks: .z01, .z02, .zip)
        unsigned char eocd[22]{};
        eocd[0] = 0x50; eocd[1] = 0x4b; eocd[2] = 0x05; eocd[3] = 0x06;
        eocd[4] = 2; eocd[5] = 0; // number of this disk = 2 (disks = 3)
        AtomicWrite(zipMain, std::string((const char *)eocd, sizeof(eocd)));
        SourceFile f1, f2, f3, fm;
        Check(CaptureSource(z01, f1) && CaptureSource(z02, f2) && CaptureSource(z03, f3) &&
                  CaptureSource(zipMain, fm),
              "capture spanned zip fixtures");
        std::vector<SourceFile> spanFiles{f1, f2, f3, fm};
        Check(TrimSplitSources(2, f1.path, spanFiles) && spanFiles.size() == 3,
              "spanned ZIP opened via .z01 trims decoy and keeps exact 3 volumes");
        for (const auto &p : {z01, z02, z03, zipMain})
            DeleteFileW(p.c_str());

        // 7z out-of-order list opened from .002
        std::vector<SourceFile> z7;
        for (int i = 1; i <= 4; ++i) {
            auto part = path + L"-ooo.7z.00" + std::to_wstring(i);
            std::string bytes(i <= 2 ? 64 : 4, 'x');
            if (i == 1)
                memcpy(bytes.data(), header, sizeof(header));
            AtomicWrite(part, bytes);
            SourceFile sf;
            Check(CaptureSource(part, sf), "capture out-of-order 7z fixture");
            z7.push_back(sf);
        }
        std::vector<SourceFile> ooo{z7[3], z7[1], z7[0], z7[2]};
        Check(TrimSplitSources(1, z7[1].path, ooo) && ooo.size() == 3,
              "7z out-of-order volumes opened via .002 trimmed accurately");
        for (const auto &sf : z7)
            DeleteFileW(sf.path.c_str());

        // Reject 10-digit overflowing .0000000001 suffix and accept 4-digit .0001 suffix
        auto overflowPart = path + L"-ov.7z.0000000001";
        std::string ovBytes(64, 'x');
        memcpy(ovBytes.data(), header, sizeof(header));
        AtomicWrite(overflowPart, ovBytes);
        SourceFile ovSf;
        Check(CaptureSource(overflowPart, ovSf), "capture 10-digit suffix fixture");
        std::vector<SourceFile> ovList{ovSf};
        Check(!TrimSplitSources(1, ovSf.path, ovList), "7z 10-digit volume suffix rejected");
        DeleteFileW(overflowPart.c_str());

        std::vector<SourceFile> z7four;
        for (int i = 1; i <= 4; ++i) {
            auto part = path + L"-4d.7z.000" + std::to_wstring(i);
            std::string bytes(i <= 2 ? 64 : 4, 'x');
            if (i == 1)
                memcpy(bytes.data(), header, sizeof(header));
            AtomicWrite(part, bytes);
            SourceFile sf;
            Check(CaptureSource(part, sf), "capture 4-digit 7z fixture");
            z7four.push_back(sf);
        }
        auto fourList = z7four;
        Check(TrimSplitSources(1, z7four[0].path, fourList) && fourList.size() == 3,
              "7z 4-digit volume suffix accepted and trimmed");
        for (const auto &sf : z7four)
            DeleteFileW(sf.path.c_str());

        // Decoy .001 with different prefix must not hijack 7z split matching; reject single-digit .1
        auto other7z = path + L"-other.7z.001";
        auto target7z = path + L"-target.7z.001";
        std::string partBytes(132, 'x');
        memcpy(partBytes.data(), header, sizeof(header));
        AtomicWrite(other7z, partBytes);
        AtomicWrite(target7z, partBytes);
        SourceFile otherSf, targetSf;
        Check(CaptureSource(other7z, otherSf) && CaptureSource(target7z, targetSf),
              "capture distinct-prefix 7z fixtures");
        std::vector<SourceFile> decoyMixed{otherSf, targetSf};
        Check(TrimSplitSources(1, targetSf.path, decoyMixed) && decoyMixed.size() == 1 &&
                  PathEquals(decoyMixed[0].path, targetSf.path),
              "7z ignores unrelated .001 archive in same folder");
        DeleteFileW(other7z.c_str());
        DeleteFileW(target7z.c_str());

        auto singleDigit = path + L"-single.7z.1";
        AtomicWrite(singleDigit, partBytes);
        SourceFile singleSf;
        Check(CaptureSource(singleDigit, singleSf), "capture single-digit suffix fixture");
        std::vector<SourceFile> singleList{singleSf};
        Check(!TrimSplitSources(1, singleSf.path, singleList), "7z rejects single-digit .1 volume suffix");
        DeleteFileW(singleDigit.c_str());

        // Spanned ZIP prefers matching root's stem .zip when another .zip exists
        auto otherZip = path + L"-other-span.zip";
        auto targetZip = path + L"-target-span.zip";
        auto targetZ01 = path + L"-target-span.z01";
        unsigned char eocdOther[22]{}, eocdTarget[22]{};
        eocdOther[0] = 0x50; eocdOther[1] = 0x4b; eocdOther[2] = 0x05; eocdOther[3] = 0x06;
        eocdOther[4] = 1; // 2 disks
        eocdTarget[0] = 0x50; eocdTarget[1] = 0x4b; eocdTarget[2] = 0x05; eocdTarget[3] = 0x06;
        eocdTarget[4] = 1; // 2 disks (.z01 + .zip)
        AtomicWrite(otherZip, std::string((const char *)eocdOther, sizeof(eocdOther)));
        AtomicWrite(targetZip, std::string((const char *)eocdTarget, sizeof(eocdTarget)));
        AtomicWrite(targetZ01, "part1");
        SourceFile oZipSf, tZipSf, tZ01Sf;
        Check(CaptureSource(otherZip, oZipSf) && CaptureSource(targetZip, tZipSf) &&
                  CaptureSource(targetZ01, tZ01Sf),
              "capture multi-zip spanned fixtures");
        std::vector<SourceFile> zipMixed{oZipSf, tZ01Sf, tZipSf};
        Check(TrimSplitSources(2, tZ01Sf.path, zipMixed) && zipMixed.size() == 2 &&
                  PathEquals(zipMixed[0].path, tZ01Sf.path) && PathEquals(zipMixed[1].path, tZipSf.path),
              "spanned ZIP matches root stem main .zip despite unrelated .zip");
        for (const auto &p : {otherZip, targetZip, targetZ01})
            DeleteFileW(p.c_str());
    }

    // GetInstallStatus regression checks
    {
        auto instRoot = path + L"-install-status";
        EnsureDirectory(instRoot);
        auto missingStatus = GetInstallStatus(instRoot);
        Check(!missingStatus.supported && !missingStatus.installed &&
                  missingStatus.detail.find(L"Bandizip.exe") != std::wstring::npos,
              "GetInstallStatus reports missing Bandizip.exe");

        // Unsupported host binary + invalid original engine + stale backup must not misreport missing backup
        auto fakeExe = Join(instRoot, L"Bandizip.exe");
        auto fakeArk = Join(instRoot, L"ark.x64.dll");
        auto fakeBak = Join(instRoot, OriginalDllName);
        AtomicWrite(fakeExe, "not-a-pe");
        AtomicWrite(fakeArk, "not-an-ark");
        AtomicWrite(fakeBak, "stale-backup");
        auto badHostStatus = GetInstallStatus(instRoot);
        Check(!badHostStatus.supported && !badHostStatus.installed &&
                  badHostStatus.detail.find(L"备份") == std::wstring::npos,
              "GetInstallStatus does not misreport backup error when intact engine is unsupported");
        std::error_code instErr;
        std::filesystem::remove_all(OutputPath(instRoot), instErr);
    }

    // LoadSettings regression checks: UTF-8 BOM, UTF-16LE BOM, multi-section, no-cache immediate reload, long path
    {
        auto lsDir = Join(Join(Join(path + L"-loadsettings", std::wstring(120, L's')), std::wstring(120, L't')),
                          L"cfg");
        Check(lsDir.size() > MAX_PATH && EnsureDirectory(lsDir), "prepare long-path settings dir");
        auto lsIni = Join(lsDir, L"settings.ini");
        wchar_t savedDataDir[32768];
        DWORD savedDataLen = GetEnvironmentVariableW(L"BZAP_DATA_DIR", savedDataDir, 32768);
        SetEnvironmentVariableW(L"BZAP_DATA_DIR", lsDir.c_str());

        std::string utf8BomIni = "\xEF\xBB\xBF"
                                 "# comment line\n"
                                 "; semicolon comment\n"
                                 "[Other]\n"
                                 "Enabled=0\n"
                                 "[general]\n"
                                 "enabled = 1\n"
                                 "NotifyFailures = 0\n"
                                 "FullPreflight = not_a_number\n"
                                 "RecycleAfterExtract = 1\n"
                                 "PromptOnExhausted = 0\n";
        Check(AtomicWrite(lsIni, utf8BomIni), "write UTF-8 BOM settings.ini");
        auto s1 = LoadSettings();
        Check(s1.enabled && !s1.notify && !s1.verify && s1.recycle && !s1.prompt,
              "LoadSettings parses UTF-8 BOM, comments, section scoping, case-insensitive keys, and fallback");

        // Overwrite immediately without flushing INI cache and verify zero-stale reload
        Check(AtomicWrite(lsIni, "[General]\nEnabled=0\nNotifyFailures=1\nFullPreflight=1\nRecycleAfterExtract=0\nPromptOnExhausted=1\n"),
              "overwrite settings.ini immediately");
        auto s2 = LoadSettings();
        Check(!s2.enabled && s2.notify && s2.verify && !s2.recycle && s2.prompt,
              "LoadSettings reflects immediate overwrite across long path without INI cache");

        // UTF-16LE BOM encoding
        std::wstring wideIni = L"[General]\r\nEnabled=0\r\nNotifyFailures=0\r\nFullPreflight=1\r\nRecycleAfterExtract=1\r\nPromptOnExhausted=0\r\n";
        std::string utf16Bytes("\xFF\xFE", 2);
        utf16Bytes.append(reinterpret_cast<const char *>(wideIni.data()), wideIni.size() * sizeof(wchar_t));
        Check(AtomicWrite(lsIni, utf16Bytes), "write UTF-16LE BOM settings.ini");
        auto s3 = LoadSettings();
        Check(!s3.enabled && !s3.notify && s3.verify && s3.recycle && !s3.prompt,
              "LoadSettings parses UTF-16LE BOM settings.ini");

        SetEnvironmentVariableW(L"BZAP_DATA_DIR", savedDataLen && savedDataLen < 32768 ? savedDataDir : nullptr);
        std::error_code lsErr;
        std::filesystem::remove_all(OutputPath(path + L"-loadsettings"), lsErr);
    }

    // Theme & LastDirectory settings + LocalNow format regression checks
    {
        auto extCfgDir = path + L"-extcfg";
        EnsureDirectory(extCfgDir);
        auto extIni = Join(extCfgDir, L"settings.ini");
        wchar_t savedDataDir[32768];
        DWORD savedDataLen = GetEnvironmentVariableW(L"BZAP_DATA_DIR", savedDataDir, 32768);
        SetEnvironmentVariableW(L"BZAP_DATA_DIR", extCfgDir.c_str());

        Check(AtomicWrite(extIni, "[General]\nTheme=DARK\nLastDirectory=D:\\Custom\\Bandizip\n"),
              "write theme and last directory settings");
        auto sDark = LoadSettings();
        Check(sDark.theme == L"dark" && sDark.lastDirectory == L"D:\\Custom\\Bandizip" && sDark.enabled &&
                  sDark.prompt,
              "LoadSettings parses Theme and LastDirectory without altering defaults");
        Check(AtomicWrite(extIni, "[General]\nTheme=light\n"), "write light theme setting");
        Check(LoadSettings().theme == L"light", "LoadSettings parses light theme");
        Check(AtomicWrite(extIni, "[General]\nTheme=invalid_value\n"), "write invalid theme setting");
        Check(LoadSettings().theme == L"auto", "LoadSettings falls back to auto on invalid theme");

        auto ln = LocalNow();
        Check(ln.size() == 19 && ln[4] == '-' && ln[7] == '-' && ln[10] == ' ' && ln[13] == ':' &&
                  ln[16] == ':',
              "LocalNow formats readable local timestamp");

        SetEnvironmentVariableW(L"BZAP_DATA_DIR", savedDataLen && savedDataLen < 32768 ? savedDataDir : nullptr);
        std::error_code extErr;
        std::filesystem::remove_all(OutputPath(extCfgDir), extErr);
    }

    // Installer manifest no-cache & long-path read regression check
    {
        auto cacheRoot = path + L"-inst-nocache";
        auto apDir = Join(cacheRoot, L"AutoPassword");
        EnsureDirectory(apDir);
        auto manifestFile = Join(apDir, L"installation.ini");
        auto fakeExe = Join(cacheRoot, L"Bandizip.exe");
        auto fakeArk = Join(cacheRoot, L"ark.x64.dll");
        AtomicWrite(fakeExe, "not-a-pe");
        AtomicWrite(fakeArk, "fake-proxy");
        auto fakeHash = FileHash(fakeArk);
        Check(AtomicWrite(manifestFile,
                          "[Installation]\r\nProduct=BandizipAutoPassword\r\nVersion=0.9.0\r\nProxySHA256=" +
                              fakeHash + "\r\nOriginalSHA256=" + std::string(64, '0') + "\r\n"),
              "write initial installation manifest");
        auto st1 = GetInstallStatus(cacheRoot);
        Check(st1.installed && st1.installedVersion == L"0.9.0", "reads initial manifest version");
        // 立即覆盖清单（不刷新 Win32 INI 缓存），验证 GetInstallStatus 实时读取新版本
        Check(AtomicWrite(manifestFile,
                          "[Installation]\r\nProduct=BandizipAutoPassword\r\nVersion=9.8.7\r\nProxySHA256=" +
                              fakeHash + "\r\nOriginalSHA256=" + std::string(64, '0') + "\r\n"),
              "overwrite installation manifest immediately");
        auto st2 = GetInstallStatus(cacheRoot);
        Check(st2.installed && st2.installedVersion == L"9.8.7" && st2.newerInstalled,
              "GetInstallStatus reads updated manifest without stale INI cache");
        std::error_code cErr;
        std::filesystem::remove_all(OutputPath(cacheRoot), cErr);
    }

    // Liquid Glass pixel surface, blur, composition & opaque alpha safety checks
    {
        using namespace bzap::ui;
        GdiplusSession gdiplus;
        Check(ParseThemeMode(L"LIGHT") == ThemeMode::Light && ParseThemeMode(L"Dark") == ThemeMode::Dark &&
                  ParseThemeMode(L"unknown") == ThemeMode::Auto,
              "ParseThemeMode handles valid and fallback values");
        HDC screen = GetDC(nullptr);
        PixelSurface surf, blurSurf;
        Check(!surf.Resize(screen, 0, 10) && !surf.valid(), "PixelSurface rejects zero width");
        Check(surf.Resize(screen, 64, 48) && surf.valid(), "PixelSurface allocates valid 32bpp DIB");
        auto pal = MakeGlassPalette(false);
        RenderSpatialBackdrop(surf, pal, 0.2f, 0.0f, 0.0f, 1.0f);
        BlurSurfaceFast(surf, blurSurf, 8);
        Check(blurSurf.valid() && blurSurf.width() == 64 && blurSurf.height() == 48,
              "BlurSurfaceFast produces matching dimensions");
        PixelSurface outSurf;
        Check(outSurf.Resize(screen, 64, 48), "output surface allocated");
        memcpy(outSurf.pixels(), surf.pixels(), 64 * 48 * sizeof(uint32_t));
        GlassPanelStyle gs;
        gs.radius = 12.0f;
        gs.tint = pal.glassTint;
        CompositeGlassPanel(outSurf, surf, blurSurf, {6, 6, 58, 42}, gs, pal);
        outSurf.pixels()[0] &= 0x00FFFFFFu;
        outSurf.MakeOpaque();
        Check((outSurf.pixels()[0] & 0xFF000000u) == 0xFF000000u &&
                  (outSurf.pixels()[24 * 64 + 32] & 0xFF000000u) == 0xFF000000u,
              "MakeOpaque guarantees full alpha across surface");

        // Custom danger focus ring renders red without leaking blue accent ring
        PixelSurface focusSurf;
        Check(focusSurf.Resize(screen, 64, 48), "focus surface allocated");
        uint32_t neutralBg = 0xFFFFFFFFu;
        for (int i = 0; i < 64 * 48; ++i)
            focusSurf.pixels()[i] = neutralBg;
        PixelSurface focusBlur;
        BlurSurfaceFast(focusSurf, focusBlur, 2);
        PixelSurface focusOut;
        Check(focusOut.Resize(screen, 64, 48), "focus out allocated");
        memcpy(focusOut.pixels(), focusSurf.pixels(), 64 * 48 * sizeof(uint32_t));
        GlassPanelStyle redFocus;
        redFocus.radius = 8.0f;
        redFocus.inset = true;
        redFocus.tint = ColorArgb::From(255, 255, 255, 255);
        redFocus.focusT = 1.0f;
        redFocus.useCustomFocusColor = true;
        redFocus.customFocusColor = pal.danger;
        CompositeGlassPanel(focusOut, focusSurf, focusBlur, {10, 10, 54, 38}, redFocus, pal);
        uint32_t ringPx = focusOut.pixels()[8 * 64 + 32];
        int ringR = (int)((ringPx >> 16) & 0xFFu);
        int ringB = (int)(ringPx & 0xFFu);
        Check(ringR > ringB + 20, "custom danger focus ring renders red instead of blue");

        // DrawGlassToast fades text smoothly without solid residual ghosting
        PixelSurface toastFaded, toastOpaque;
        Check(toastFaded.Resize(screen, 220, 60) && toastOpaque.Resize(screen, 220, 60),
              "toast test surfaces allocated");
        PixelSurface toastBg, toastBgBlur;
        Check(toastBg.Resize(screen, 220, 60), "toast bg allocated");
        for (int i = 0; i < 220 * 60; ++i)
            toastBg.pixels()[i] = 0xFFEDF2FAu;
        BlurSurfaceFast(toastBg, toastBgBlur, 4);
        memcpy(toastFaded.pixels(), toastBg.pixels(), 220 * 60 * sizeof(uint32_t));
        memcpy(toastOpaque.pixels(), toastBg.pixels(), 220 * 60 * sizeof(uint32_t));
        HFONT testFont = CreateFontW(-14, 0, 0, 0, FW_SEMIBOLD, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                                     OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY,
                                     DEFAULT_PITCH, L"Microsoft YaHei UI");
        RECT toastRect{20, 10, 200, 50};
        DrawGlassToast(toastFaded, toastBg, toastBgBlur, toastRect, L"已复制安装路径", testFont,
                       VectorIconKind::Check, pal.success, 0.05f, pal, 1.0f);
        DrawGlassToast(toastOpaque, toastBg, toastBgBlur, toastRect, L"已复制安装路径", testFont,
                       VectorIconKind::Check, pal.success, 1.0f, pal, 1.0f);
        int minFadedLum = 255, minOpaqueLum = 255;
        bool allOpaqueAlpha = true;
        for (int y = 16; y < 44; ++y) {
            for (int x = 56; x < 180; ++x) {
                uint32_t pf = toastFaded.pixels()[(size_t)y * 220 + x];
                uint32_t po = toastOpaque.pixels()[(size_t)y * 220 + x];
                if ((pf & 0xFF000000u) != 0xFF000000u || (po & 0xFF000000u) != 0xFF000000u)
                    allOpaqueAlpha = false;
                int lf = (int)(((pf >> 16) & 0xFFu) + ((pf >> 8) & 0xFFu) + (pf & 0xFFu)) / 3;
                int lo = (int)(((po >> 16) & 0xFFu) + ((po >> 8) & 0xFFu) + (po & 0xFFu)) / 3;
                if (lf < minFadedLum)
                    minFadedLum = lf;
                if (lo < minOpaqueLum)
                    minOpaqueLum = lo;
            }
        }
        Check(allOpaqueAlpha && minFadedLum > minOpaqueLum + 80,
              "DrawGlassToast fades text proportionally without ghosting and keeps full alpha");

        // New segmented thumb, tooltip, FolderOpen icon and BlendSurfaces safety
        PixelSurface blendA, blendB, blendOut;
        Check(blendA.Resize(screen, 160, 80) && blendB.Resize(screen, 160, 80) &&
                  blendOut.Resize(screen, 160, 80),
              "new component surfaces allocated");
        PixelSurface compBlur;
        RenderSpatialBackdrop(blendA, MakeGlassPalette(false), 0.1f, 0.0f, 0.0f, 1.0f);
        RenderSpatialBackdrop(blendB, MakeGlassPalette(true), 0.1f, 0.0f, 0.0f, 1.0f);
        BlurSurfaceFast(blendA, compBlur, 6);
        DrawSegmentedGlassThumb(blendA, blendA, compBlur, {20, 20, 84, 52}, 0.2f, 0.0f, 0.0f, pal, 1.0f);
        DrawGlassTooltip(blendA, blendA, compBlur, {20, 42, 60, 74}, L"复制安装路径", testFont, 0.9f, pal,
                         1.0f);
        DrawVectorIcon(blendA, VectorIconKind::FolderOpen, {90, 20, 114, 44}, pal.ink, 1.6f);
        BlendSurfaces(blendOut, blendA, blendB, 0.5f);
        bool blendValid = (blendOut.pixels()[0] & 0xFF000000u) == 0xFF000000u;
        int brA = (int)((blendA.pixels()[0] >> 16) & 0xFFu);
        int brB = (int)((blendB.pixels()[0] >> 16) & 0xFFu);
        int brM = (int)((blendOut.pixels()[0] >> 16) & 0xFFu);
        int expectedMid = (brA + brB) / 2;
        Check(blendValid && std::abs(brM - expectedMid) <= 2,
              "BlendSurfaces linearly blends surfaces and preserves opaque alpha");
        if (testFont)
            DeleteObject(testFont);
        if (screen)
            ReleaseDC(nullptr, screen);
    }

    // Viewport clamping sanity for large window centering and small window scroll
    Check(ScrollPosition(50, 792, 900) == 0, "ScrollPosition stays 0 when viewport exceeds content");
    Check(ScrollPosition(9999, 792, 540) == 792 - 540,
          "ScrollPosition clamps exactly to bottom of LogicalHeight");

    printf("PASS %d checks\n", checks);
    return 0;
}
