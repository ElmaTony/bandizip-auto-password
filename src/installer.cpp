#include "installer.hpp"
#include "ark_compat.hpp"
#include "package_identity.hpp"
#include <array>
#include <atomic>
#include <optional>
#include <tlhelp32.h>

namespace bzap {
namespace {
struct InstallationLock {
    HANDLE handle = CreateMutexW(nullptr, FALSE, L"Local\\BandizipAutoPassword.Install.v1");
    bool acquired = false;
    InstallationLock() {
        if (handle) {
            auto r = WaitForSingleObject(handle, 5000);
            acquired = r == WAIT_OBJECT_0 || r == WAIT_ABANDONED;
        }
    }
    ~InstallationLock() {
        if (acquired)
            ReleaseMutex(handle);
        if (handle)
            CloseHandle(handle);
    }
};
std::wstring UniqueToken() {
    static std::atomic<unsigned long long> counter{0};
    return std::to_wstring(GetTickCount64()) + std::to_wstring(GetCurrentProcessId()) +
           std::to_wstring(counter.fetch_add(1) + 1);
}
std::wstring Full(const std::wstring &path) {
    if (path.empty())
        return {};
    wchar_t smallFull[512];
    DWORD n = GetFullPathNameW(path.c_str(), (DWORD)std::size(smallFull), smallFull, nullptr);
    if (!n || n > 32768)
        return {};
    std::wstring out;
    if (n < std::size(smallFull)) {
        out.assign(smallFull, n);
    } else {
        std::wstring buf(n, L'\0');
        DWORD m = GetFullPathNameW(path.c_str(), n, buf.data(), nullptr);
        if (!m || m >= n)
            return {};
        out.assign(buf.data(), m);
    }
    auto toExtended = [](const std::wstring &p) {
        if (p.compare(0, 4, L"\\\\?\\") == 0)
            return p;
        if (p.compare(0, 2, L"\\\\") == 0)
            return L"\\\\?\\UNC\\" + p.substr(2);
        return L"\\\\?\\" + p;
    };
    auto ext = out.size() >= 240 ? toExtended(out) : out;
    wchar_t smallLong[512];
    DWORD ln = GetLongPathNameW(ext.c_str(), smallLong, (DWORD)std::size(smallLong));
    if (ln > 0 && ln < std::size(smallLong)) {
        out.assign(smallLong, ln);
    } else if (ln >= std::size(smallLong) && ln <= 32768) {
        std::wstring lbuf(ln, L'\0');
        DWORD lm = GetLongPathNameW(ext.c_str(), lbuf.data(), ln);
        if (lm > 0 && lm < ln)
            out.assign(lbuf.data(), lm);
    }
    if (out.size() >= 7 && out.compare(0, 4, L"\\\\?\\") == 0 && out[5] == L':' && out[6] == L'\\')
        out.erase(0, 4);
    while (out.size() > 3 && (out.back() == L'\\' || out.back() == L'/'))
        out.pop_back();
    return out;
}
std::wstring WinPath(const std::wstring &path) {
    if (path.size() < 240)
        return path;
    if (path.compare(0, 4, L"\\\\?\\") == 0 || path.compare(0, 4, L"\\\\.\\") == 0)
        return path;
    if (path.compare(0, 2, L"\\\\") == 0)
        return L"\\\\?\\UNC\\" + path.substr(2);
    return L"\\\\?\\" + path;
}
std::wstring QueryProcessImage(HANDLE process) {
    wchar_t small[512];
    DWORD size = (DWORD)std::size(small);
    if (QueryFullProcessImageNameW(process, 0, small, &size))
        return std::wstring(small, size);
    if (GetLastError() != ERROR_INSUFFICIENT_BUFFER)
        return {};
    for (DWORD cap : {4096u, 32768u}) {
        std::wstring buf(cap, L'\0');
        size = cap;
        if (QueryFullProcessImageNameW(process, 0, buf.data(), &size)) {
            buf.resize(size);
            return buf;
        }
        if (GetLastError() != ERROR_INSUFFICIENT_BUFFER)
            return {};
    }
    return {};
}
std::wstring Manifest(const std::wstring &dir) {
    return Join(Join(dir, L"AutoPassword"), L"installation.ini");
}
std::wstring Ini(const std::wstring &path, const wchar_t *key) {
    if (!key || !*key)
        return {};
    std::vector<unsigned char> bytes;
    // 直接读取清单文件，避免 GetPrivateProfileStringW 的进程内 INI 缓存并兼容超长路径。
    if (!ReadFileBytes(path, bytes, 256 * 1024) || bytes.empty())
        return {};
    std::string text;
    if (bytes.size() >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF) {
        text.assign(reinterpret_cast<const char *>(bytes.data() + 3), bytes.size() - 3);
    } else if (bytes.size() >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE) {
        size_t wlen = (bytes.size() - 2) / sizeof(wchar_t);
        std::wstring wide(wlen, L'\0');
        if (wlen)
            memcpy(wide.data(), bytes.data() + 2, wlen * sizeof(wchar_t));
        text = Utf8(wide);
    } else {
        text.assign(reinterpret_cast<const char *>(bytes.data()), bytes.size());
    }
    auto trim = [](std::string_view sv) -> std::string_view {
        auto isSpace = [](unsigned char c) {
            return c == ' ' || c == '\t' || c == '\r' || c == '\v' || c == '\f';
        };
        while (!sv.empty() && isSpace((unsigned char)sv.front()))
            sv.remove_prefix(1);
        while (!sv.empty() && isSpace((unsigned char)sv.back()))
            sv.remove_suffix(1);
        return sv;
    };
    auto asciiEqI = [](std::string_view a, std::string_view b) -> bool {
        if (a.size() != b.size())
            return false;
        for (size_t i = 0; i < a.size(); ++i) {
            unsigned char ca = (unsigned char)a[i];
            unsigned char cb = (unsigned char)b[i];
            if (ca >= 'A' && ca <= 'Z')
                ca = (unsigned char)(ca - 'A' + 'a');
            if (cb >= 'A' && cb <= 'Z')
                cb = (unsigned char)(cb - 'A' + 'a');
            if (ca != cb)
                return false;
        }
        return true;
    };
    std::string targetKey = Utf8(key);
    bool inSection = false;
    size_t pos = 0;
    while (pos < text.size()) {
        size_t end = text.find('\n', pos);
        std::string_view line = end == std::string::npos
                                    ? std::string_view(text).substr(pos)
                                    : std::string_view(text).substr(pos, end - pos);
        pos = end == std::string::npos ? text.size() : end + 1;
        line = trim(line);
        if (line.empty() || line.front() == ';' || line.front() == '#')
            continue;
        if (line.front() == '[' && line.back() == ']') {
            inSection = asciiEqI(trim(line.substr(1, line.size() - 2)), "Installation");
            continue;
        }
        if (!inSection)
            continue;
        size_t eq = line.find('=');
        if (eq == std::string_view::npos)
            continue;
        auto curKey = trim(line.substr(0, eq));
        if (asciiEqI(curKey, targetKey)) {
            auto val = trim(line.substr(eq + 1));
            std::wstring wideVal = Wide(std::string(val));
            if (wideVal.empty() && !val.empty()) {
                int n = MultiByteToWideChar(CP_ACP, 0, val.data(), (int)val.size(), nullptr, 0);
                if (n > 0) {
                    wideVal.assign((size_t)n, L'\0');
                    MultiByteToWideChar(CP_ACP, 0, val.data(), (int)val.size(), wideVal.data(), n);
                }
            }
            return wideVal;
        }
    }
    return {};
}
// Historical manifests use three components. Also accept the four-component
// spelling used in Windows version resources, comparing numbers rather than text.
std::optional<std::array<unsigned, 4>> VersionParts(const std::wstring &version) {
    std::array<unsigned, 4> parts{};
    size_t pos = 0;
    for (size_t i = 0; i < parts.size(); ++i) {
        size_t start = pos;
        while (pos < version.size() && version[pos] >= L'0' && version[pos] <= L'9') {
            parts[i] = parts[i] * 10 + (version[pos++] - L'0');
            if (parts[i] > 65535)
                return std::nullopt;
        }
        if (pos == start)
            return std::nullopt;
        if (pos == version.size() && i >= 2)
            return parts;
        if (pos == version.size() || version[pos++] != L'.')
            return std::nullopt;
    }
    return std::nullopt;
}
std::string ValidSha256(const std::string &hash) {
    return hash.size() == 64 && hash.find_first_not_of("0123456789abcdef") == std::string::npos
               ? hash : std::string{};
}
std::string ManifestHash(const std::wstring &manifest) {
    if (Ini(manifest, L"Product") != L"BandizipAutoPassword")
        return {};
    return ValidSha256(Utf8(Ini(manifest, L"ProxySHA256")));
}
std::string ManifestOriginalHash(const std::wstring &manifest) {
    if (Ini(manifest, L"Product") != L"BandizipAutoPassword")
        return {};
    return ValidSha256(Utf8(Ini(manifest, L"OriginalSHA256")));
}
bool InUse(const std::wstring &dir) {
    auto targetGui = Full(Join(dir, L"Bandizip.exe"));
    auto targetCli = Full(Join(dir, L"bz.exe"));
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snapshot == INVALID_HANDLE_VALUE)
        return true;
    PROCESSENTRY32W item = {sizeof(item)};
    bool found = false;
    for (BOOL more = Process32FirstW(snapshot, &item); more; more = Process32NextW(snapshot, &item)) {
        if (_wcsicmp(item.szExeFile, L"Bandizip.exe") != 0 && _wcsicmp(item.szExeFile, L"bz.exe") != 0)
            continue;
        HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, item.th32ProcessID);
        if (!process) {
            if (GetLastError() == ERROR_ACCESS_DENIED) {
                found = true;
                break;
            }
            continue;
        }
        auto imagePath = QueryProcessImage(process);
        if (!imagePath.empty()) {
            auto full = Full(imagePath);
            if (PathEquals(full, targetGui) || PathEquals(full, targetCli))
                found = true;
        }
        CloseHandle(process);
        if (found)
            break;
    }
    CloseHandle(snapshot);
    return found;
}
InstallResult Failure(const std::wstring &message, DWORD code = 0) {
    if (!code)
        code = GetLastError();
    return {false, code, message + L"\n" + SystemError(code)};
}
struct ComponentDirectory {
    HANDLE handle = INVALID_HANDLE_VALUE;
    bool Open(const std::wstring &path) {
        auto target = WinPath(path);
        handle = CreateFileW(target.c_str(), FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE,
                             nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        if (handle == INVALID_HANDLE_VALUE)
            return false;
        BY_HANDLE_FILE_INFORMATION info{};
        if (!GetFileInformationByHandle(handle, &info))
            return false;
        if ((info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) != FILE_ATTRIBUTE_DIRECTORY) {
            SetLastError(ERROR_DIRECTORY);
            return false;
        }
        return true;
    }
    ~ComponentDirectory() {
        if (handle != INVALID_HANDLE_VALUE)
            CloseHandle(handle);
    }
};
bool CheckEngineMatch(const std::wstring &appPath, const std::wstring &dllPath, const std::string &expectedHash,
                      ArkAbiInfo &abi) {
    if (!VerifyArkFile(dllPath, abi))
        return false;
    if (!expectedHash.empty() && abi.sha256 != expectedHash) {
        abi.reason = L"解压引擎校验值与记录不匹配。";
        return false;
    }
    if (abi.libraryVersion != 0 && !ImageContainsU32InCode(appPath, abi.libraryVersion)) {
        abi.reason = L"Bandizip 主程序与当前解压引擎接口版本不匹配。";
        return false;
    }
    return true;
}
bool SaveManifest(const std::wstring &dir, const std::wstring &appVersion, const ArkAbiInfo &originalAbi,
                  const std::string &proxy) {
    auto body = "[Installation]\r\nProduct=BandizipAutoPassword\r\nVersion=" + Utf8(ProductVersion) +
                "\r\nAppVersion=" + Utf8(appVersion) +
                "\r\nEngineVersion=" + Utf8(originalAbi.engineVersion) +
                "\r\nArkSlots=" + std::to_string(originalAbi.slotCount) +
                "\r\nOriginalSHA256=" + originalAbi.sha256 +
                "\r\nProxySHA256=" + proxy +
                "\r\nInstalledUTC=" + UtcNow() + "\r\n";
    return AtomicWrite(Manifest(dir), body);
}
void CleanRetired(const std::wstring &directory) {
    auto folder = Join(directory, L"AutoPassword");
    WIN32_FIND_DATAW data{};
    HANDLE search = FindFirstFileW(WinPath(Join(folder, L"*.dll")).c_str(), &data);
    if (search == INVALID_HANDLE_VALUE) return;
    do {
        if (data.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) continue;
        std::wstring name = data.cFileName;
        if (name.size() < 5 || _wcsicmp(name.c_str() + name.size() - 4, L".dll"))
            continue;
        bool owned = false;
        for (auto prefix : {L"retired-", L"retired-proxy-", L"retired-backup-", L"uncommitted-"}) {
            size_t start = wcslen(prefix), end = name.size() - 4;
            if (name.compare(0, start, prefix) || start >= end) continue;
            bool numeric = true;
            for (size_t i = start; i < end; ++i) numeric = numeric && name[i] >= L'0' && name[i] <= L'9';
            owned = owned || numeric;
        }
        if (!owned) continue;
        // Delete through the checked handle. Loaded or otherwise locked files
        // remain available and are retried after the next successful operation.
        HANDLE file = CreateFileW(WinPath(Join(folder, name)).c_str(), DELETE | FILE_READ_ATTRIBUTES, 0, nullptr,
                                  OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        if (file == INVALID_HANDLE_VALUE) continue;
        BY_HANDLE_FILE_INFORMATION info{};
        if (GetFileInformationByHandle(file, &info) &&
            !(info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT))) {
            FILE_DISPOSITION_INFO remove{TRUE};
            SetFileInformationByHandle(file, FileDispositionInfo, &remove, sizeof(remove));
        }
        CloseHandle(file);
    } while (FindNextFileW(search, &data));
    FindClose(search);
}
void CleanStaleStages(const std::wstring &directory) {
    WIN32_FIND_DATAW data{};
    HANDLE search = FindFirstFileW(WinPath(Join(directory, L"ark.bzap-*.dll")).c_str(), &data);
    if (search == INVALID_HANDLE_VALUE)
        return;
    do {
        if (data.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT))
            continue;
        std::wstring name = data.cFileName;
        if (_wcsicmp(name.c_str(), OriginalDllName) == 0)
            continue;
        if (name.compare(0, 15, L"ark.bzap-stage-") != 0 && name.compare(0, 17, L"ark.bzap-restore-") != 0)
            continue;
        HANDLE file = CreateFileW(WinPath(Join(directory, name)).c_str(), DELETE | FILE_READ_ATTRIBUTES, 0, nullptr,
                                  OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        if (file == INVALID_HANDLE_VALUE)
            continue;
        BY_HANDLE_FILE_INFORMATION info{};
        if (GetFileInformationByHandle(file, &info) &&
            !(info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT))) {
            FILE_DISPOSITION_INFO remove{TRUE};
            SetFileInformationByHandle(file, FileDispositionInfo, &remove, sizeof(remove));
        }
        CloseHandle(file);
    } while (FindNextFileW(search, &data));
    FindClose(search);
}
} // namespace
InstallStatus GetInstallStatus(const std::wstring &directory) {
    InstallStatus out;
    out.directory = Full(directory);
    auto app = Join(out.directory, L"Bandizip.exe");
    auto engine = Join(out.directory, L"ark.x64.dll");
    auto backup = Join(out.directory, OriginalDllName);
    auto manifest = Manifest(out.directory);
    out.version = FileVersion(app);

    bool appValid = IsSupportedBandizipVersion(out.version) && IsAmd64Image(app);
    auto currentHash = FileHash(engine);
    auto manifestHash = ManifestHash(manifest);
    auto manifestOriginal = ManifestOriginalHash(manifest);
    bool engineExists = Exists(engine);
    bool backupExists = Exists(backup);
    bool engineIsProxy = engineExists &&
                         (currentHash == PackageSha256 || IsProxyArkFile(engine) ||
                          (!manifestHash.empty() && currentHash == manifestHash && currentHash != manifestOriginal));

    out.installed = engineIsProxy;
    out.canUninstall = !manifestHash.empty() || out.installed;

    ArkAbiInfo abi;
    if (out.installed) {
        out.backupValid = backupExists && CheckEngineMatch(app, backup, manifestOriginal, abi);
        out.supported = appValid && out.backupValid;
    } else if (engineExists) {
        bool engineValid = CheckEngineMatch(app, engine, "", abi);
        out.backupValid = backupExists && engineValid && FileHash(backup) == abi.sha256;
        out.supported = appValid && engineValid;
    } else if (backupExists) {
        out.backupValid = CheckEngineMatch(app, backup, manifestOriginal, abi);
        out.supported = appValid && out.backupValid;
    }

    if (abi.valid) {
        out.engineVersion = abi.engineVersion;
        out.arkSlots = abi.slotCount;
        out.exactVerified = abi.exactPinnedBuild && out.version == L"7.47.0.1";
    }

    if (out.installed) {
        out.installedVersion = currentHash == PackageSha256 ? ProductVersion : Ini(manifest, L"Version");
        if (out.installedVersion.empty())
            out.installedVersion = FileVersion(engine);
        auto installed = VersionParts(out.installedVersion), package = VersionParts(ProductVersion);
        if (installed && package) {
            out.updateAvailable = out.supported && *installed < *package;
            out.newerInstalled = *installed > *package;
        }
        if (out.installedVersion.empty())
            out.installedVersion = L"未知版本";
    }

    bool recovery = !engineExists && out.backupValid;
    if (!out.backupValid && (out.installed || (!engineExists && backupExists)))
        out.detail = L"原引擎备份缺失或校验失败，请先恢复与此 Bandizip 构建匹配的原版引擎。";
    else if (out.installed && !out.supported)
        out.detail = L"Bandizip 版本或引擎接口已变化，自动匹配已停用，请卸载插件";
    else if (out.updateAvailable)
        out.detail = L"已安装 " + out.installedVersion + L"，可更新到 " + ProductVersion;
    else if (out.newerInstalled)
        out.detail = L"已安装 " + out.installedVersion + L"，高于安装包 " + ProductVersion + L"。";
    else if (out.installed)
        out.detail = out.exactVerified
                         ? L"自动密码扩展已安装（" + out.version + L" 已完整验证）"
                         : L"自动密码扩展已安装（" + out.version + L" 兼容模式）";
    else if (recovery && out.supported)
        out.detail = L"解压引擎缺失，可从已校验的备份修复";
    else if (out.canUninstall && out.supported)
        out.detail = L"当前引擎已更新且兼容，可直接点击“安装接入”重新适配，或点击“卸载插件”清理旧记录。";
    else if (out.canUninstall)
        out.detail = L"当前引擎已变化，可点击“卸载插件”清理上次的接入记录。";
    else if (out.supported)
        out.detail = out.exactVerified
                         ? L"当前版本可安装（" + out.version + L" 已完整验证）"
                         : L"当前版本可安装（" + out.version + L" 已通过引擎 ABI 兼容校验）";
    else if (Exists(manifest))
        out.detail = L"Bandizip 组件已变化，当前自动密码未启用；原有解压功能保留";
    else if (!Exists(app))
        out.detail = L"未在选定目录找到 Bandizip.exe";
    else if (!appValid)
        out.detail = L"暂不支持这个 Bandizip 构建（需要 Bandizip 7.x+ Windows x64）";
    else if (!abi.reason.empty())
        out.detail = abi.reason;
    else
        out.detail = L"暂不支持这个 Bandizip 构建的解压引擎";
    return out;
}
InstallResult Install(const std::wstring &directory, const std::wstring &packageDirectory) {
    InstallationLock lock;
    if (!lock.acquired)
        return Failure(L"另一个安装或恢复操作正在进行", ERROR_BUSY);
    auto dir = Full(directory);
    auto app = Join(dir, L"Bandizip.exe");
    if (dir.empty() || !Exists(app))
        return Failure(L"这个文件夹内没有 Bandizip.exe", ERROR_PATH_NOT_FOUND);
    if (InUse(dir))
        return Failure(L"请先关闭 Bandizip 的所有窗口，再重新安装。", ERROR_BUSY);
    auto status = GetInstallStatus(dir);
    if (!status.supported || status.newerInstalled)
        return Failure(status.detail, ERROR_REVISION_MISMATCH);
    auto source = Join(packageDirectory, L"ark.x64.dll");
    auto proxyHash = FileHash(source);
    if (proxyHash != PackageSha256 || !IsAmd64Image(source))
        return Failure(L"扩展 DLL 与管理器不匹配，请重新解压完整安装包", ERROR_INVALID_DATA);
    auto engine = Join(dir, L"ark.x64.dll");
    auto backup = Join(dir, OriginalDllName);
    auto manifest = Manifest(dir);
    auto component = Join(dir, L"AutoPassword");
    if (!EnsureDirectory(component))
        return Failure(L"无法写入 Bandizip 文件夹，安装需要管理员权限");
    ComponentDirectory componentLock;
    if (!componentLock.Open(component))
        return Failure(L"无法确认扩展组件目录");
    CleanStaleStages(dir);

    ArkAbiInfo originalAbi;
    auto engineWin = WinPath(engine);
    auto backupWin = WinPath(backup);
    auto sourceWin = WinPath(source);
    if (!status.installed && Exists(engine)) {
        if (!CheckEngineMatch(app, engine, "", originalAbi))
            return Failure(originalAbi.reason.empty() ? L"当前解压引擎校验失败，已停止安装" : originalAbi.reason,
                           ERROR_INVALID_DATA);
        if (Exists(backup) && FileHash(backup) != originalAbi.sha256) {
            auto retiredBackup = WinPath(Join(component, L"retired-backup-" + UniqueToken() + L".dll"));
            if (!MoveFileExW(backupWin.c_str(), retiredBackup.c_str(), MOVEFILE_WRITE_THROUGH))
                return Failure(L"旧版引擎备份无法轮换，尚未替换任何组件");
        }
        if (!Exists(backup)) {
            if (!CopyFileW(engineWin.c_str(), backupWin.c_str(), TRUE))
                return Failure(L"备份原解压引擎失败，尚未替换任何组件");
        }
        if (FileHash(backup) != originalAbi.sha256)
            return Failure(L"原引擎备份校验失败，已停止安装", ERROR_CRC);
    } else {
        auto expectedOriginal = status.installed ? ManifestOriginalHash(manifest) : std::string{};
        if (!Exists(backup) || !CheckEngineMatch(app, backup, expectedOriginal, originalAbi))
            return Failure(originalAbi.reason.empty() ? L"原引擎备份缺失或校验失败，已停止安装" : originalAbi.reason,
                           ERROR_CRC);
    }

    if (FileHash(engine) == PackageSha256) {
        if (!SaveManifest(dir, status.version, originalAbi, proxyHash))
            return Failure(L"已安装的扩展校验通过，但无法更新安装记录");
        CleanRetired(dir);
        return {true, 0, L"当前扩展及原引擎备份校验通过，安装记录已更新。"};
    }
    if (!Exists(engine) && !CopyFileW(backupWin.c_str(), engineWin.c_str(), TRUE))
        return Failure(L"无法从已校验的备份恢复缺失的引擎");
    auto stage = Join(dir, L"ark.bzap-stage-" + UniqueToken() + L".dll");
    auto stageWin = WinPath(stage);
    if (!CopyFileW(sourceWin.c_str(), stageWin.c_str(), TRUE))
        return Failure(L"复制扩展失败，原组件保留");
    if (FileHash(stage) != proxyHash) {
        DeleteFileW(stageWin.c_str());
        return Failure(L"扩展复制后校验失败", ERROR_CRC);
    }
    auto retired = WinPath(Join(component, L"retired-" + UniqueToken() + L".dll"));
    if (!MoveFileExW(engineWin.c_str(), retired.c_str(), MOVEFILE_WRITE_THROUGH)) {
        DWORD error = GetLastError();
        DeleteFileW(stageWin.c_str());
        return Failure(L"当前解压引擎正在使用，尚未替换；请稍后重试", error);
    }
    if (!MoveFileExW(stageWin.c_str(), engineWin.c_str(), MOVEFILE_WRITE_THROUGH)) {
        DWORD error = GetLastError();
        MoveFileExW(retired.c_str(), engineWin.c_str(), MOVEFILE_WRITE_THROUGH);
        DeleteFileW(stageWin.c_str());
        return Failure(L"接入失败，已尝试恢复原组件", error);
    }
    if (!SaveManifest(dir, status.version, originalAbi, proxyHash)) {
        DWORD error = GetLastError();
        auto failed = WinPath(Join(component, L"uncommitted-" + UniqueToken() + L".dll"));
        MoveFileExW(engineWin.c_str(), failed.c_str(), MOVEFILE_WRITE_THROUGH);
        MoveFileExW(retired.c_str(), engineWin.c_str(), MOVEFILE_WRITE_THROUGH);
        return Failure(L"安装记录未能保存，已尝试恢复原组件", error);
    }
    CleanRetired(dir);
    return {true, 0, L"已安装。以后照常双击或使用原来的右键菜单解压即可。\n无需启动管理器或后台助手。"};
}
InstallResult Uninstall(const std::wstring &directory) {
    InstallationLock lock;
    if (!lock.acquired)
        return Failure(L"另一个安装或恢复操作正在进行", ERROR_BUSY);
    auto dir = Full(directory);
    auto app = Join(dir, L"Bandizip.exe");
    if (dir.empty() || !Exists(app))
        return Failure(L"这个文件夹内没有 Bandizip.exe", ERROR_PATH_NOT_FOUND);
    if (InUse(dir))
        return Failure(L"请先关闭 Bandizip 的所有窗口，再卸载插件。", ERROR_BUSY);
    auto manifest = Manifest(dir);
    auto engine = Join(dir, L"ark.x64.dll");
    auto backup = Join(dir, OriginalDllName);
    auto current = FileHash(engine);
    auto manifestHash = ManifestHash(manifest);
    auto manifestOriginal = ManifestOriginalHash(manifest);
    bool engineIsProxy = Exists(engine) && (current == PackageSha256 || IsProxyArkFile(engine) ||
                                            (!manifestHash.empty() && current == manifestHash &&
                                             current != manifestOriginal));
    auto proxyHash = engineIsProxy ? current : manifestHash;
    if (proxyHash.empty())
        return Failure(L"没有找到此扩展的安装记录，未改动任何组件", ERROR_FILE_NOT_FOUND);
    auto component = Directory(manifest);
    ComponentDirectory componentLock;
    if (!EnsureDirectory(component) || !componentLock.Open(component))
        return Failure(L"无法确认扩展组件目录");
    CleanStaleStages(dir);
    auto finish = [&](const wchar_t *message) -> InstallResult {
        auto inactive = WinPath(Join(Directory(manifest), L"installation.inactive.ini"));
        auto manifestWin = WinPath(manifest);
        if (!MoveFileExW(manifestWin.c_str(), inactive.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
            DWORD error = GetLastError();
            if (error != ERROR_FILE_NOT_FOUND)
                return Failure(L"解压引擎已保留，但安装记录未能停用。请解除文件占用后再次卸载。", error);
        }
        CleanRetired(dir);
        return {true, 0, message};
    };
    ArkAbiInfo backupAbi;
    auto engineWin = WinPath(engine);
    auto backupWin = WinPath(backup);
    if (!Exists(engine)) {
        if (!Exists(backup) || !CheckEngineMatch(app, backup, manifestOriginal, backupAbi))
            return Failure(backupAbi.reason.empty() ? L"原引擎备份缺失或校验失败，无法恢复缺失的引擎"
                                                    : backupAbi.reason,
                           ERROR_CRC);
        if (!CopyFileW(backupWin.c_str(), engineWin.c_str(), TRUE))
            return Failure(L"恢复缺失的引擎失败");
        return finish(L"已从校验通过的备份恢复原版解压引擎。");
    }
    if (!engineIsProxy && current != proxyHash) {
        // An application update may have replaced our DLL. Never roll back a
        // newer Bandizip engine while removing this extension.
        if (current.empty())
            return Failure(L"当前引擎无法读取，未自动覆盖组件", ERROR_READ_FAULT);
        if (Exists(backup) && FileHash(backup) != current) {
            auto retiredBackup = WinPath(Join(component, L"retired-backup-" + UniqueToken() + L".dll"));
            MoveFileExW(backupWin.c_str(), retiredBackup.c_str(), MOVEFILE_WRITE_THROUGH);
        }
        return finish(L"已保留当前解压引擎并停用扩展记录。");
    }
    if (!Exists(backup) || !CheckEngineMatch(app, backup, manifestOriginal, backupAbi))
        return Failure(backupAbi.reason.empty() ? L"原引擎备份缺失或校验失败，未覆盖当前组件" : backupAbi.reason,
                       ERROR_CRC);
    auto stage = Join(dir, L"ark.bzap-restore-" + UniqueToken() + L".dll");
    auto stageWin = WinPath(stage);
    if (!CopyFileW(backupWin.c_str(), stageWin.c_str(), TRUE))
        return Failure(L"准备恢复副本失败");
    if (FileHash(stage) != backupAbi.sha256) {
        DeleteFileW(stageWin.c_str());
        return Failure(L"恢复副本校验失败", ERROR_CRC);
    }
    auto retired = WinPath(Join(Directory(manifest), L"retired-proxy-" + UniqueToken() + L".dll"));
    if (!MoveFileExW(engineWin.c_str(), retired.c_str(), MOVEFILE_WRITE_THROUGH)) {
        DWORD error = GetLastError();
        DeleteFileW(stageWin.c_str());
        return Failure(L"扩展组件仍在使用，未改动安装", error);
    }
    if (!MoveFileExW(stageWin.c_str(), engineWin.c_str(), MOVEFILE_WRITE_THROUGH)) {
        DWORD error = GetLastError();
        MoveFileExW(retired.c_str(), engineWin.c_str(), MOVEFILE_WRITE_THROUGH);
        DeleteFileW(stageWin.c_str());
        return Failure(L"恢复失败，已尝试回滚", error);
    }
    return finish(L"已卸载插件并恢复原版解压引擎。");
}
} // namespace bzap
