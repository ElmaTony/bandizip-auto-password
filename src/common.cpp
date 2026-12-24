#include "common.hpp"
#include <algorithm>
#include <atomic>
#include <bcrypt.h>
#include <climits>
#include <cstdio>
#include <cstring>
#include <shellapi.h>
#include <shlobj.h>
#include <string_view>

namespace bzap {
namespace {
std::wstring ExtendedPath(const std::wstring &path) {
    if (path.empty())
        return {};
    wchar_t small[512];
    DWORD n = GetFullPathNameW(path.c_str(), (DWORD)std::size(small), small, nullptr);
    if (!n || n > 32768)
        return {};
    std::wstring result;
    if (n < std::size(small)) {
        result.assign(small, n);
    } else {
        std::wstring buf(n, L'\0');
        DWORD m = GetFullPathNameW(path.c_str(), n, buf.data(), nullptr);
        if (!m || m >= n)
            return {};
        result.assign(buf.data(), m);
    }
    if (result.compare(0, 4, L"\\\\?\\") == 0 || result.compare(0, 4, L"\\\\.\\") == 0)
        return result;
    if (result.compare(0, 2, L"\\\\") == 0)
        return L"\\\\?\\UNC\\" + result.substr(2);
    return L"\\\\?\\" + result;
}
bool IsExtendedRootOrDevice(const std::wstring &p) {
    if (p.compare(0, 4, L"\\\\.\\") == 0)
        return true;
    if (p.size() == 7 && p.compare(0, 4, L"\\\\?\\") == 0 && p[5] == L':' &&
        (p[6] == L'\\' || p[6] == L'/'))
        return true;
    if (p.size() > 8 && p.compare(0, 8, L"\\\\?\\UNC\\") == 0) {
        auto slash1 = p.find(L'\\', 8);
        if (slash1 == std::wstring::npos)
            return true;
        auto slash2 = p.find(L'\\', slash1 + 1);
        return slash2 == std::wstring::npos || slash2 == p.size() - 1;
    }
    return false;
}
std::string DigestToHex(const unsigned char (&digest)[32]) {
    const char *hex = "0123456789abcdef";
    std::string text;
    text.reserve(64);
    for (auto c : digest) {
        text += hex[c >> 4];
        text += hex[c & 15];
    }
    return text;
}
bool ReadEnvString(const wchar_t *name, std::wstring &out) {
    out.clear();
    wchar_t small[512];
    DWORD n = GetEnvironmentVariableW(name, small, (DWORD)std::size(small));
    if (!n || n > 32768)
        return false;
    if (n < std::size(small)) {
        out.assign(small, n);
        return true;
    }
    std::wstring buf(n, L'\0');
    DWORD m = GetEnvironmentVariableW(name, buf.data(), n);
    if (!m || m >= n)
        return false;
    out.assign(buf.data(), m);
    return true;
}
HANDLE OpenReadForPath(const std::wstring &path) {
    if (path.empty())
        return INVALID_HANDLE_VALUE;
    HANDLE file =
        CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file != INVALID_HANDLE_VALUE)
        return file;
    DWORD err = GetLastError();
    if (path.size() >= 240 || err == ERROR_PATH_NOT_FOUND || err == ERROR_FILE_NOT_FOUND ||
        err == ERROR_FILENAME_EXCED_RANGE) {
        auto extended = ExtendedPath(path);
        if (!extended.empty())
            file = CreateFileW(extended.c_str(), GENERIC_READ,
                               FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
                               FILE_ATTRIBUTE_NORMAL, nullptr);
    }
    return file;
}
} // namespace
std::wstring ModulePath(HMODULE module) {
    std::wstring path(32768, L'\0');
    DWORD n = GetModuleFileNameW(module, path.data(), (DWORD)path.size());
    if (!n || n >= path.size())
        return {};
    path.resize(n);
    return path;
}
std::wstring Directory(const std::wstring &path) {
    if (path.empty())
        return {};
    auto isPreservedRoot = [](const std::wstring &p) {
        if (p.size() == 1 && (p[0] == L'\\' || p[0] == L'/'))
            return true;
        if (p.size() == 3 && p[1] == L':' && (p[2] == L'\\' || p[2] == L'/'))
            return true;
        if (p.size() == 7 && p.compare(0, 4, L"\\\\?\\") == 0 && p[5] == L':' &&
            (p[6] == L'\\' || p[6] == L'/'))
            return true;
        return false;
    };
    std::wstring p = path;
    while (!isPreservedRoot(p) && !p.empty() && (p.back() == L'\\' || p.back() == L'/'))
        p.pop_back();
    if (isPreservedRoot(p))
        return p;
    auto n = p.find_last_of(L"\\/");
    if (n == std::wstring::npos)
        return {};
    if (n == 0)
        return p.substr(0, 1);
    if (n == 2 && p[1] == L':')
        return p.substr(0, 3);
    if (n == 6 && p.compare(0, 4, L"\\\\?\\") == 0 && p[5] == L':')
        return p.substr(0, 7);
    return p.substr(0, n);
}
std::wstring BaseName(const std::wstring &path) {
    auto n = path.find_last_of(L"\\/");
    return path.substr(n == std::wstring::npos ? 0 : n + 1);
}
std::wstring Join(const std::wstring &a, const std::wstring &b) {
    if (a.empty())
        return b;
    if (b.empty())
        return a;
    std::size_t skip = 0;
    while (skip < b.size() && (b[skip] == L'\\' || b[skip] == L'/'))
        ++skip;
    if (skip == b.size())
        return a;
    const wchar_t *tail = b.c_str() + skip;
    if (a.back() == L'\\' || a.back() == L'/')
        return a + tail;
    return a + L"\\" + tail;
}
bool PathEquals(const std::wstring &a, const std::wstring &b) {
    return CompareStringOrdinal(a.c_str(), -1, b.c_str(), -1, TRUE) == CSTR_EQUAL;
}
bool EnsureDirectory(const std::wstring &path) {
    if (path.empty()) {
        SetLastError(ERROR_PATH_NOT_FOUND);
        return false;
    }
    int code = SHCreateDirectoryExW(nullptr, path.c_str(), nullptr);
    if (code == ERROR_SUCCESS)
        return true;
    auto extended = ExtendedPath(path);
    DWORD attributes = GetFileAttributesW(extended.empty() ? path.c_str() : extended.c_str());
    if (attributes != INVALID_FILE_ATTRIBUTES) {
        if (attributes & FILE_ATTRIBUTE_DIRECTORY)
            return true;
        SetLastError(ERROR_ALREADY_EXISTS);
        return false;
    }
    if ((code == ERROR_FILENAME_EXCED_RANGE || code == ERROR_PATH_NOT_FOUND || code == ERROR_BAD_PATHNAME) &&
        !extended.empty() && extended.compare(0, 4, L"\\\\.\\") != 0) {
        std::wstring cur = extended;
        while (!IsExtendedRootOrDevice(cur) && !cur.empty() && (cur.back() == L'\\' || cur.back() == L'/'))
            cur.pop_back();
        std::vector<std::wstring> pending;
        for (;;) {
            DWORD curAttr = GetFileAttributesW(cur.c_str());
            if (curAttr != INVALID_FILE_ATTRIBUTES) {
                if (!(curAttr & FILE_ATTRIBUTE_DIRECTORY)) {
                    SetLastError(ERROR_ALREADY_EXISTS);
                    return false;
                }
                break;
            }
            DWORD attrErr = GetLastError();
            if (attrErr != ERROR_FILE_NOT_FOUND && attrErr != ERROR_PATH_NOT_FOUND) {
                SetLastError(attrErr);
                return false;
            }
            if (IsExtendedRootOrDevice(cur)) {
                SetLastError((DWORD)code);
                return false;
            }
            pending.push_back(cur);
            auto up = Directory(cur);
            if (up.empty() || up.size() >= cur.size())
                break;
            cur = std::move(up);
        }
        for (auto it = pending.rbegin(); it != pending.rend(); ++it) {
            if (!CreateDirectoryW(it->c_str(), nullptr)) {
                DWORD createErr = GetLastError();
                if (createErr == ERROR_ALREADY_EXISTS) {
                    DWORD existingAttr = GetFileAttributesW(it->c_str());
                    if (existingAttr != INVALID_FILE_ATTRIBUTES && (existingAttr & FILE_ATTRIBUTE_DIRECTORY))
                        continue;
                    SetLastError(ERROR_ALREADY_EXISTS);
                    return false;
                }
                SetLastError(createErr);
                return false;
            }
        }
        DWORD check = GetFileAttributesW(extended.c_str());
        if (check != INVALID_FILE_ATTRIBUTES && (check & FILE_ATTRIBUTE_DIRECTORY))
            return true;
        SetLastError((DWORD)code);
        return false;
    }
    SetLastError((DWORD)code);
    return false;
}
bool Exists(const std::wstring &path) {
    if (path.empty())
        return false;
    if (GetFileAttributesW(path.c_str()) != INVALID_FILE_ATTRIBUTES)
        return true;
    DWORD err = GetLastError();
    if (path.size() >= 240 &&
        (err == ERROR_PATH_NOT_FOUND || err == ERROR_FILE_NOT_FOUND || err == ERROR_FILENAME_EXCED_RANGE)) {
        auto extended = ExtendedPath(path);
        if (!extended.empty())
            return GetFileAttributesW(extended.c_str()) != INVALID_FILE_ATTRIBUTES;
    }
    return false;
}
std::wstring DataDirectory() {
    std::wstring overridePath;
    if (ReadEnvString(L"BZAP_DATA_DIR", overridePath)) {
        return EnsureDirectory(overridePath) ? overridePath : std::wstring{};
    }
    PWSTR local = nullptr;
    std::wstring result;
    if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_LocalAppData, KF_FLAG_CREATE, nullptr, &local))) {
        result = Join(local, L"BandizipAutoPassword");
        CoTaskMemFree(local);
    }
    return EnsureDirectory(result) ? result : std::wstring{};
}
std::wstring DefaultBandizipDirectory() {
    auto trimSlash = [](std::wstring path) {
        while (path.size() > 3 && (path.back() == L'\\' || path.back() == L'/'))
            path.pop_back();
        return path;
    };
    auto trimQuotesAndSpace = [](std::wstring value) {
        auto isSpace = [](wchar_t c) { return c == L' ' || c == L'\t' || c == L'\r' || c == L'\n'; };
        while (!value.empty() && isSpace(value.front()))
            value.erase(value.begin());
        while (!value.empty() && isSpace(value.back()))
            value.pop_back();
        if (value.size() >= 2 && value.front() == L'"' && value.back() == L'"')
            value = value.substr(1, value.size() - 2);
        return value;
    };
    auto queryRegRaw = [&](HKEY root, const wchar_t *subKey, const wchar_t *valueName) -> std::wstring {
        DWORD size = 0;
        if (RegGetValueW(root, subKey, valueName, RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ, nullptr, nullptr,
                         &size) != ERROR_SUCCESS ||
            size < sizeof(wchar_t) || size > 65536)
            return {};
        std::wstring buf(size / sizeof(wchar_t) + 1, L'\0');
        DWORD actual = size;
        if (RegGetValueW(root, subKey, valueName, RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ, nullptr, buf.data(),
                         &actual) != ERROR_SUCCESS)
            return {};
        buf.resize(wcsnlen(buf.data(), buf.size()));
        return trimSlash(trimQuotesAndSpace(std::move(buf)));
    };
    auto queryRegDir = [&](HKEY root, const wchar_t *subKey, const wchar_t *valueName) -> std::wstring {
        auto candidate = queryRegRaw(root, subKey, valueName);
        if (!candidate.empty() && Exists(Join(candidate, L"Bandizip.exe")))
            return candidate;
        return {};
    };
    auto queryRegDisplayIconDir = [&](HKEY root) -> std::wstring {
        auto rawIcon = queryRegRaw(root, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\Bandizip",
                                   L"DisplayIcon");
        if (rawIcon.empty())
            return {};
        // 先剥离外层双引号再截断图标索引，避免逗号位于引号内时残留前导引号。
        rawIcon = trimQuotesAndSpace(std::move(rawIcon));
        auto sep = rawIcon.find_last_of(L"\\/");
        if (sep != std::wstring::npos) {
            auto comma = rawIcon.find(L',', sep + 1);
            if (comma != std::wstring::npos)
                rawIcon.resize(comma);
        }
        auto exePath = trimQuotesAndSpace(std::move(rawIcon));
        if (_wcsicmp(BaseName(exePath).c_str(), L"Bandizip.exe") != 0)
            return {};
        auto dir = trimSlash(Directory(exePath));
        if (!dir.empty() && Exists(Join(dir, L"Bandizip.exe")))
            return dir;
        return {};
    };
    auto queryAppPathsDir = [&](HKEY root) -> std::wstring {
        static constexpr wchar_t subKey[] =
            L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths\\Bandizip.exe";
        auto exePath = queryRegRaw(root, subKey, nullptr);
        if (!exePath.empty() && _wcsicmp(BaseName(exePath).c_str(), L"Bandizip.exe") == 0) {
            auto dir = trimSlash(Directory(exePath));
            if (!dir.empty() && Exists(Join(dir, L"Bandizip.exe")))
                return dir;
        }
        auto pathList = queryRegRaw(root, subKey, L"Path");
        size_t start = 0;
        while (start < pathList.size()) {
            size_t sep = pathList.find(L';', start);
            auto part = sep == std::wstring::npos ? pathList.substr(start)
                                                  : pathList.substr(start, sep - start);
            part = trimSlash(trimQuotesAndSpace(std::move(part)));
            if (!part.empty() && Exists(Join(part, L"Bandizip.exe")))
                return part;
            if (sep == std::wstring::npos)
                break;
            start = sep + 1;
        }
        return {};
    };
    for (HKEY root : {HKEY_LOCAL_MACHINE, HKEY_CURRENT_USER}) {
        if (auto dir = queryRegDir(root, L"SOFTWARE\\Bandizip", L"ProgramFolder"); !dir.empty())
            return dir;
        if (auto dir = queryRegDir(root, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\Bandizip",
                                   L"InstallLocation");
            !dir.empty())
            return dir;
        if (auto dir = queryRegDisplayIconDir(root); !dir.empty())
            return dir;
    }
    for (HKEY root : {HKEY_LOCAL_MACHINE, HKEY_CURRENT_USER}) {
        if (auto dir = queryAppPathsDir(root); !dir.empty())
            return dir;
    }
    wchar_t folder[MAX_PATH];
    std::wstring programFilesBandizip;
    if (SUCCEEDED(SHGetFolderPathW(nullptr, CSIDL_PROGRAM_FILES, nullptr, SHGFP_TYPE_CURRENT, folder))) {
        programFilesBandizip = Join(folder, L"Bandizip");
        if (Exists(Join(programFilesBandizip, L"Bandizip.exe")))
            return programFilesBandizip;
    }
    PWSTR local = nullptr;
    if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_LocalAppData, 0, nullptr, &local))) {
        auto userDir = Join(Join(local, L"Programs"), L"Bandizip");
        CoTaskMemFree(local);
        if (Exists(Join(userDir, L"Bandizip.exe")))
            return userDir;
    }
    for (HKEY root : {HKEY_LOCAL_MACHINE, HKEY_CURRENT_USER}) {
        if (auto fallback = queryRegRaw(root, L"SOFTWARE\\Bandizip", L"ProgramFolder"); !fallback.empty())
            return fallback;
    }
    if (!programFilesBandizip.empty())
        return programFilesBandizip;
    return L"C:\\Program Files\\Bandizip";
}
std::string Utf8(const std::wstring &s) {
    if (s.empty() || s.size() > (std::size_t)INT_MAX)
        return {};
    int n = WideCharToMultiByte(CP_UTF8, 0, s.data(), (int)s.size(), nullptr, 0, nullptr, nullptr);
    if (n <= 0)
        return {};
    std::string out(n, '\0');
    if (WideCharToMultiByte(CP_UTF8, 0, s.data(), (int)s.size(), out.data(), n, nullptr, nullptr) <= 0)
        return {};
    return out;
}
std::wstring Wide(const std::string &s) {
    if (s.empty() || s.size() > (std::size_t)INT_MAX)
        return {};
    int n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s.data(), (int)s.size(), nullptr, 0);
    if (n <= 0)
        return {};
    std::wstring out(n, L'\0');
    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s.data(), (int)s.size(), out.data(), n) <= 0)
        return {};
    return out;
}
std::string Json(const std::wstring &s) {
    std::string out = "\"";
    for (unsigned char c : Utf8(s)) {
        switch (c) {
        case '"':
            out += "\\\"";
            break;
        case '\\':
            out += "\\\\";
            break;
        case '\n':
            out += "\\n";
            break;
        case '\r':
            out += "\\r";
            break;
        case '\t':
            out += "\\t";
            break;
        default:
            if (c < 32) {
                char b[7];
                snprintf(b, sizeof(b), "\\u%04x", c);
                out += b;
            } else
                out += (char)c;
        }
    }
    return out + '"';
}
std::string UtcNow() {
    SYSTEMTIME t;
    GetSystemTime(&t);
    char b[40];
    snprintf(b, sizeof(b), "%04u-%02u-%02uT%02u:%02u:%02uZ", t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute,
             t.wSecond);
    return b;
}
std::string LocalNow() {
    SYSTEMTIME t;
    GetLocalTime(&t);
    char b[40];
    snprintf(b, sizeof(b), "%04u-%02u-%02u %02u:%02u:%02u", t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute,
             t.wSecond);
    return b;
}
bool ReadFileBytes(const std::wstring &path, std::vector<unsigned char> &bytes, std::size_t maximum) {
    bytes.clear();
    HANDLE file = OpenReadForPath(path);
    if (file == INVALID_HANDLE_VALUE)
        return false;
    LARGE_INTEGER size;
    bool ok =
        GetFileSizeEx(file, &size) && size.QuadPart >= 0 && size.QuadPart <= MAXDWORD &&
        (unsigned long long)size.QuadPart <= maximum;
    if (ok) {
        bytes.resize((size_t)size.QuadPart);
        size_t offset = 0;
        while (offset < bytes.size()) {
            DWORD chunk = (DWORD)std::min<size_t>(bytes.size() - offset, 1u << 20);
            DWORD done = 0;
            if (!ReadFile(file, bytes.data() + offset, chunk, &done, nullptr) || done == 0) {
                ok = false;
                break;
            }
            offset += done;
        }
    }
    CloseHandle(file);
    if (!ok)
        bytes.clear();
    return ok;
}
std::string Sha256Hex(const unsigned char *data, std::size_t size) {
    if (size && !data)
        return {};
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    std::vector<unsigned char> object;
    DWORD length = 0, done = 0;
    unsigned char digest[32] = {};
    bool ok = false;
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) >= 0 &&
        BCryptGetProperty(alg, BCRYPT_OBJECT_LENGTH, (PUCHAR)&length, sizeof(length), &done, 0) >= 0) {
        object.resize(length);
        if (BCryptCreateHash(alg, &hash, object.data(), length, nullptr, 0, 0) >= 0) {
            ok = true;
            std::size_t offset = 0;
            while (offset < size) {
                ULONG chunk = (ULONG)std::min<std::size_t>(size - offset, 16u << 20);
                if (BCryptHashData(hash, const_cast<PUCHAR>(data + offset), chunk, 0) < 0) {
                    ok = false;
                    break;
                }
                offset += chunk;
            }
            if (ok)
                ok = BCryptFinishHash(hash, digest, sizeof(digest), 0) >= 0;
        }
    }
    if (hash)
        BCryptDestroyHash(hash);
    if (alg)
        BCryptCloseAlgorithmProvider(alg, 0);
    return ok ? DigestToHex(digest) : std::string{};
}
std::string FileHash(const std::wstring &path) {
    HANDLE file = OpenReadForPath(path);
    if (file == INVALID_HANDLE_VALUE)
        return {};
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    std::vector<unsigned char> object;
    DWORD length = 0, done = 0;
    unsigned char digest[32] = {};
    bool ok = false;
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) >= 0 &&
        BCryptGetProperty(alg, BCRYPT_OBJECT_LENGTH, (PUCHAR)&length, sizeof(length), &done, 0) >= 0) {
        object.resize(length);
        if (BCryptCreateHash(alg, &hash, object.data(), length, nullptr, 0, 0) >= 0) {
            unsigned char buffer[65536];
            DWORD count;
            ok = true;
            for (;;) {
                if (!ReadFile(file, buffer, sizeof(buffer), &count, nullptr)) {
                    ok = false;
                    break;
                }
                if (!count)
                    break;
                if (BCryptHashData(hash, buffer, count, 0) < 0) {
                    ok = false;
                    break;
                }
            }
            if (ok)
                ok = BCryptFinishHash(hash, digest, sizeof(digest), 0) >= 0;
        }
    }
    if (hash)
        BCryptDestroyHash(hash);
    if (alg)
        BCryptCloseAlgorithmProvider(alg, 0);
    CloseHandle(file);
    return ok ? DigestToHex(digest) : std::string{};
}
std::wstring FileVersion(const std::wstring &path) {
    if (path.empty())
        return {};
    std::wstring target = path;
    DWORD unused = 0;
    DWORD n = GetFileVersionInfoSizeW(target.c_str(), &unused);
    if (!n && target.size() >= 240) {
        auto extended = ExtendedPath(target);
        if (!extended.empty()) {
            target = std::move(extended);
            n = GetFileVersionInfoSizeW(target.c_str(), &unused);
        }
    }
    if (!n || n > 1024 * 1024)
        return {};
    std::vector<unsigned char> data(n);
    if (!GetFileVersionInfoW(target.c_str(), 0, n, data.data()))
        return {};
    VS_FIXEDFILEINFO *info = nullptr;
    UINT size = 0;
    if (!VerQueryValueW(data.data(), L"\\", (void **)&info, &size) || size < sizeof(*info))
        return {};
    return std::to_wstring(HIWORD(info->dwFileVersionMS)) + L"." +
           std::to_wstring(LOWORD(info->dwFileVersionMS)) + L"." +
           std::to_wstring(HIWORD(info->dwFileVersionLS)) + L"." +
           std::to_wstring(LOWORD(info->dwFileVersionLS));
}
bool IsAmd64Image(const std::wstring &path) {
    HANDLE file = OpenReadForPath(path);
    if (file == INVALID_HANDLE_VALUE)
        return false;
    IMAGE_DOS_HEADER dos{};
    IMAGE_NT_HEADERS64 nt{};
    DWORD read = 0;
    bool valid = ReadFile(file, &dos, sizeof(dos), &read, nullptr) && read == sizeof(dos) &&
                 dos.e_magic == IMAGE_DOS_SIGNATURE && dos.e_lfanew >= (LONG)sizeof(dos);
    LARGE_INTEGER offset{};
    offset.QuadPart = dos.e_lfanew;
    valid = valid && SetFilePointerEx(file, offset, nullptr, FILE_BEGIN) &&
            ReadFile(file, &nt, sizeof(nt), &read, nullptr) && read == sizeof(nt) &&
            nt.Signature == IMAGE_NT_SIGNATURE && nt.FileHeader.Machine == IMAGE_FILE_MACHINE_AMD64 &&
            nt.OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC;
    CloseHandle(file);
    return valid;
}
bool AtomicWrite(const std::wstring &path, const std::string &data) {
    if (path.empty() || data.size() > (std::size_t)MAXDWORD) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return false;
    }
    std::wstring target = path;
    if (target.size() >= 220) {
        auto extended = ExtendedPath(target);
        if (!extended.empty())
            target = std::move(extended);
    }
    static std::atomic<unsigned long long> sequence{0};
    auto suffix = L".tmp-" + std::to_wstring(GetCurrentProcessId()) + L"-" +
                  std::to_wstring(GetTickCount64()) + L"-" + std::to_wstring(sequence++);
    auto temporary = target + suffix;
    HANDLE file =
        CreateFileW(temporary.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        DWORD err = GetLastError();
        if (err == ERROR_PATH_NOT_FOUND || err == ERROR_FILENAME_EXCED_RANGE) {
            auto extended = ExtendedPath(path);
            if (!extended.empty() && extended != target) {
                target = std::move(extended);
                temporary = target + suffix;
                file = CreateFileW(temporary.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW,
                                   FILE_ATTRIBUTE_NORMAL, nullptr);
            }
        }
    }
    if (file == INVALID_HANDLE_VALUE)
        return false;
    bool ok = true;
    DWORD error = ERROR_SUCCESS;
    size_t offset = 0;
    while (offset < data.size()) {
        DWORD chunk = (DWORD)std::min<size_t>(data.size() - offset, 1u << 20);
        DWORD done = 0;
        if (!WriteFile(file, data.data() + offset, chunk, &done, nullptr)) {
            ok = false;
            error = GetLastError();
            break;
        }
        if (done == 0) {
            ok = false;
            error = ERROR_WRITE_FAULT;
            break;
        }
        offset += done;
    }
    if (ok && !FlushFileBuffers(file)) {
        ok = false;
        error = GetLastError();
    }
    CloseHandle(file);
    if (ok &&
        !MoveFileExW(temporary.c_str(), target.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        ok = false;
        error = GetLastError();
    }
    if (!ok) {
        DeleteFileW(temporary.c_str());
        SetLastError(error);
    }
    return ok;
}
Settings LoadSettings() {
    Settings s;
    auto directory = DataDirectory();
    if (directory.empty())
        return s;
    auto ini = Join(directory, L"settings.ini");
    std::vector<unsigned char> bytes;
    // 直接读取文件解析，避免 GetPrivateProfileIntW 在进程内缓存 INI 导致设置变更不实时生效，同时支持超长路径。
    if (!ReadFileBytes(ini, bytes, 256 * 1024) || bytes.empty())
        return s;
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
    auto asciiEqualIgnoreCase = [](std::string_view a, const char *b) -> bool {
        size_t len = strlen(b);
        if (a.size() != len)
            return false;
        for (size_t i = 0; i < len; ++i) {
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
    auto parseBoolInt = [](std::string_view val, bool fallback) -> bool {
        if (val.empty())
            return fallback;
        size_t i = 0;
        if (val[i] == '+' || val[i] == '-')
            ++i;
        if (i >= val.size())
            return fallback;
        bool nonZero = false;
        for (; i < val.size(); ++i) {
            unsigned char c = (unsigned char)val[i];
            if (c < '0' || c > '9')
                return fallback;
            if (c != '0')
                nonZero = true;
        }
        return nonZero;
    };
    bool inGeneral = false;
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
            auto section = trim(line.substr(1, line.size() - 2));
            inGeneral = asciiEqualIgnoreCase(section, "General");
            continue;
        }
        if (!inGeneral)
            continue;
        size_t eq = line.find('=');
        if (eq == std::string_view::npos)
            continue;
        auto key = trim(line.substr(0, eq));
        auto val = trim(line.substr(eq + 1));
        if (asciiEqualIgnoreCase(key, "Enabled"))
            s.enabled = parseBoolInt(val, s.enabled);
        else if (asciiEqualIgnoreCase(key, "NotifyFailures"))
            s.notify = parseBoolInt(val, s.notify);
        else if (asciiEqualIgnoreCase(key, "FullPreflight"))
            s.verify = parseBoolInt(val, s.verify);
        else if (asciiEqualIgnoreCase(key, "RecycleAfterExtract"))
            s.recycle = parseBoolInt(val, s.recycle);
        else if (asciiEqualIgnoreCase(key, "PromptOnExhausted"))
            s.prompt = parseBoolInt(val, s.prompt);
        else if (asciiEqualIgnoreCase(key, "Theme")) {
            std::string normalized;
            normalized.reserve(val.size());
            for (char ch : val) {
                unsigned char c = (unsigned char)ch;
                if (c >= 'A' && c <= 'Z')
                    c = (unsigned char)(c - 'A' + 'a');
                normalized.push_back((char)c);
            }
            if (normalized == "light")
                s.theme = L"light";
            else if (normalized == "dark")
                s.theme = L"dark";
            else
                s.theme = L"auto";
        } else if (asciiEqualIgnoreCase(key, "LastDirectory")) {
            std::string rawVal(val);
            s.lastDirectory = Wide(rawVal);
        }
    }
    return s;
}
bool HasUnattendedSwitch() {
    int argc = 0;
    auto argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    if (!argv)
        return false;
    bool unattended = false;
    for (int i = 1; i < argc; ++i) {
        if (_wcsicmp(argv[i], L"-y") == 0 || _wcsicmp(argv[i], L"-yyyy") == 0 ||
            _wcsicmp(argv[i], L"/y") == 0 || _wcsicmp(argv[i], L"/yyyy") == 0) {
            unattended = true;
            break;
        }
    }
    LocalFree(argv);
    return unattended;
}
bool IsInteractiveDesktop() {
    HWINSTA station = GetProcessWindowStation();
    if (!station)
        return true;
    USEROBJECTFLAGS flags{};
    if (!GetUserObjectInformationW(station, UOI_FLAGS, &flags, sizeof(flags), nullptr))
        return true;
    return (flags.dwFlags & WSF_VISIBLE) != 0;
}
void Trace(const std::wstring &text) {
    std::wstring path;
    if (!ReadEnvString(L"BZAP_TRACE", path))
        return;
    HANDLE file = CreateFileW(path.c_str(), FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                              nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        DWORD err = GetLastError();
        if (path.size() >= 240 || err == ERROR_PATH_NOT_FOUND || err == ERROR_FILENAME_EXCED_RANGE) {
            auto extended = ExtendedPath(path);
            if (!extended.empty())
                file = CreateFileW(extended.c_str(), FILE_APPEND_DATA,
                                   FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                                   OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        }
    }
    if (file == INVALID_HANDLE_VALUE)
        return;
    auto line = std::to_string(GetCurrentProcessId()) + " " + Utf8(text) + "\r\n";
    DWORD done;
    WriteFile(file, line.data(), (DWORD)line.size(), &done, nullptr);
    CloseHandle(file);
}
std::wstring SystemError(DWORD error) {
    wchar_t *message = nullptr;
    FormatMessageW(FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM |
                       FORMAT_MESSAGE_IGNORE_INSERTS,
                   nullptr, error, 0, (PWSTR)&message, 0, nullptr);
    std::wstring result = message ? message : L"未知错误";
    if (message)
        LocalFree(message);
    while (!result.empty() &&
           (result.back() == L'\r' || result.back() == L'\n' || result.back() == L' ' || result.back() == L'\t'))
        result.pop_back();
    if (result.empty())
        result = L"未知错误";
    return result + L"（" + std::to_wstring(error) + L"）";
}
} // namespace bzap
