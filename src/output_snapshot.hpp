#pragma once
#include "common.hpp"
#include <filesystem>
#include <utility>

namespace bzap {
// Output identities are independent of recycle-bin eligibility.
inline std::wstring OutputPath(const std::wstring &path) {
    if (path.empty()) return {};
    DWORD length = GetFullPathNameW(path.c_str(), 0, nullptr, nullptr);
    if (!length || length > 32768) return {};
    std::wstring buf(length, L'\0');
    DWORD written = GetFullPathNameW(path.c_str(), length, buf.data(), nullptr);
    if (!written || written >= length) return {};
    std::wstring result(buf.data(), written);
    if (result.compare(0, 4, L"\\\\.\\") == 0) return {};
    if (result.compare(0, 4, L"\\\\?\\") == 0) return result;
    if (result.compare(0, 2, L"\\\\") == 0) return L"\\\\?\\UNC\\" + result.substr(2);
    return L"\\\\?\\" + result;
}
inline bool SameOutputPath(const std::wstring &a, const std::wstring &b) {
    auto left = OutputPath(a), right = OutputPath(b);
    return !left.empty() && !right.empty() && PathEquals(left, right);
}
// Only prepare an output inside the directory selected for this extraction.
// A native rename can supply a different path. Let the host handle that path
// without creating a placeholder or taking ownership for a retry.
inline bool WithinOutputRoot(const std::wstring &root, const std::wstring &path) {
    auto normRoot = OutputPath(root);
    if (normRoot.empty() || path.empty() || !std::filesystem::path(path).is_absolute())
        return false;
    auto full = OutputPath(path);
    auto prefix = normRoot.back() == L'\\' ? normRoot : normRoot + L'\\';
    if (full.size() <= prefix.size() ||
        CompareStringOrdinal(full.c_str(), (int)prefix.size(), prefix.c_str(), (int)prefix.size(), TRUE) !=
            CSTR_EQUAL)
        return false;
    for (size_t start = prefix.size(); start < full.size();) {
        auto end = full.find(L'\\', start);
        auto part = full.substr(start, end - start);
        if (part.empty() || part.back() == L'.' || part.back() == L' ' ||
            part.find_first_of(L":/") != std::wstring::npos)
            return false;
        if (end == std::wstring::npos)
            return true;
        DWORD attributes = GetFileAttributesW(full.substr(0, end).c_str());
        if (attributes != INVALID_FILE_ATTRIBUTES && (attributes & FILE_ATTRIBUTE_REPARSE_POINT))
            return false;
        start = end + 1;
    }
    return false;
}
struct OutputSnapshot {
    std::wstring path;
    BY_HANDLE_FILE_INFORMATION identity{};
    bool existed = false;
};
inline bool OutputInformation(HANDLE file, BY_HANDLE_FILE_INFORMATION &info) {
    if (!GetFileInformationByHandle(file, &info))
        return false;
    if ((info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) ||
        !(info.nFileIndexHigh || info.nFileIndexLow)) {
        SetLastError(ERROR_NOT_SUPPORTED);
        return false;
    }
    return true;
}
inline bool CaptureOutput(const std::wstring &path, OutputSnapshot &snapshot) {
    auto full = OutputPath(path);
    if (full.empty()) return false;
    HANDLE file = CreateFileW(full.c_str(), FILE_READ_ATTRIBUTES,
                              FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                              OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        if (GetLastError() != ERROR_FILE_NOT_FOUND) return false;
        snapshot = {};
        snapshot.path = path;
        return true;
    }
    BY_HANDLE_FILE_INFORMATION info{};
    bool valid = OutputInformation(file, info);
    CloseHandle(file);
    if (!valid) return false;
    // Preserve the backend's spelling for a later rename callback. The engine
    // applies its own long-path prefix; passing our normalized spelling back
    // can make it apply that prefix twice. Only filesystem calls normalize.
    snapshot = {path, info, true};
    return true;
}
inline bool SameOutputIdentity(const OutputSnapshot &a, const OutputSnapshot &b) {
    return a.existed && b.existed && SameOutputPath(a.path, b.path) &&
           a.identity.dwVolumeSerialNumber == b.identity.dwVolumeSerialNumber &&
           a.identity.nFileIndexHigh == b.identity.nFileIndexHigh &&
           a.identity.nFileIndexLow == b.identity.nFileIndexLow;
}
inline bool SameOutput(const OutputSnapshot &snapshot) {
    OutputSnapshot current;
    if (!CaptureOutput(snapshot.path, current) || current.existed != snapshot.existed) return false;
    return !snapshot.existed ||
           (SameOutputIdentity(snapshot, current) &&
            snapshot.identity.nFileSizeHigh == current.identity.nFileSizeHigh &&
            snapshot.identity.nFileSizeLow == current.identity.nFileSizeLow &&
            CompareFileTime(&snapshot.identity.ftLastWriteTime, &current.identity.ftLastWriteTime) == 0);
}
struct OutputOwner {
    OutputSnapshot first;
    bool placeholder = false;
    std::vector<std::wstring> createdDirectories;
};
inline bool ReserveNewOutput(const std::wstring &path, OutputOwner &owner) {
    // Reserve identity BEFORE the decoder writes, never adopt an unknown file
    // after failure. The native overwrite callback recognizes this empty file.
    HANDLE file = CreateFileW(OutputPath(path).c_str(), FILE_READ_ATTRIBUTES | DELETE,
                              FILE_SHARE_READ, nullptr,
                              CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;
    OutputSnapshot first{path, {}, true};
    bool valid = OutputInformation(file, first.identity);
    if (!valid) {
        FILE_DISPOSITION_INFO remove{TRUE};
        SetFileInformationByHandle(file, FileDispositionInfo, &remove, sizeof(remove));
    }
    CloseHandle(file);
    if (!valid) return false;
    auto dirs = std::move(owner.createdDirectories);
    owner = {std::move(first), true, std::move(dirs)};
    return true;
}
inline bool ReserveOutput(const std::wstring &path, OutputOwner &owner, const std::wstring &outputRoot = {}) {
    owner.createdDirectories.clear();
    OutputSnapshot first;
    if (CaptureOutput(path, first)) {
        if (first.existed) {
            owner = {std::move(first), false, {}};
            return true;
        }
    } else {
        if (GetLastError() != ERROR_PATH_NOT_FOUND)
            return false;
        auto parentDir = Directory(path);
        auto parent = OutputPath(parentDir);
        if (parent.empty())
            return false;
        if (!outputRoot.empty() && WithinOutputRoot(outputRoot, parentDir)) {
            auto normRoot = OutputPath(outputRoot);
            auto isDriveOrShareRoot = [](const std::wstring &p) {
                if (p.size() == 7 && p.compare(0, 4, L"\\\\?\\") == 0 && p[5] == L':' && p[6] == L'\\')
                    return true;
                if (p.size() > 8 && p.compare(0, 8, L"\\\\?\\UNC\\") == 0) {
                    auto slash1 = p.find(L'\\', 8);
                    if (slash1 == std::wstring::npos)
                        return true;
                    auto slash2 = p.find(L'\\', slash1 + 1);
                    return slash2 == std::wstring::npos || slash2 == p.size() - 1;
                }
                return false;
            };
            while (!normRoot.empty() && !isDriveOrShareRoot(normRoot) &&
                   (normRoot.back() == L'\\' || normRoot.back() == L'/'))
                normRoot.pop_back();
            DWORD rootAttrs = GetFileAttributesW(normRoot.c_str());
            if (rootAttrs == INVALID_FILE_ATTRIBUTES) {
                if (!EnsureDirectory(normRoot))
                    return false;
                rootAttrs = GetFileAttributesW(normRoot.c_str());
            }
            if (rootAttrs == INVALID_FILE_ATTRIBUTES || !(rootAttrs & FILE_ATTRIBUTE_DIRECTORY))
                return false;
            std::vector<std::wstring> pending;
            std::wstring cur = parent;
            while (cur.size() > normRoot.size()) {
                DWORD attrs = GetFileAttributesW(cur.c_str());
                if (attrs != INVALID_FILE_ATTRIBUTES) {
                    if (!(attrs & FILE_ATTRIBUTE_DIRECTORY) || (attrs & FILE_ATTRIBUTE_REPARSE_POINT))
                        return false;
                    break;
                }
                pending.push_back(cur);
                auto up = Directory(cur);
                if (up.empty() || up.size() >= cur.size())
                    break;
                cur = up;
            }
            for (auto it = pending.rbegin(); it != pending.rend(); ++it) {
                if (CreateDirectoryW(it->c_str(), nullptr)) {
                    owner.createdDirectories.push_back(*it);
                } else {
                    bool okExisting = false;
                    if (GetLastError() == ERROR_ALREADY_EXISTS) {
                        DWORD existingAttrs = GetFileAttributesW(it->c_str());
                        okExisting = existingAttrs != INVALID_FILE_ATTRIBUTES &&
                                     (existingAttrs & FILE_ATTRIBUTE_DIRECTORY) &&
                                     !(existingAttrs & FILE_ATTRIBUTE_REPARSE_POINT);
                    }
                    if (!okExisting) {
                        for (auto clean = owner.createdDirectories.rbegin();
                             clean != owner.createdDirectories.rend(); ++clean)
                            RemoveDirectoryW(clean->c_str());
                        owner.createdDirectories.clear();
                        return false;
                    }
                }
            }
        } else {
            std::error_code error;
            std::filesystem::create_directories(parent, error);
            if (error)
                return false;
        }
    }
    if (!ReserveNewOutput(path, owner)) {
        for (auto clean = owner.createdDirectories.rbegin(); clean != owner.createdDirectories.rend(); ++clean)
            RemoveDirectoryW(clean->c_str());
        owner.createdDirectories.clear();
        return false;
    }
    return true;
}
inline bool CaptureFailedOutput(const OutputOwner &owner, const std::wstring &path,
                                OutputSnapshot &snapshot) {
    return SameOutputPath(owner.first.path, path) && CaptureOutput(path, snapshot) &&
           (!snapshot.existed || SameOutputIdentity(owner.first, snapshot));
}
inline void RemoveEmptyPlaceholderFile(const OutputOwner &owner) {
    if (!owner.placeholder) return;
    HANDLE file = CreateFileW(OutputPath(owner.first.path).c_str(), DELETE | FILE_READ_ATTRIBUTES, 0, nullptr,
                              OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (file != INVALID_HANDLE_VALUE) {
        OutputSnapshot current{owner.first.path, {}, true};
        if (OutputInformation(file, current.identity) && SameOutputIdentity(owner.first, current) &&
            !current.identity.nFileSizeHigh && !current.identity.nFileSizeLow) {
            FILE_DISPOSITION_INFO remove{TRUE};
            SetFileInformationByHandle(file, FileDispositionInfo, &remove, sizeof(remove));
        }
        CloseHandle(file);
    }
}
inline void RemoveEmptyReservation(const OutputOwner &owner) {
    if (!owner.placeholder) return;
    RemoveEmptyPlaceholderFile(owner);
    for (auto it = owner.createdDirectories.rbegin(); it != owner.createdDirectories.rend(); ++it)
        RemoveDirectoryW(it->c_str());
}
} // namespace bzap
