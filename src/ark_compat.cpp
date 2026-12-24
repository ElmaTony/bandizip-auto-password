#include "ark_compat.hpp"
#include "ark_abi.hpp"
#include "common.hpp"
#include <algorithm>
#include <array>
#include <cstring>
#include <softpub.h>
#include <vector>
#include <wintrust.h>

namespace bzap {
namespace {
struct SectionRange {
    std::uint32_t rva = 0;
    std::uint32_t virtualSize = 0;
    std::uint32_t rawOffset = 0;
    std::uint32_t rawSize = 0;
    std::uint32_t characteristics = 0;
};

template <class T> bool ReadAt(const BYTE *base, std::size_t size, std::size_t offset, T &out) {
    if (!base || offset > size || sizeof(T) > size - offset)
        return false;
    std::memcpy(&out, base + offset, sizeof(T));
    return true;
}

bool ParseNtHeaders(const BYTE *base, std::size_t size, IMAGE_DOS_HEADER &dos, IMAGE_NT_HEADERS64 &nt,
                    std::size_t &sectionOffset) {
    if (!ReadAt(base, size, 0, dos) || dos.e_magic != IMAGE_DOS_SIGNATURE || dos.e_lfanew < (LONG)sizeof(dos) ||
        (dos.e_lfanew & 3) != 0)
        return false;
    std::size_t ntOffset = (std::size_t)dos.e_lfanew;
    if (!ReadAt(base, size, ntOffset, nt) || nt.Signature != IMAGE_NT_SIGNATURE ||
        nt.FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64 ||
        nt.OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC || nt.FileHeader.NumberOfSections == 0 ||
        nt.FileHeader.NumberOfSections > 96)
        return false;
    sectionOffset = ntOffset + sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER) + nt.FileHeader.SizeOfOptionalHeader;
    std::size_t tableBytes = (std::size_t)nt.FileHeader.NumberOfSections * sizeof(IMAGE_SECTION_HEADER);
    return sectionOffset <= size && tableBytes <= size - sectionOffset;
}

bool ParseLoadedNtHeaders(const BYTE *base, IMAGE_DOS_HEADER &dos, IMAGE_NT_HEADERS64 &nt,
                          std::size_t &sectionOffset) {
    if (!base)
        return false;
    MEMORY_BASIC_INFORMATION mbi{};
    if (!VirtualQuery(base, &mbi, sizeof(mbi)) || mbi.State != MEM_COMMIT ||
        (mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD)))
        return false;
    std::size_t regionAvail =
        (std::size_t)mbi.RegionSize - (std::size_t)(base - reinterpret_cast<const BYTE *>(mbi.BaseAddress));
    if (!ReadAt(base, regionAvail, 0, dos) || dos.e_magic != IMAGE_DOS_SIGNATURE ||
        dos.e_lfanew < (LONG)sizeof(dos) || (dos.e_lfanew & 3) != 0 || dos.e_lfanew > 64 * 1024)
        return false;
    std::size_t ntOffset = (std::size_t)dos.e_lfanew;
    if (!ReadAt(base, regionAvail, ntOffset, nt) || nt.Signature != IMAGE_NT_SIGNATURE ||
        nt.FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64 ||
        nt.OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC || nt.FileHeader.NumberOfSections == 0 ||
        nt.FileHeader.NumberOfSections > 96)
        return false;
    std::size_t headerLimit = nt.OptionalHeader.SizeOfHeaders;
    if (headerLimit == 0 || headerLimit > 64 * 1024)
        return false;
    std::size_t readableLimit = std::min(headerLimit, regionAvail);
    sectionOffset = ntOffset + sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER) + nt.FileHeader.SizeOfOptionalHeader;
    std::size_t tableBytes = (std::size_t)nt.FileHeader.NumberOfSections * sizeof(IMAGE_SECTION_HEADER);
    return sectionOffset <= readableLimit && tableBytes <= readableLimit - sectionOffset;
}

bool IsValidBcdDate(std::uint32_t value) {
    if (value < 0x20150101u || value > 0x20991231u)
        return false;
    for (int shift = 0; shift < 32; shift += 4) {
        if (((value >> shift) & 0xfu) > 9u)
            return false;
    }
    unsigned month = ((value >> 12) & 0xfu) * 10u + ((value >> 8) & 0xfu);
    unsigned day = ((value >> 4) & 0xfu) * 10u + (value & 0xfu);
    return month >= 1 && month <= 12 && day >= 1 && day <= 31;
}

std::uint32_t ComputePeChecksum(const std::vector<unsigned char> &raw, std::size_t checksumOffset) {
    std::uint64_t sum = 0;
    auto skip = [&](std::size_t idx) { return idx >= checksumOffset && idx < checksumOffset + 4; };
    for (std::size_t i = 0; i + 1 < raw.size(); i += 2) {
        std::uint16_t lo = skip(i) ? 0 : raw[i];
        std::uint16_t hi = skip(i + 1) ? 0 : raw[i + 1];
        std::uint16_t word = (std::uint16_t)(lo | (hi << 8));
        sum += word;
        sum = (sum & 0xffffu) + (sum >> 16);
    }
    if (raw.size() & 1u) {
        std::size_t last = raw.size() - 1;
        if (!skip(last)) {
            sum += raw[last];
            sum = (sum & 0xffffu) + (sum >> 16);
        }
    }
    while (sum >> 16)
        sum = (sum & 0xffffu) + (sum >> 16);
    sum += raw.size();
    return (std::uint32_t)sum;
}

bool VerifyAuthenticodeOffline(const std::wstring &path, bool allowExpiredWithChecksum, bool checksumValid,
                               std::wstring &reason) {
    std::wstring trustPath = path;
    if (path.size() >= 240 && path.compare(0, 4, L"\\\\?\\") != 0) {
        DWORD n = GetFullPathNameW(path.c_str(), 0, nullptr, nullptr);
        if (n > 0 && n <= 32768) {
            std::wstring full(n, L'\0');
            DWORD m = GetFullPathNameW(path.c_str(), n, full.data(), nullptr);
            if (m > 0 && m < n) {
                full.resize(m);
                if (full.compare(0, 2, L"\\\\") == 0)
                    trustPath = L"\\\\?\\UNC\\" + full.substr(2);
                else if (full.compare(0, 4, L"\\\\?\\") != 0 && full.compare(0, 4, L"\\\\.\\") != 0)
                    trustPath = L"\\\\?\\" + full;
                else
                    trustPath = std::move(full);
            }
        }
    }

    WINTRUST_FILE_INFO fileInfo{};
    fileInfo.cbStruct = sizeof(fileInfo);
    fileInfo.pcwszFilePath = trustPath.c_str();

    GUID policy = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    WINTRUST_DATA trust{};
    trust.cbStruct = sizeof(trust);
    trust.dwUIChoice = WTD_UI_NONE;
    trust.fdwRevocationChecks = WTD_REVOKE_NONE;
    trust.dwUnionChoice = WTD_CHOICE_FILE;
    trust.pFile = &fileInfo;
    trust.dwStateAction = WTD_STATEACTION_VERIFY;
    trust.dwProvFlags = WTD_REVOCATION_CHECK_NONE | WTD_CACHE_ONLY_URL_RETRIEVAL;

    LONG status = WinVerifyTrust(static_cast<HWND>(INVALID_HANDLE_VALUE), &policy, &trust);
    trust.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(static_cast<HWND>(INVALID_HANDLE_VALUE), &policy, &trust);

    if (status == ERROR_SUCCESS)
        return true;
    if (status == CERT_E_EXPIRED && allowExpiredWithChecksum && checksumValid)
        return true;
    reason = L"解压引擎数字签名校验未通过，文件可能已损坏或被修改。";
    return false;
}

std::size_t SectionSpan(const SectionRange &sec, bool) {
    return sec.virtualSize ? sec.virtualSize : sec.rawSize;
}

std::size_t SectionEndForRva(const std::vector<SectionRange> &sections, std::size_t imageSize, std::uint64_t rva,
                             bool isMemoryImage) {
    for (const auto &sec : sections) {
        if ((sec.characteristics & IMAGE_SCN_MEM_DISCARDABLE) || sec.rva >= imageSize)
            continue;
        std::uint64_t span = SectionSpan(sec, isMemoryImage);
        if (rva >= sec.rva && rva < (std::uint64_t)sec.rva + span)
            return std::min<std::size_t>(imageSize, (std::size_t)((std::uint64_t)sec.rva + span));
    }
    return 0;
}

bool InExecutableSection(const std::vector<SectionRange> &sections, std::size_t imageSize, std::uint64_t rva,
                         std::size_t minBytes, bool isMemoryImage) {
    if (rva > imageSize || minBytes > imageSize - rva)
        return false;
    for (const auto &sec : sections) {
        if ((sec.characteristics & IMAGE_SCN_MEM_DISCARDABLE) || sec.rva >= imageSize)
            continue;
        if (!(sec.characteristics & IMAGE_SCN_MEM_EXECUTE) || !(sec.characteristics & IMAGE_SCN_MEM_READ))
            continue;
        std::uint64_t span = SectionSpan(sec, isMemoryImage);
        if (rva >= sec.rva && rva + minBytes <= (std::uint64_t)sec.rva + span)
            return true;
    }
    return false;
}

bool InReadableDataSection(const std::vector<SectionRange> &sections, std::size_t imageSize, std::uint64_t rva,
                           std::size_t minBytes, bool isMemoryImage) {
    if (rva > imageSize || minBytes > imageSize - rva)
        return false;
    for (const auto &sec : sections) {
        if ((sec.characteristics & IMAGE_SCN_MEM_DISCARDABLE) || sec.rva >= imageSize)
            continue;
        if (sec.characteristics & IMAGE_SCN_MEM_EXECUTE)
            continue;
        if (!(sec.characteristics & IMAGE_SCN_MEM_READ))
            continue;
        std::uint64_t span = SectionSpan(sec, isMemoryImage);
        if (rva >= sec.rva && rva + minBytes <= (std::uint64_t)sec.rva + span)
            return true;
    }
    return false;
}

bool InReadableRange(const std::vector<SectionRange> &sections, std::size_t imageSize, std::size_t headerSize,
                     std::uint64_t rva, std::size_t minBytes, bool isMemoryImage, std::size_t *availBytes = nullptr) {
    if (rva > imageSize || minBytes > imageSize - rva)
        return false;
    if (rva + minBytes <= headerSize) {
        if (availBytes)
            *availBytes = std::min(imageSize, headerSize) - (std::size_t)rva;
        return true;
    }
    for (const auto &sec : sections) {
        if ((sec.characteristics & IMAGE_SCN_MEM_DISCARDABLE) || sec.rva >= imageSize)
            continue;
        if (!(sec.characteristics & IMAGE_SCN_MEM_READ))
            continue;
        std::uint64_t span = SectionSpan(sec, isMemoryImage);
        if (rva >= sec.rva && rva + minBytes <= (std::uint64_t)sec.rva + span) {
            if (availBytes) {
                std::size_t end = std::min<std::size_t>(imageSize, (std::size_t)((std::uint64_t)sec.rva + span));
                *availBytes = end - (std::size_t)rva;
            }
            return true;
        }
    }
    return false;
}

std::size_t FindBytes(const BYTE *haystack, std::size_t start, std::size_t end, const void *needle,
                      std::size_t needleSize) {
    if (!haystack || !needle || needleSize == 0 || end <= start || needleSize > end - start)
        return SIZE_MAX;
    const BYTE *begin = haystack + start;
    const BYTE *limit = haystack + end;
    const BYTE *pat = static_cast<const BYTE *>(needle);
    const BYTE *found = std::search(begin, limit, pat, pat + needleSize);
    return found == limit ? SIZE_MAX : (std::size_t)(found - haystack);
}

bool ReadExportNamesAndAddress(const BYTE *image, std::size_t imageSize, const IMAGE_NT_HEADERS64 &nt,
                               const std::vector<SectionRange> &sections, bool isMemoryImage,
                               std::uint32_t &createArkRva, bool &hasCreateArk, bool &hasCreateCompressor,
                               bool &hasProxyMarker) {
    createArkRva = 0;
    hasCreateArk = false;
    hasCreateCompressor = false;
    hasProxyMarker = false;
    const std::size_t headerSize = nt.OptionalHeader.SizeOfHeaders;
    const auto &dir = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (!dir.VirtualAddress || dir.Size < sizeof(IMAGE_EXPORT_DIRECTORY))
        return false;
    if (!InReadableRange(sections, imageSize, headerSize, dir.VirtualAddress, sizeof(IMAGE_EXPORT_DIRECTORY),
                         isMemoryImage))
        return false;
    IMAGE_EXPORT_DIRECTORY exp{};
    if (!ReadAt(image, imageSize, dir.VirtualAddress, exp))
        return false;
    if (exp.NumberOfNames == 0 || exp.NumberOfNames > 8192 || exp.NumberOfFunctions == 0 ||
        exp.NumberOfFunctions > 8192)
        return false;
    if (!InReadableRange(sections, imageSize, headerSize, exp.AddressOfNames,
                         (std::size_t)exp.NumberOfNames * sizeof(std::uint32_t), isMemoryImage) ||
        !InReadableRange(sections, imageSize, headerSize, exp.AddressOfNameOrdinals,
                         (std::size_t)exp.NumberOfNames * sizeof(std::uint16_t), isMemoryImage) ||
        !InReadableRange(sections, imageSize, headerSize, exp.AddressOfFunctions,
                         (std::size_t)exp.NumberOfFunctions * sizeof(std::uint32_t), isMemoryImage))
        return false;
    for (std::uint32_t i = 0; i < exp.NumberOfNames; ++i) {
        std::uint32_t nameRva = 0;
        std::uint16_t ordinal = 0;
        if (!ReadAt(image, imageSize, (std::size_t)exp.AddressOfNames + i * sizeof(std::uint32_t), nameRva) ||
            !ReadAt(image, imageSize, (std::size_t)exp.AddressOfNameOrdinals + i * sizeof(std::uint16_t), ordinal))
            return false;
        std::size_t avail = 0;
        if (ordinal >= exp.NumberOfFunctions ||
            !InReadableRange(sections, imageSize, headerSize, nameRva, 1, isMemoryImage, &avail))
            return false;
        const char *name = reinterpret_cast<const char *>(image + nameRva);
        std::size_t maxLen = std::min<std::size_t>(256, avail);
        std::size_t len = strnlen(name, maxLen);
        if (len == maxLen)
            return false;
        if (strcmp(name, "BzapPluginVersion") == 0) {
            hasProxyMarker = true;
        } else if (strcmp(name, "CreateArk") == 0) {
            std::uint32_t fnRva = 0;
            if (!ReadAt(image, imageSize, (std::size_t)exp.AddressOfFunctions + ordinal * sizeof(std::uint32_t), fnRva))
                return false;
            // Reject forwarded exports pointing inside export directory
            if (fnRva >= dir.VirtualAddress && fnRva < dir.VirtualAddress + dir.Size)
                return false;
            hasCreateArk = true;
            createArkRva = fnRva;
        } else if (strcmp(name, "CreateArkCompressor") == 0) {
            std::uint32_t fnRva = 0;
            if (!ReadAt(image, imageSize, (std::size_t)exp.AddressOfFunctions + ordinal * sizeof(std::uint32_t), fnRva))
                return false;
            if (fnRva >= dir.VirtualAddress && fnRva < dir.VirtualAddress + dir.Size)
                return false;
            hasCreateCompressor = true;
        }
    }
    return true;
}

unsigned ExtractCreateArkVersion(const BYTE *image, std::size_t codeLimit, std::uint32_t createArkRva) {
    if (!createArkRva || createArkRva >= codeLimit || codeLimit - createArkRva < 5)
        return 0;
    const BYTE *code = image + createArkRva;
    std::size_t limit = std::min<std::size_t>(56, codeLimit - createArkRva);
    for (std::size_t i = 0; i + 5 <= limit; ++i) {
        // cmp ecx/eax/edx, imm32 (81 f9 / 81 f8 / 81 fa <u32>) or mov r8d, imm32 (41 b8 <u32>)
        if (i + 6 <= limit && ((code[i] == 0x81 && (code[i + 1] == 0xf9 || code[i + 1] == 0xf8 || code[i + 1] == 0xfa)) ||
                               (code[i] == 0x41 && code[i + 1] == 0xb8))) {
            std::uint32_t val = 0;
            std::memcpy(&val, code + i + 2, sizeof(val));
            if (IsValidBcdDate(val))
                return val;
        }
        // cmp eax, imm32 (3d <u32>) or mov eax/ecx/edx, imm32 (b8 / b9 / ba <u32>)
        if (code[i] == 0x3d || code[i] == 0xb8 || code[i] == 0xb9 || code[i] == 0xba) {
            std::uint32_t val = 0;
            std::memcpy(&val, code + i + 1, sizeof(val));
            if (IsValidBcdDate(val))
                return val;
        }
    }
    return 0;
}

struct RttiCol {
    std::uint32_t signature;
    std::uint32_t offset;
    std::uint32_t constructorDisp;
    std::uint32_t typeDescriptor;
    std::uint32_t classHierarchy;
    std::uint32_t self;
};

struct RttiChd {
    std::uint32_t signature;
    std::uint32_t attributes;
    std::uint32_t numBaseClasses;
    std::uint32_t baseClassArray;
};

struct RttiBcd {
    std::uint32_t typeDescriptor;
    std::uint32_t numContainedBases;
    std::int32_t mdisp;
    std::int32_t pdisp;
    std::int32_t vdisp;
    std::uint32_t attributes;
};

bool ColInheritsType(const BYTE *image, std::size_t imageSize, const std::vector<SectionRange> &sections,
                     bool isMemoryImage, std::uint32_t colRva, std::uint32_t targetTdRva) {
    RttiCol col{};
    if (!InReadableDataSection(sections, imageSize, colRva, sizeof(col), isMemoryImage) ||
        !ReadAt(image, imageSize, colRva, col))
        return false;
    if (col.signature != 1 || col.self != colRva)
        return false;
    if (col.typeDescriptor == targetTdRva)
        return true;
    RttiChd chd{};
    if (!InReadableDataSection(sections, imageSize, col.classHierarchy, sizeof(chd), isMemoryImage) ||
        !ReadAt(image, imageSize, col.classHierarchy, chd))
        return false;
    if (chd.numBaseClasses == 0 || chd.numBaseClasses > 64)
        return false;
    if (!InReadableDataSection(sections, imageSize, chd.baseClassArray,
                               (std::size_t)chd.numBaseClasses * sizeof(std::uint32_t), isMemoryImage))
        return false;
    for (std::uint32_t i = 0; i < chd.numBaseClasses; ++i) {
        std::uint32_t bcdRva = 0;
        if (!ReadAt(image, imageSize, (std::size_t)chd.baseClassArray + i * sizeof(std::uint32_t), bcdRva))
            return false;
        RttiBcd bcd{};
        if (!InReadableDataSection(sections, imageSize, bcdRva, sizeof(bcd), isMemoryImage) ||
            !ReadAt(image, imageSize, bcdRva, bcd))
            return false;
        if (bcd.typeDescriptor == targetTdRva)
            return true;
    }
    return false;
}

bool IsSimpleMemberGetter(const BYTE *image, std::size_t imageSize, const std::vector<SectionRange> &sections,
                          bool isMemoryImage, std::uint64_t rva, std::uint32_t &memberOffset) {
    memberOffset = 0;
    if (!InExecutableSection(sections, imageSize, rva, 4, isMemoryImage))
        return false;
    std::size_t secEnd = SectionEndForRva(sections, imageSize, rva, isMemoryImage);
    if (secEnd <= rva)
        return false;
    const BYTE *code = image + rva;
    std::size_t avail = std::min<std::size_t>(20, secEnd - (std::size_t)rva);
    // 典型 x64 成员访问：mov eax, [rcx+disp8/disp32]; ret
    if (avail >= 4 && code[0] == 0x8b && code[1] == 0x41 && code[3] == 0xc3) {
        memberOffset = code[2];
        return true;
    }
    if (avail >= 7 && code[0] == 0x8b && code[1] == 0x81 && code[6] == 0xc3) {
        std::memcpy(&memberOffset, code + 2, sizeof(memberOffset));
        return true;
    }
    // movzx eax, byte ptr [rcx+disp8/disp32]; ret
    if (avail >= 5 && code[0] == 0x0f && code[1] == 0xb6 && code[2] == 0x41 && code[4] == 0xc3) {
        memberOffset = code[3];
        return true;
    }
    if (avail >= 8 && code[0] == 0x0f && code[1] == 0xb6 && code[2] == 0x81 && code[7] == 0xc3) {
        std::memcpy(&memberOffset, code + 3, sizeof(memberOffset));
        return true;
    }
    // 纯 thunk 尾跳：jmp rel32（且目标位于可执行节内）
    if (avail >= 5 && code[0] == 0xe9) {
        std::int32_t rel = 0;
        std::memcpy(&rel, code + 1, sizeof(rel));
        std::int64_t target = (std::int64_t)rva + 5 + rel;
        if (target >= 0 && InExecutableSection(sections, imageSize, (std::uint64_t)target, 1, isMemoryImage))
            return true;
    }
    // cmp dword ptr [rcx+disp8/32], 0; setne al; ret
    if (avail >= 8 && code[0] == 0x83 && code[1] == 0x79 && code[3] == 0x00 && code[4] == 0x0f &&
        code[5] == 0x95 && code[6] == 0xc0 && code[7] == 0xc3) {
        memberOffset = code[2];
        return true;
    }
    if (avail >= 11 && code[0] == 0x83 && code[1] == 0xb9 && code[6] == 0x00 && code[7] == 0x0f &&
        code[8] == 0x95 && code[9] == 0xc0 && code[10] == 0xc3) {
        std::memcpy(&memberOffset, code + 2, sizeof(memberOffset));
        return true;
    }
    // 排除重量级函数序言，仅允许极简 getter 以 ret (0xc3) 结尾
    auto isPrologue = [&]() {
        if (code[0] == 0x55)
            return true;
        if (avail >= 2 && code[0] == 0x40 && (code[1] == 0x53 || code[1] == 0x55 || code[1] == 0x56 || code[1] == 0x57))
            return true;
        if (avail >= 3 && code[0] == 0x48 && code[1] == 0x83 && code[2] == 0xec)
            return true;
        if (avail >= 4 && code[0] == 0x48 && code[1] == 0x89 && code[2] == 0x5c && code[3] == 0x24)
            return true;
        return false;
    };
    if (!isPrologue() && avail >= 5 &&
        ((code[0] == 0x8b && (code[1] == 0x41 || code[1] == 0x81)) ||
         (code[0] == 0x48 && code[1] == 0x8b && code[2] == 0x41) ||
         (code[0] == 0x33 && code[1] == 0xc0) ||
         (code[0] == 0x83 && (code[1] == 0x79 || code[1] == 0xb9)))) {
        for (std::size_t i = 2; i < avail; ++i) {
            if (code[i] == 0xc3)
                return true;
        }
    }
    return false;
}

bool ContainsBytesWindow(const BYTE *image, std::size_t limitEnd, std::uint64_t startRva, std::size_t window,
                         const void *pat, std::size_t patLen) {
    if (startRva >= limitEnd)
        return false;
    std::size_t end = std::min<std::size_t>(limitEnd, (std::size_t)startRva + window);
    return FindBytes(image, (std::size_t)startRva, end, pat, patLen) != SIZE_MAX;
}

bool ExtractAttribOffsetFromSlot28(const BYTE *image, std::size_t imageSize,
                                   const std::vector<SectionRange> &sections, bool isMemoryImage,
                                   std::uint64_t slot28Rva, std::size_t &attribOffset) {
    std::size_t secEnd = SectionEndForRva(sections, imageSize, slot28Rva, isMemoryImage);
    if (!secEnd || slot28Rva >= secEnd)
        return false;
    std::size_t end = std::min<std::size_t>(secEnd, (std::size_t)slot28Rva + 384);
    const std::uint8_t errBytes[4] = {0x31, 0x00, 0x00, 0xa0}; // 0xa0000031
    for (std::size_t p = (std::size_t)slot28Rva; p + 12 < end; ++p) {
        // f6 4? <off8> 10  (test byte ptr [reg+off8], 0x10)，排除 r/m=4 的 SIB 编码
        if (image[p] == 0xf6 && (image[p + 1] & 0xf8u) == 0x40u && (image[p + 1] & 0x07u) != 0x04u &&
            image[p + 3] == 0x10) {
            std::size_t off = image[p + 2];
            if (off >= 16 && off <= 128 && (off % 4) == 0 &&
                ContainsBytesWindow(image, end, p + 4, 48, errBytes, sizeof(errBytes))) {
                attribOffset = off;
                return true;
            }
        }
    }
    return false;
}

bool InspectArkImage(const BYTE *image, std::size_t imageSize, std::uintptr_t runtimeBase,
                     void *const *runtimeVtable, ArkAbiInfo &out) {
    out.valid = false;
    const bool isMemoryImage = runtimeBase != 0;
    IMAGE_DOS_HEADER dos{};
    IMAGE_NT_HEADERS64 nt{};
    std::size_t secOffset = 0;
    bool headerOk = isMemoryImage ? ParseLoadedNtHeaders(image, dos, nt, secOffset)
                                  : ParseNtHeaders(image, imageSize, dos, nt, secOffset);
    if (!headerOk) {
        out.reason = L"解压引擎不是有效的 x64 PE 模块。";
        return false;
    }

    std::vector<SectionRange> sections;
    sections.reserve(nt.FileHeader.NumberOfSections);
    for (WORD i = 0; i < nt.FileHeader.NumberOfSections; ++i) {
        IMAGE_SECTION_HEADER sec{};
        if (!ReadAt(image, imageSize, secOffset + (std::size_t)i * sizeof(sec), sec)) {
            out.reason = L"解压引擎节表无效。";
            return false;
        }
        sections.push_back(
            {sec.VirtualAddress, sec.Misc.VirtualSize, sec.PointerToRawData, sec.SizeOfRawData, sec.Characteristics});
    }

    std::uint32_t createArkRva = 0;
    bool hasCreateArk = false, hasCreateCompressor = false, hasProxyMarker = false;
    if (!ReadExportNamesAndAddress(image, imageSize, nt, sections, isMemoryImage, createArkRva, hasCreateArk,
                                   hasCreateCompressor, hasProxyMarker)) {
        out.reason = L"无法解析解压引擎导出表。";
        return false;
    }
    if (hasProxyMarker) {
        out.reason = L"该文件是扩展代理 DLL，而非原版解压引擎。";
        return false;
    }
    if (!hasCreateArk || !hasCreateCompressor ||
        !InExecutableSection(sections, imageSize, createArkRva, 8, isMemoryImage)) {
        out.reason = L"解压引擎缺少必须的 CreateArk / CreateArkCompressor 导出入口。";
        return false;
    }

    std::size_t createArkSecEnd = SectionEndForRva(sections, imageSize, createArkRva, isMemoryImage);
    out.libraryVersion = ExtractCreateArkVersion(image, createArkSecEnd, createArkRva);

    // Find RTTI type descriptor strings
    auto findTypeDescriptor = [&](const char *name) -> std::uint32_t {
        std::size_t nameLen = strlen(name) + 1;
        for (const auto &sec : sections) {
            if ((sec.characteristics & IMAGE_SCN_MEM_DISCARDABLE) ||
                (sec.characteristics & IMAGE_SCN_MEM_EXECUTE) ||
                !(sec.characteristics & IMAGE_SCN_MEM_READ) || sec.rva >= imageSize)
                continue;
            std::size_t start = sec.rva;
            std::size_t end =
                std::min<std::size_t>(imageSize, (std::size_t)sec.rva + SectionSpan(sec, isMemoryImage));
            std::size_t cursor = start;
            while (cursor < end) {
                std::size_t pos = FindBytes(image, cursor, end, name, nameLen);
                if (pos == SIZE_MAX)
                    break;
                if (pos >= start + 16)
                    return (std::uint32_t)(pos - 16);
                cursor = pos + 1;
            }
        }
        return 0;
    };

    std::uint32_t arkManTd = findTypeDescriptor(".?AVCArkMan@@");
    std::uint32_t iArkTd = findTypeDescriptor(".?AUIArk@@");
    std::uint32_t streamTd = findTypeDescriptor(".?AUIArkSimpleOutStream@@");
    if (!arkManTd || !iArkTd || !streamTd) {
        out.reason = L"未检测到兼容的 Ark 引擎 RTTI 类型信息。";
        return false;
    }

    // Search CArkMan CompleteObjectLocator in readable data sections
    std::uint32_t arkManColRva = 0;
    for (const auto &sec : sections) {
        if ((sec.characteristics & IMAGE_SCN_MEM_DISCARDABLE) ||
            (sec.characteristics & IMAGE_SCN_MEM_EXECUTE) ||
            !(sec.characteristics & IMAGE_SCN_MEM_READ) || sec.rva >= imageSize)
            continue;
        std::size_t start = sec.rva;
        std::size_t end =
            std::min<std::size_t>(imageSize, (std::size_t)sec.rva + SectionSpan(sec, isMemoryImage));
        for (std::size_t off = start; off + sizeof(RttiCol) <= end; off += 4) {
            RttiCol col{};
            std::memcpy(&col, image + off, sizeof(col));
            if (col.signature == 1 && col.offset == 0 && col.constructorDisp == 0 && col.typeDescriptor == arkManTd &&
                col.self == (std::uint32_t)off &&
                ColInheritsType(image, imageSize, sections, isMemoryImage, (std::uint32_t)off, iArkTd)) {
                arkManColRva = (std::uint32_t)off;
                break;
            }
        }
        if (arkManColRva)
            break;
    }
    if (!arkManColRva) {
        out.reason = L"未检测到有效的 CArkMan 继承体系 RTTI 描述。";
        return false;
    }

    const std::uint64_t baseVa = runtimeBase ? (std::uint64_t)runtimeBase : nt.OptionalHeader.ImageBase;
    std::uint64_t vtableRva = 0;
    std::size_t vtEnd = 0;

    if (runtimeVtable && runtimeBase) {
        auto vtAddr = reinterpret_cast<std::uintptr_t>(runtimeVtable);
        if (vtAddr < runtimeBase + 8 || vtAddr - runtimeBase >= imageSize) {
            out.reason = L"运行时对象虚表指针超出模块地址范围。";
            return false;
        }
        vtableRva = vtAddr - runtimeBase;
        if (!InReadableDataSection(sections, imageSize, vtableRva - 8, 16, true)) {
            out.reason = L"运行时对象虚表指针未位于有效只读数据节中。";
            return false;
        }
        vtEnd = SectionEndForRva(sections, imageSize, vtableRva, true);
        std::uint64_t colVa = 0;
        if (!ReadAt(image, imageSize, (std::size_t)vtableRva - 8, colVa) || colVa < baseVa ||
            colVa - baseVa >= imageSize) {
            out.reason = L"运行时对象缺乏有效的 RTTI Locator 指针。";
            return false;
        }
        std::uint32_t actualColRva = (std::uint32_t)(colVa - baseVa);
        if (actualColRva != arkManColRva &&
            !ColInheritsType(image, imageSize, sections, true, actualColRva, iArkTd)) {
            out.reason = L"运行时对象类型未继承自 IArk 接口。";
            return false;
        }
    } else {
        std::uint64_t expectedColVa = baseVa + arkManColRva;
        for (const auto &sec : sections) {
            if ((sec.characteristics & IMAGE_SCN_MEM_DISCARDABLE) ||
                (sec.characteristics & IMAGE_SCN_MEM_EXECUTE) ||
                !(sec.characteristics & IMAGE_SCN_MEM_READ) || sec.rva >= imageSize)
                continue;
            std::size_t start = sec.rva;
            std::size_t end =
                std::min<std::size_t>(imageSize, (std::size_t)sec.rva + SectionSpan(sec, isMemoryImage));
            std::size_t cursor = start;
            while (cursor < end) {
                std::size_t pos = FindBytes(image, cursor, end, &expectedColVa, sizeof(expectedColVa));
                if (pos == SIZE_MAX)
                    break;
                if (pos + 16 <= end) {
                    // Confirm slot 0 points to executable code
                    std::uint64_t firstSlot = 0;
                    if (ReadAt(image, imageSize, pos + 8, firstSlot) && firstSlot > baseVa &&
                        InExecutableSection(sections, imageSize, firstSlot - baseVa, 1, isMemoryImage)) {
                        vtableRva = pos + 8;
                        vtEnd = end;
                        break;
                    }
                }
                cursor = pos + 1;
            }
            if (vtableRva)
                break;
        }
    }

    if (!vtableRva || vtEnd <= vtableRva) {
        out.reason = L"无法定位 Ark 引擎接口虚表。";
        return false;
    }

    // Measure vtable slots pointing into executable sections within the owning section
    std::vector<std::uint64_t> slotRvas;
    slotRvas.reserve(ark::MaxSupportedSlots);
    for (std::size_t i = 0; i < ark::MaxSupportedSlots; ++i) {
        if ((std::size_t)vtableRva + (i + 1) * sizeof(std::uint64_t) > vtEnd)
            break;
        std::uint64_t ptr = 0;
        if (!ReadAt(image, imageSize, (std::size_t)vtableRva + i * sizeof(std::uint64_t), ptr))
            break;
        if (ptr <= baseVa)
            break;
        std::uint64_t rva = ptr - baseVa;
        if (!InExecutableSection(sections, imageSize, rva, 1, isMemoryImage))
            break;
        slotRvas.push_back(rva);
    }

    if (slotRvas.size() < ark::MinPublicSlots || slotRvas.size() > ark::MaxSupportedSlots) {
        out.reason = L"解压引擎虚表槽位数量超出兼容范围。";
        return false;
    }

    // Verify public slot semantic anchors so incompatible future vtable layouts are rejected
    std::uint32_t solidOff = 0, encOff = 0, selCountOff = 0, errOff = 0;
    if (!IsSimpleMemberGetter(image, imageSize, sections, isMemoryImage, slotRvas[16], solidOff) ||
        !IsSimpleMemberGetter(image, imageSize, sections, isMemoryImage, slotRvas[17], encOff) ||
        !IsSimpleMemberGetter(image, imageSize, sections, isMemoryImage, slotRvas[31], selCountOff) ||
        !IsSimpleMemberGetter(image, imageSize, sections, isMemoryImage, slotRvas[36], errOff)) {
        out.reason = L"解压引擎关键状态查询槽位布局不匹配。";
        return false;
    }

    // Verify forwarding anchors: slot 22 -> slot 21 (0xa8), slot 27 -> slot 25 (0xc8), slot 33 -> slot 32 (0x100)
    int delegateHits = 0;
    const BYTE p21[] = {0xa8, 0x00, 0x00, 0x00};
    const BYTE p25[] = {0xc8, 0x00, 0x00, 0x00};
    const BYTE p32[] = {0x00, 0x01, 0x00, 0x00};
    if (ContainsBytesWindow(image, SectionEndForRva(sections, imageSize, slotRvas[22], isMemoryImage),
                            slotRvas[22], 40, p21, sizeof(p21)))
        ++delegateHits;
    if (ContainsBytesWindow(image, SectionEndForRva(sections, imageSize, slotRvas[27], isMemoryImage),
                            slotRvas[27], 40, p25, sizeof(p25)))
        ++delegateHits;
    if (ContainsBytesWindow(image, SectionEndForRva(sections, imageSize, slotRvas[33], isMemoryImage),
                            slotRvas[33], 40, p32, sizeof(p32)))
        ++delegateHits;
    if (delegateHits < 2) {
        out.reason = L"解压引擎提取入口槽位布局不匹配。";
        return false;
    }

    // Extract or confirm SArkFileItem::attrib offset
    std::size_t attribOffset = ark::DefaultFileItemAttribOffset;
    if (!ExtractAttribOffsetFromSlot28(image, imageSize, sections, isMemoryImage, slotRvas[28], attribOffset)) {
        // Fallback: require widespread [reg+0x2c], 0x10 checks in executable code
        int hits2c = 0;
        for (const auto &sec : sections) {
            if ((sec.characteristics & IMAGE_SCN_MEM_DISCARDABLE) ||
                !(sec.characteristics & IMAGE_SCN_MEM_EXECUTE) ||
                !(sec.characteristics & IMAGE_SCN_MEM_READ) || sec.rva >= imageSize)
                continue;
            std::size_t start = sec.rva;
            std::size_t end =
                std::min<std::size_t>(imageSize, (std::size_t)sec.rva + SectionSpan(sec, isMemoryImage));
            for (std::size_t p = start; p + 4 <= end; ++p) {
                if (image[p] == 0xf6 && (image[p + 1] & 0xf8u) == 0x40u && image[p + 2] == 0x2c &&
                    image[p + 3] == 0x10) {
                    if (++hits2c >= 10)
                        break;
                }
            }
            if (hits2c >= 10)
                break;
        }
        if (hits2c < 10) {
            out.reason = L"无法确认该版本引擎的文件属性结构偏移。";
            return false;
        }
        attribOffset = ark::DefaultFileItemAttribOffset;
    }

    out.valid = true;
    out.slotCount = slotRvas.size();
    out.fileItemAttribOffset = attribOffset;
    out.reason.clear();
    return true;
}

bool MapPeFileToImage(const std::vector<unsigned char> &raw, std::size_t maxImageSize, IMAGE_DOS_HEADER &dos,
                      IMAGE_NT_HEADERS64 &nt, std::vector<BYTE> &mapped, std::vector<SectionRange> &sections,
                      std::size_t &maxRawEnd, std::wstring &reason) {
    std::size_t secOffset = 0;
    if (!ParseNtHeaders(raw.data(), raw.size(), dos, nt, secOffset)) {
        reason = L"解压引擎不是有效的 x64 PE 文件。";
        return false;
    }
    if (nt.OptionalHeader.SizeOfImage == 0 || nt.OptionalHeader.SizeOfImage > maxImageSize ||
        nt.OptionalHeader.SizeOfHeaders > raw.size() ||
        nt.OptionalHeader.SizeOfHeaders > nt.OptionalHeader.SizeOfImage) {
        reason = L"解压引擎 PE 镜像头大小异常。";
        return false;
    }
    maxRawEnd = nt.OptionalHeader.SizeOfHeaders;
    mapped.assign(nt.OptionalHeader.SizeOfImage, 0);
    std::memcpy(mapped.data(), raw.data(), nt.OptionalHeader.SizeOfHeaders);
    sections.clear();
    sections.reserve(nt.FileHeader.NumberOfSections);
    for (WORD i = 0; i < nt.FileHeader.NumberOfSections; ++i) {
        IMAGE_SECTION_HEADER sec{};
        if (!ReadAt(raw.data(), raw.size(), secOffset + (std::size_t)i * sizeof(sec), sec)) {
            reason = L"读取解压引擎节表失败。";
            return false;
        }
        sections.push_back(
            {sec.VirtualAddress, sec.Misc.VirtualSize, sec.PointerToRawData, sec.SizeOfRawData, sec.Characteristics});
        if (sec.SizeOfRawData) {
            std::size_t copySize = sec.Misc.VirtualSize
                                       ? std::min<std::size_t>(sec.SizeOfRawData, sec.Misc.VirtualSize)
                                       : sec.SizeOfRawData;
            if ((std::uint64_t)sec.PointerToRawData + sec.SizeOfRawData > raw.size() ||
                (std::uint64_t)sec.VirtualAddress + copySize > mapped.size()) {
                reason = L"解压引擎节数据越界或文件已截断。";
                return false;
            }
            if (copySize)
                std::memcpy(mapped.data() + sec.VirtualAddress, raw.data() + sec.PointerToRawData, copySize);
            maxRawEnd = std::max<std::size_t>(maxRawEnd, (std::size_t)sec.PointerToRawData + sec.SizeOfRawData);
        }
    }
    return true;
}
} // namespace

bool IsSupportedBandizipVersion(const std::wstring &version) {
    if (version.empty())
        return false;
    std::array<unsigned, 4> parts{};
    std::size_t pos = 0;
    std::size_t count = 0;
    for (; count < 4; ++count) {
        std::size_t start = pos;
        while (pos < version.size() && version[pos] >= L'0' && version[pos] <= L'9') {
            parts[count] = parts[count] * 10 + (unsigned)(version[pos++] - L'0');
            if (parts[count] > 65535u)
                return false;
        }
        if (pos == start)
            return false;
        if (pos == version.size()) {
            ++count;
            break;
        }
        if (version[pos++] != L'.')
            return false;
    }
    return count >= 3 && pos == version.size() && parts[0] >= 7u;
}

bool IsProxyArkFile(const std::wstring &dllPath) {
    std::vector<unsigned char> raw;
    if (!ReadFileBytes(dllPath, raw, 16 * 1024 * 1024))
        return false;
    IMAGE_DOS_HEADER dos{};
    IMAGE_NT_HEADERS64 nt{};
    std::vector<BYTE> mapped;
    std::vector<SectionRange> sections;
    std::size_t maxRawEnd = 0;
    std::wstring unusedReason;
    if (!MapPeFileToImage(raw, 32 * 1024 * 1024, dos, nt, mapped, sections, maxRawEnd, unusedReason))
        return false;
    std::uint32_t unusedRva = 0;
    bool unusedA = false, unusedB = false, hasProxy = false;
    return ReadExportNamesAndAddress(mapped.data(), mapped.size(), nt, sections, false, unusedRva, unusedA,
                                     unusedB, hasProxy) &&
           hasProxy;
}

bool VerifyArkFile(const std::wstring &dllPath, ArkAbiInfo &out) {
    out = {};
    std::vector<unsigned char> raw;
    if (!ReadFileBytes(dllPath, raw, 64 * 1024 * 1024)) {
        out.reason = L"无法读取解压引擎文件。";
        return false;
    }
    out.sha256 = Sha256Hex(raw.data(), raw.size());
    out.engineVersion = FileVersion(dllPath);
    out.exactPinnedBuild = !out.sha256.empty() && out.sha256 == VerifiedArkSha256;

    IMAGE_DOS_HEADER dos{};
    IMAGE_NT_HEADERS64 nt{};
    std::vector<BYTE> mapped;
    std::vector<SectionRange> sections;
    std::size_t maxRawEnd = 0;
    if (!MapPeFileToImage(raw, 64 * 1024 * 1024, dos, nt, mapped, sections, maxRawEnd, out.reason))
        return false;

    // PE CheckSum check (when embedded)
    bool checksumValid = false;
    if (nt.OptionalHeader.CheckSum != 0) {
        std::size_t checksumOffset = (std::size_t)dos.e_lfanew + offsetof(IMAGE_NT_HEADERS64, OptionalHeader) +
                                     offsetof(IMAGE_OPTIONAL_HEADER64, CheckSum);
        std::uint32_t actualChecksum = ComputePeChecksum(raw, checksumOffset);
        if (actualChecksum != nt.OptionalHeader.CheckSum) {
            out.reason = L"解压引擎 PE 校验和不匹配，文件可能已被修改。";
            return false;
        }
        checksumValid = true;
    }

    // Strict trailing-overlay & offline Authenticode verification
    const auto &secDir = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_SECURITY];
    if (secDir.VirtualAddress != 0 || secDir.Size != 0) {
        if (secDir.VirtualAddress < maxRawEnd || secDir.Size < 8 || secDir.VirtualAddress > raw.size() ||
            raw.size() - secDir.VirtualAddress != secDir.Size) {
            out.reason = L"解压引擎存在未受保护的附加数据或签名表损坏。";
            return false;
        }
        if (!VerifyAuthenticodeOffline(dllPath, true, checksumValid, out.reason))
            return false;
    } else if (maxRawEnd != raw.size()) {
        out.reason = L"解压引擎文件末尾存在未知附加数据。";
        return false;
    }

    return InspectArkImage(mapped.data(), mapped.size(), 0, nullptr, out);
}

bool InspectArkModule(HMODULE module, void *const *runtimeVtable, ArkAbiInfo &out) {
    out = {};
    if (!module) {
        out.reason = L"原版解压引擎模块句柄无效。";
        return false;
    }
    const BYTE *base = reinterpret_cast<const BYTE *>(module);
    IMAGE_DOS_HEADER dos{};
    IMAGE_NT_HEADERS64 nt{};
    std::size_t secOffset = 0;
    if (!ParseLoadedNtHeaders(base, dos, nt, secOffset)) {
        out.reason = L"已加载的解压引擎模块头无效。";
        return false;
    }
    if (nt.OptionalHeader.SizeOfImage == 0 || nt.OptionalHeader.SizeOfImage > 64 * 1024 * 1024) {
        out.reason = L"已加载的解压引擎镜像大小异常。";
        return false;
    }
    auto path = ModulePath(module);
    if (!path.empty())
        out.engineVersion = FileVersion(path);
    return InspectArkImage(base, nt.OptionalHeader.SizeOfImage, reinterpret_cast<std::uintptr_t>(base),
                           runtimeVtable, out);
}

bool ImageContainsU32InCode(const std::wstring &pePath, std::uint32_t value) {
    std::vector<unsigned char> raw;
    if (!ReadFileBytes(pePath, raw, 64 * 1024 * 1024))
        return false;
    IMAGE_DOS_HEADER dos{};
    IMAGE_NT_HEADERS64 nt{};
    std::size_t secOffset = 0;
    if (!ParseNtHeaders(raw.data(), raw.size(), dos, nt, secOffset))
        return false;
    for (WORD i = 0; i < nt.FileHeader.NumberOfSections; ++i) {
        IMAGE_SECTION_HEADER sec{};
        if (!ReadAt(raw.data(), raw.size(), secOffset + (std::size_t)i * sizeof(sec), sec))
            return false;
        if ((sec.Characteristics & IMAGE_SCN_MEM_DISCARDABLE) ||
            !(sec.Characteristics & IMAGE_SCN_MEM_EXECUTE) ||
            !(sec.Characteristics & IMAGE_SCN_MEM_READ) || !sec.SizeOfRawData)
            continue;
        if ((std::uint64_t)sec.PointerToRawData + sec.SizeOfRawData > raw.size())
            continue;
        if (FindBytes(raw.data(), sec.PointerToRawData, (std::size_t)sec.PointerToRawData + sec.SizeOfRawData,
                      &value, sizeof(value)) != SIZE_MAX)
            return true;
    }
    return false;
}

std::uintptr_t FindDragPasswordGateReturnRva(HMODULE hostModule) {
    if (!hostModule)
        return 0;
    const BYTE *base = reinterpret_cast<const BYTE *>(hostModule);
    IMAGE_DOS_HEADER dos{};
    IMAGE_NT_HEADERS64 nt{};
    std::size_t secOffset = 0;
    if (!ParseLoadedNtHeaders(base, dos, nt, secOffset))
        return 0;
    std::size_t imageSize = nt.OptionalHeader.SizeOfImage;
    if (imageSize == 0 || imageSize > 128 * 1024 * 1024)
        return 0;

    std::vector<SectionRange> sections;
    sections.reserve(nt.FileHeader.NumberOfSections);
    for (WORD i = 0; i < nt.FileHeader.NumberOfSections; ++i) {
        IMAGE_SECTION_HEADER sec{};
        if (!ReadAt(base, imageSize, secOffset + (std::size_t)i * sizeof(sec), sec))
            return 0;
        sections.push_back(
            {sec.VirtualAddress, sec.Misc.VirtualSize, sec.PointerToRawData, sec.SizeOfRawData, sec.Characteristics});
    }

    static constexpr BYTE slot17Load[] = {0x48, 0x8b, 0x01, 0x48, 0x8b, 0x80, 0x88, 0x00, 0x00, 0x00};
    std::uintptr_t matchedRva = 0;
    int hitCount = 0;

    for (const auto &sec : sections) {
        if ((sec.characteristics & IMAGE_SCN_MEM_DISCARDABLE) ||
            !(sec.characteristics & IMAGE_SCN_MEM_EXECUTE) ||
            !(sec.characteristics & IMAGE_SCN_MEM_READ) || sec.rva >= imageSize)
            continue;
        std::size_t start = sec.rva;
        std::size_t end = std::min<std::size_t>(imageSize, (std::size_t)sec.rva + SectionSpan(sec, true));
        if (end <= start + 80)
            continue;
        for (std::size_t pos = start; pos + 80 <= end; ++pos) {
            if (base[pos] != 0xe8)
                continue;
            std::int32_t rel1 = 0;
            std::memcpy(&rel1, base + pos + 1, sizeof(rel1));
            std::int64_t fn1Signed = (std::int64_t)pos + 5 + rel1;
            if (fn1Signed < 0 || !InExecutableSection(sections, imageSize, (std::uint64_t)fn1Signed, 4, true))
                continue;
            std::uint64_t fn1 = (std::uint64_t)fn1Signed;
            // mov rcx, [rax + disp8] (48 8b 48 ??) 或 mov rcx, [rax + disp32] (48 8b 88 <u32>)
            std::size_t slotLoadPos = 0;
            if (base[pos + 5] == 0x48 && base[pos + 6] == 0x8b && base[pos + 7] == 0x48)
                slotLoadPos = pos + 9;
            else if (base[pos + 5] == 0x48 && base[pos + 6] == 0x8b && base[pos + 7] == 0x88)
                slotLoadPos = pos + 12;
            else
                continue;
            if (slotLoadPos + sizeof(slot17Load) + 6 > end)
                continue;
            if (std::memcmp(base + slotLoadPos, slot17Load, sizeof(slot17Load)) != 0)
                continue;
            std::size_t callPos = slotLoadPos + sizeof(slot17Load);
            std::size_t retRva = 0;
            if (base[callPos] == 0xff && base[callPos + 1] == 0x15)
                retRva = callPos + 6;
            else if (base[callPos] == 0xff && base[callPos + 1] == 0xd0)
                retRva = callPos + 2;
            else
                continue;

            bool secondCheck = false;
            std::size_t searchEnd = std::min<std::size_t>(end - 45, retRva + 32);
            for (std::size_t p2 = retRva; p2 < searchEnd; ++p2) {
                if (base[p2] != 0xe8)
                    continue;
                std::int32_t rel2 = 0;
                std::memcpy(&rel2, base + p2 + 1, sizeof(rel2));
                if ((std::int64_t)p2 + 5 + rel2 == (std::int64_t)fn1) {
                    if (ContainsBytesWindow(base, end, p2 + 5, 45, slot17Load + 3, 7)) {
                        secondCheck = true;
                        break;
                    }
                }
            }
            if (secondCheck) {
                matchedRva = retRva;
                ++hitCount;
                if (hitCount > 1)
                    return 0;
            }
        }
    }
    return hitCount == 1 ? matchedRva : 0;
}
} // namespace bzap
