#pragma once
#include <cstddef>
#include <cstdint>
#include <string>
#include <windows.h>

namespace bzap {
struct ArkAbiInfo {
    bool valid = false;
    bool exactPinnedBuild = false;           // 是否为已实测验证的参考构建（7.47.0.1）
    std::size_t slotCount = 0;               // 实测 CArkMan 虚表槽位数（59..256）
    std::size_t fileItemAttribOffset = 44;   // SArkFileItem::attrib 偏移（字节）
    unsigned libraryVersion = 0;             // CreateArk 中的 ARK_LIBRARY_VERSION 常量（如 0x20250923）
    std::wstring engineVersion;              // ark.x64.dll 的 FileVersion
    std::string sha256;                      // 静态文件校验时的 SHA-256
    std::wstring reason;                     // 失败原因（简体中文）
};

bool IsSupportedBandizipVersion(const std::wstring &version);
bool IsProxyArkFile(const std::wstring &dllPath);
bool VerifyArkFile(const std::wstring &dllPath, ArkAbiInfo &out);
bool InspectArkModule(HMODULE module, void *const *runtimeVtable, ArkAbiInfo &out);
bool ImageContainsU32InCode(const std::wstring &pePath, std::uint32_t value);
std::uintptr_t FindDragPasswordGateReturnRva(HMODULE hostModule);
} // namespace bzap
