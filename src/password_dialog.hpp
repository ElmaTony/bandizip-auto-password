#pragma once
#include <cstddef>
#include <string>

namespace bzap {
enum class PromptAction { Submitted, Canceled, Unavailable };

struct PromptRequest {
    std::wstring archivePath;
    std::size_t triedCount = 0;
    bool retryAfterFailure = false;
    bool crcAmbiguous = false;
};

struct PromptResponse {
    PromptAction action = PromptAction::Unavailable;
    std::wstring password;
    bool skipRemaining = false;
    PromptResponse() = default;
    PromptResponse(const PromptResponse &) = delete;
    PromptResponse &operator=(const PromptResponse &) = delete;
    PromptResponse(PromptResponse &&other) noexcept;
    PromptResponse &operator=(PromptResponse &&other) noexcept;
    ~PromptResponse();
    void Clear();
};

bool CanPromptForPassword(bool promptSettingEnabled);
PromptResponse PromptForPassword(const PromptRequest &request);
void ResetPasswordPromptTestState();
} // namespace bzap
