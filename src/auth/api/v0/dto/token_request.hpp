#pragma once

#include <optional>
#include <string>
#include <string_view>
#include <variant>

#include <userver/formats/json/value.hpp>

#include <auth/api/v0/dto/sign_in_request.hpp>

namespace smirkly::auth::api::v0::dto {

[[nodiscard]] bool ValidDeviceLabel(std::string_view value);

[[nodiscard]] std::optional<application::contracts::Installation>
ParseInstallation(const userver::formats::json::Value& device);

struct RefreshTokenRequest final {};
struct ReauthenticateRequest final {
  std::string password;
  std::string totp{};
};

using TokenRequest =
    std::variant<SignInRequest, RefreshTokenRequest, ReauthenticateRequest>;

[[nodiscard]] std::optional<TokenRequest> ParseTokenRequest(
    const userver::formats::json::Value& body);

}  // namespace smirkly::auth::api::v0::dto
