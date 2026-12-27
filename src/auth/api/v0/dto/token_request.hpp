#pragma once

#include <optional>
#include <string>
#include <variant>

#include <userver/formats/json/value.hpp>

#include <auth/api/v0/dto/sign_in_request.hpp>

namespace smirkly::auth::api::v0::dto {

struct RefreshTokenRequest final {};
struct ReauthenticateRequest final {
  std::string password;
};

using TokenRequest =
    std::variant<SignInRequest, RefreshTokenRequest, ReauthenticateRequest>;

[[nodiscard]] std::optional<TokenRequest> ParseTokenRequest(
    const userver::formats::json::Value& body);

}  // namespace smirkly::auth::api::v0::dto
