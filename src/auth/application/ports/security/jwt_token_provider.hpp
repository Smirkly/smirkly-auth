#pragma once

#include <string>
#include <string_view>

#include <auth/domain/types/identifiers.hpp>

namespace smirkly::auth::application::ports::security {
struct AccessTokenClaims final {
  domain::UserId user_id;
  domain::SessionId session_id;
};

class JwtTokenProvider {
 public:
  virtual ~JwtTokenProvider() = default;

  [[nodiscard]] virtual std::string GenerateAccessToken(
      const domain::UserId& user_id,
      const domain::SessionId& session_id) const = 0;

  [[nodiscard]] virtual AccessTokenClaims ParseAccessToken(
      std::string_view access_token) const = 0;
};
}  // namespace smirkly::auth::application::ports::security
