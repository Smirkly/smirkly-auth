#pragma once

#include <chrono>
#include <string>
#include <string_view>

#include <auth/domain/types/identifiers.hpp>

namespace smirkly::auth::application::ports::security {
struct IssuedAccessToken final {
  std::string token;
  std::chrono::seconds ttl;
};

struct AccessTokenClaims final {
  domain::UserId user_id;
  domain::SessionId session_id;
  std::chrono::sys_seconds expires_at{};
};

class JwtTokenProvider {
 public:
  virtual ~JwtTokenProvider() = default;

  [[nodiscard]] virtual IssuedAccessToken GenerateAccessToken(
      const domain::UserId& user_id, const domain::SessionId& session_id,
      std::chrono::system_clock::time_point issued_at,
      std::chrono::seconds max_age) const = 0;

  [[nodiscard]] virtual AccessTokenClaims ParseAccessToken(
      std::string_view access_token) const = 0;
};
}  // namespace smirkly::auth::application::ports::security
