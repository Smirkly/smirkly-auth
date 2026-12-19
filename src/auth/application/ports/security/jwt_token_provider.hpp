#pragma once

#include <optional>
#include <string>
#include <string_view>

#include <auth/application/contracts/auth_tokens.hpp>
#include <auth/domain/types/identifiers.hpp>

namespace smirkly::auth::application::ports::security {
struct RefreshTokenClaims final {
  domain::UserId user_id;
  domain::SessionId session_id;
  std::optional<domain::TokenFamilyId> token_family_id;
};

struct AccessTokenClaims final {
  domain::UserId user_id;
  domain::SessionId session_id;
};

class JwtTokenProvider {
 public:
  virtual ~JwtTokenProvider() = default;

  [[nodiscard]] virtual contracts::AuthTokens GenerateTokens(
      const domain::UserId& user_id, const domain::SessionId& session_id,
      const domain::TokenFamilyId& token_family_id) const = 0;

  [[nodiscard]] virtual std::string GenerateAccessToken(
      const domain::UserId& user_id,
      const domain::SessionId& session_id) const = 0;

  [[nodiscard]] virtual std::string GenerateRefreshToken(
      const domain::UserId& user_id, const domain::SessionId& session_id,
      const domain::TokenFamilyId& token_family_id) const = 0;

  [[nodiscard]] virtual RefreshTokenClaims ParseRefreshToken(
      std::string_view refresh_token) const = 0;

  [[nodiscard]] virtual AccessTokenClaims ParseAccessToken(
      std::string_view access_token) const = 0;
};
}  // namespace smirkly::auth::application::ports::security
