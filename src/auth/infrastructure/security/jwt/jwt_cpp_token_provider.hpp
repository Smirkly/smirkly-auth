#pragma once

#include <chrono>
#include <string>
#include <string_view>

#include <auth/application/ports/security/jwt_token_provider.hpp>
#include <auth/domain/types/identifiers.hpp>

namespace smirkly::auth::infrastructure::security::jwt {
struct JwtConfig {
  std::string private_key_pem;
  std::string public_key_pem;
  std::string key_id;
  std::string issuer;
  std::string audience;
  std::chrono::seconds access_ttl;
};

class JwtCppTokenProvider final
    : public application::ports::security::JwtTokenProvider {
 public:
  explicit JwtCppTokenProvider(JwtConfig config);

  [[nodiscard]] std::string GenerateAccessToken(
      const domain::UserId& user_id,
      const domain::SessionId& session_id) const override;

  [[nodiscard]] application::ports::security::AccessTokenClaims
  ParseAccessToken(std::string_view access_token) const override;

  [[nodiscard]] const std::string& GetPublicJwksJson() const noexcept;

 private:
  JwtConfig config_;
  std::string public_jwks_json_;
};
}  // namespace smirkly::auth::infrastructure::security::jwt
