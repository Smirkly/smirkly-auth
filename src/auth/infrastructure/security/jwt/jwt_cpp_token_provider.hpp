#pragma once

#include <chrono>
#include <string>
#include <string_view>
#include <vector>

#include <auth/application/ports/security/jwt_token_provider.hpp>
#include <auth/domain/types/identifiers.hpp>

namespace smirkly::auth::infrastructure::security::jwt {
struct VerificationKey {
  std::string key_id;
  std::string public_key_pem;
};

struct JwtConfig {
  std::string private_key_pem;
  std::string public_key_pem;
  std::string key_id;
  std::string issuer;
  std::string audience;
  std::chrono::seconds access_ttl;
  std::vector<VerificationKey> verification_keys{};
};

class JwtCppTokenProvider final
    : public application::ports::security::JwtTokenProvider {
 public:
  explicit JwtCppTokenProvider(JwtConfig config);

  [[nodiscard]] application::ports::security::IssuedAccessToken
  GenerateAccessToken(const domain::UserId& user_id,
                      const domain::SessionId& session_id,
                      std::chrono::system_clock::time_point issued_at,
                      std::chrono::seconds max_age) const override;

  [[nodiscard]] application::ports::security::AccessTokenClaims
  ParseAccessToken(std::string_view access_token) const override;

  [[nodiscard]] const std::string& GetPublicJwksJson() const noexcept;

 private:
  JwtConfig config_;
  std::string public_jwks_json_;
};
}  // namespace smirkly::auth::infrastructure::security::jwt
