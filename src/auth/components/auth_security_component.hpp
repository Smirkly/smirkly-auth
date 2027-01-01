#pragma once
#include <auth/application/ports/security/factor_security.hpp>

#include <chrono>
#include <memory>
#include <string>
#include <string_view>

#include <userver/components/loggable_component_base.hpp>
#include <userver/yaml_config/schema.hpp>

namespace smirkly::auth::application::ports {
class PasswordHasher;
class VerificationCodeGenerator;
}  // namespace smirkly::auth::application::ports

namespace smirkly::auth::application::ports::security {
class JwtTokenProvider;
class TokenGenerator;
class TokenHasher;
class VerificationCodeHasher;
}  // namespace smirkly::auth::application::ports::security

namespace smirkly::auth::application::ports::support {
class IdGenerator;
}  // namespace smirkly::auth::application::ports::support

namespace smirkly::auth::components {

class AuthSecurityComponent final
    : public userver::components::LoggableComponentBase {
 public:
  const application::ports::security::FactorSecurity& GetFactorSecurity()
      const noexcept;
  static constexpr std::string_view kName = "auth-security";

  AuthSecurityComponent(const userver::components::ComponentConfig& cfg,
                        const userver::components::ComponentContext& ctx);

  ~AuthSecurityComponent() override;

  static userver::yaml_config::Schema GetStaticConfigSchema();

  application::ports::security::JwtTokenProvider&
  GetJwtTokenProvider() noexcept;

  const application::ports::security::JwtTokenProvider& GetJwtTokenProvider()
      const noexcept;

  application::ports::PasswordHasher& GetPasswordHasher() noexcept;

  const application::ports::PasswordHasher& GetPasswordHasher() const noexcept;

  application::ports::security::TokenHasher& GetRefreshTokenHasher() noexcept;
  application::ports::security::TokenHasher& GetResetTokenHasher() noexcept;
  application::ports::security::TokenHasher& GetBindingHasher() noexcept;

  const application::ports::security::TokenHasher& GetRefreshTokenHasher()
      const noexcept;

  application::ports::security::VerificationCodeHasher&
  GetVerificationCodeHasher() noexcept;

  const application::ports::security::VerificationCodeHasher&
  GetVerificationCodeHasher() const noexcept;

  application::ports::security::TokenGenerator&
  GetRefreshTokenGenerator() noexcept;

  application::ports::security::TokenGenerator&
  GetPasswordResetTokenGenerator() noexcept;

  const application::ports::security::TokenGenerator&
  GetPasswordResetTokenGenerator() const noexcept;

  application::ports::VerificationCodeGenerator&
  GetVerificationCodeGenerator() noexcept;

  const application::ports::VerificationCodeGenerator&
  GetVerificationCodeGenerator() const noexcept;

  application::ports::support::IdGenerator& GetIdGenerator() noexcept;

  const application::ports::support::IdGenerator& GetIdGenerator()
      const noexcept;

  const std::string& GetPublicJwksJson() const noexcept;

  std::chrono::seconds GetRefreshTokenTtl() const noexcept;

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

}  // namespace smirkly::auth::components
