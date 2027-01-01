#include <auth/components/auth_security_component.hpp>

#include <auth/infrastructure/security/factor_security.hpp>
#include <memory>
#include <userver/logging/log.hpp>

#include <userver/components/component_config.hpp>
#include <userver/components/component_context.hpp>
#include <userver/storages/secdist/component.hpp>
#include <userver/yaml_config/merge_schemas.hpp>

#include <auth/application/policies/verification_code_policy.hpp>
#include <auth/config/auth_secrets.hpp>
#include <auth/config/auth_security_config.hpp>
#include <auth/infrastructure/ids/uuid_generator.hpp>
#include <auth/infrastructure/security/jwt/jwt_cpp_token_provider.hpp>
#include <auth/infrastructure/security/password/argon2id_password_hasher.hpp>
#include <auth/infrastructure/security/password/task_processor_password_hasher.hpp>
#include <auth/infrastructure/security/token/hmac_sha256_token_hasher.hpp>
#include <auth/infrastructure/security/token/random_token_generator.hpp>
#include <auth/infrastructure/security/verification/hmac_sha256_verification_code_hasher.hpp>
#include <auth/infrastructure/security/verification/random_verification_code_generator.hpp>

namespace smirkly::auth::components {

struct AuthSecurityComponent::Impl {
  config::AuthSecuritySettings settings;
  infrastructure::security::jwt::JwtCppTokenProvider token_provider;
  infrastructure::security::TaskProcessorPasswordHasher password_hasher;
  infrastructure::security::HmacSha256TokenHasher refresh_token_hasher;
  infrastructure::security::HmacSha256TokenHasher reset_token_hasher;
  infrastructure::security::HmacSha256TokenHasher binding_hasher;
  infrastructure::security::HmacSha256VerificationCodeHasher
      verification_code_hasher;
  infrastructure::security::RandomVerificationCodeGenerator code_generator;
  infrastructure::security::RandomTokenGenerator refresh_token_generator{32};
  infrastructure::security::RandomTokenGenerator password_reset_token_generator;
  infrastructure::ids::UuidGenerator uuid_generator;
  infrastructure::security::FactorSecurity factor_security;

  Impl(const userver::components::ComponentConfig& cfg,
       const userver::components::ComponentContext& ctx,
       const config::AuthSecrets& secrets)
      : settings(config::ParseAuthSecuritySettings(cfg)),
        token_provider(config::LoadJwtConfig(settings.jwt, secrets)),
        password_hasher(
            ctx.GetTaskProcessor(settings.password_hashing.task_processor_name),
            std::make_unique<infrastructure::security::Argon2idPasswordHasher>(
                settings.password_hashing.argon2id)),
        refresh_token_hasher(secrets.Refresh().active.GetUnderlying(),
                             secrets.Refresh().previous),
        reset_token_hasher(secrets.Reset().active.GetUnderlying(),
                           secrets.Reset().previous),
        binding_hasher(secrets.Binding().active.GetUnderlying(),
                       secrets.Binding().previous),
        verification_code_hasher(secrets.Verification().active.GetUnderlying(),
                                 secrets.Verification().previous),
        code_generator(application::policies::kVerificationCodeLength),
        password_reset_token_generator(settings.password_reset_token_bytes),
        uuid_generator(),
        factor_security(secrets.TotpKey()) {
    if (const auto version = secrets.OpenBaoRevision())
      LOG_INFO() << "loaded OpenBao revision " << *version;
  }
};

AuthSecurityComponent::AuthSecurityComponent(
    const userver::components::ComponentConfig& cfg,
    const userver::components::ComponentContext& ctx)
    : userver::components::LoggableComponentBase(cfg, ctx),
      impl_(std::make_unique<Impl>(
          cfg, ctx,
          ctx.FindComponent<userver::components::Secdist>()
              .Get()
              .Get<config::AuthSecrets>())) {}

const application::ports::security::FactorSecurity&
AuthSecurityComponent::GetFactorSecurity() const noexcept {
  return impl_->factor_security;
}

AuthSecurityComponent::~AuthSecurityComponent() = default;

userver::yaml_config::Schema AuthSecurityComponent::GetStaticConfigSchema() {
  using userver::components::LoggableComponentBase;
  using userver::yaml_config::MergeSchemas;

  return MergeSchemas<LoggableComponentBase>(R"(
type: object
description: Auth security providers config
additionalProperties: false
properties:
  password-hashing:
    type: object
    description: Password hashing execution and Argon2id settings
    additionalProperties: false
    properties:
      task-processor:
        type: string
        description: Dedicated task processor for CPU and memory intensive password hashing
        default: password-hashing-task-processor
      argon2id:
        type: object
        description: Argon2id work factors and output sizes
        additionalProperties: false
        properties:
          time-cost:
            type: integer
            description: Number of Argon2id memory-filling passes
            minimum: 1
            default: 2
          memory-cost-kib:
            type: integer
            description: Memory used by each Argon2id operation in KiB
            minimum: 8
            default: 19456
          parallelism:
            type: integer
            description: Number of lanes used by each Argon2id operation
            minimum: 1
            default: 1
          salt-length:
            type: integer
            description: Random salt length in bytes
            minimum: 8
            maximum: 1024
            default: 16
          hash-length:
            type: integer
            description: Derived hash length in bytes
            minimum: 4
            maximum: 1024
            default: 32
  password_reset_token_bytes:
    type: integer
    description: Random byte length for generated password reset tokens
    minimum: 16
    default: 32
  jwt:
    type: object
    description: JWT settings
    additionalProperties: false
    properties:
      issuer:
        type: string
        description: JWT issuer
      audience:
        type: string
        description: JWT audience accepted by Smirkly backend services
      key-id:
        type: string
        description: Public key id written to JWT header and JWKS
      private-key-path:
        type: string
        description: Path to RSA private key PEM used to sign JWTs
      public-key-path:
        type: string
        description: Path to RSA public key PEM exposed through JWKS
      access-token-ttl-seconds:
        type: integer
        description: Access token TTL in seconds
      refresh-token-ttl-seconds:
        type: integer
        description: Opaque refresh cookie and session TTL in seconds
)");
}

application::ports::security::JwtTokenProvider&
AuthSecurityComponent::GetJwtTokenProvider() noexcept {
  return impl_->token_provider;
}

const application::ports::security::JwtTokenProvider&
AuthSecurityComponent::GetJwtTokenProvider() const noexcept {
  return impl_->token_provider;
}

application::ports::PasswordHasher&
AuthSecurityComponent::GetPasswordHasher() noexcept {
  return impl_->password_hasher;
}

const application::ports::PasswordHasher&
AuthSecurityComponent::GetPasswordHasher() const noexcept {
  return impl_->password_hasher;
}

application::ports::security::TokenHasher&
AuthSecurityComponent::GetResetTokenHasher() noexcept {
  return impl_->reset_token_hasher;
}

application::ports::security::TokenHasher&
AuthSecurityComponent::GetBindingHasher() noexcept {
  return impl_->binding_hasher;
}

application::ports::security::TokenHasher&
AuthSecurityComponent::GetRefreshTokenHasher() noexcept {
  return impl_->refresh_token_hasher;
}

const application::ports::security::TokenHasher&
AuthSecurityComponent::GetRefreshTokenHasher() const noexcept {
  return impl_->refresh_token_hasher;
}

application::ports::security::VerificationCodeHasher&
AuthSecurityComponent::GetVerificationCodeHasher() noexcept {
  return impl_->verification_code_hasher;
}

const application::ports::security::VerificationCodeHasher&
AuthSecurityComponent::GetVerificationCodeHasher() const noexcept {
  return impl_->verification_code_hasher;
}

application::ports::security::TokenGenerator&
AuthSecurityComponent::GetRefreshTokenGenerator() noexcept {
  return impl_->refresh_token_generator;
}

application::ports::security::TokenGenerator&
AuthSecurityComponent::GetPasswordResetTokenGenerator() noexcept {
  return impl_->password_reset_token_generator;
}

const application::ports::security::TokenGenerator&
AuthSecurityComponent::GetPasswordResetTokenGenerator() const noexcept {
  return impl_->password_reset_token_generator;
}

application::ports::VerificationCodeGenerator&
AuthSecurityComponent::GetVerificationCodeGenerator() noexcept {
  return impl_->code_generator;
}

const application::ports::VerificationCodeGenerator&
AuthSecurityComponent::GetVerificationCodeGenerator() const noexcept {
  return impl_->code_generator;
}

application::ports::support::IdGenerator&
AuthSecurityComponent::GetIdGenerator() noexcept {
  return impl_->uuid_generator;
}

const application::ports::support::IdGenerator&
AuthSecurityComponent::GetIdGenerator() const noexcept {
  return impl_->uuid_generator;
}

const std::string& AuthSecurityComponent::GetPublicJwksJson() const noexcept {
  return impl_->token_provider.GetPublicJwksJson();
}

std::chrono::seconds AuthSecurityComponent::GetRefreshTokenTtl()
    const noexcept {
  return impl_->settings.refresh_token_ttl;
}

}  // namespace smirkly::auth::components
