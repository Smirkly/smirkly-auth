#include <auth/components/auth_application_component.hpp>

#include <auth/application/services/account_service.hpp>
#include <auth/application/services/qr_service.hpp>
#include <string>
#include <utility>

#include <userver/components/component_config.hpp>
#include <userver/components/component_context.hpp>
#include <userver/dynamic_config/storage/component.hpp>
#include <userver/yaml_config/merge_schemas.hpp>

#include <auth/application/services/authentication_service.hpp>
#include <auth/application/services/device_service.hpp>
#include <auth/application/services/identity_service.hpp>
#include <auth/application/services/passkey_service.hpp>
#include <auth/application/services/password_service.hpp>
#include <auth/application/services/session_service.hpp>
#include <auth/components/auth_infra_component.hpp>
#include <auth/components/auth_security_component.hpp>
#include <auth/config/runtime_config_providers.hpp>
#include <auth/infrastructure/security/webauthn.hpp>

namespace smirkly::auth::components {

struct AuthApplicationComponent::Impl final {
  AuthInfraComponent& infra;
  AuthSecurityComponent& security;
  config::DynamicConfigAuthRuntimePolicyProvider runtime_policy_provider;
  application::services::IdentityService identity_service;
  application::services::AuthenticationService authentication_service;
  application::services::AccountService account_service;
  application::services::SessionService session_service;
  infrastructure::security::FidoWebAuthn webauthn;
  application::services::QrService qr_service;
  application::services::PasskeyService passkey_service;
  application::services::DeviceService device_service;
  application::services::PasswordService password_service;

  Impl(const userver::components::ComponentConfig& config,
       const userver::components::ComponentContext& context)
      : infra(context.FindComponent<AuthInfraComponent>(
            config["infra-component"].As<std::string>(
                std::string{AuthInfraComponent::kName}))),
        security(context.FindComponent<AuthSecurityComponent>(
            config["security-component"].As<std::string>(
                std::string{AuthSecurityComponent::kName}))),
        runtime_policy_provider(
            context.FindComponent<userver::components::DynamicConfig>()
                .GetSource(),
            security.GetRefreshTokenTtl()),
        identity_service(application::services::IdentityService::Dependencies{
            .transactions = infra.GetTransactionManager(),
            .users = infra.GetUserRepository(),
            .outbox = infra.GetEmailOutboxRepository(),
            .verifications = infra.GetEmailVerificationRepository(),
            .attempts = infra.GetSignUpAttemptRepository(),
            .passwords = security.GetPasswordHasher(),
            .code_hasher = security.GetVerificationCodeHasher(),
            .codes = security.GetVerificationCodeGenerator(),
            .policies = runtime_policy_provider,
        }),
        authentication_service(
            application::services::AuthenticationService::Dependencies{
                .transactions = infra.GetTransactionManager(),
                .users = infra.GetUserRepository(),
                .attempts = infra.GetSignInAttemptRepository(),
                .passwords = security.GetPasswordHasher(),
                .refresh_token_hasher = security.GetRefreshTokenHasher(),
                .binding_hasher = security.GetBindingHasher(),
                .access_tokens = security.GetJwtTokenProvider(),
                .refresh_tokens = security.GetRefreshTokenGenerator(),
                .factor_security = security.GetFactorSecurity(),
                .factors = infra.GetFactorRepository(),
                .devices = infra.GetDeviceRepository(),
                .sessions = infra.GetSessionRepository(),
                .ids = security.GetIdGenerator(),
                .policies = runtime_policy_provider,
            }),
        account_service(application::services::AccountService::Dependencies{
            .transactions = infra.GetTransactionManager(),
            .accounts = infra.GetAccountRepository(),
            .authentication = authentication_service,
            .policies = runtime_policy_provider,
            .ids = security.GetIdGenerator(),
            .code_hasher = security.GetVerificationCodeHasher(),
            .codes = security.GetVerificationCodeGenerator(),
            .outbox = infra.GetEmailOutboxRepository(),
            .resets = infra.GetPasswordResetRepository(),
            .verifications = infra.GetEmailVerificationRepository(),
            .sessions = infra.GetSessionRepository(),
        }),
        session_service(infra.GetTransactionManager(),
                        infra.GetSessionRepository()),
        qr_service(application::services::QrService::Dependencies{
            .authentication = authentication_service,
            .transactions = infra.GetTransactionManager(),
            .users = infra.GetUserRepository(),
            .policies = runtime_policy_provider,
            .tokens = security.GetRefreshTokenGenerator(),
            .factor_security = security.GetFactorSecurity(),
            .budget_hasher = security.GetBindingHasher(),
            .requests = infra.GetQrRepository(),
            .sessions = infra.GetSessionRepository(),
            .ids = security.GetIdGenerator(),
        }),
        passkey_service(
            application::services::PasskeyService::Dependencies{
                .authentication = authentication_service,
                .transactions = infra.GetTransactionManager(),
                .users = infra.GetUserRepository(),
                .policies = runtime_policy_provider,
                .tokens = security.GetRefreshTokenGenerator(),
                .factor_security = security.GetFactorSecurity(),
                .budget_hasher = security.GetRefreshTokenHasher(),
                .keys = infra.GetPasskeyRepository(),
                .webauthn = webauthn,
            },
            config["passkey-origin"].As<std::string>("")),
        device_service(infra.GetTransactionManager(),
                       infra.GetSessionRepository(),
                       infra.GetDeviceRepository()),
        password_service(application::services::PasswordService::Dependencies{
            .transactions = infra.GetTransactionManager(),
            .users = infra.GetUserRepository(),
            .resets = infra.GetPasswordResetRepository(),
            .outbox = infra.GetEmailOutboxRepository(),
            .sessions = infra.GetSessionRepository(),
            .passwords = security.GetPasswordHasher(),
            .reset_token_hasher = security.GetResetTokenHasher(),
            .reset_tokens = security.GetPasswordResetTokenGenerator(),
            .policies = runtime_policy_provider,
        }) {}
};

AuthApplicationComponent::AuthApplicationComponent(
    const userver::components::ComponentConfig& config,
    const userver::components::ComponentContext& context)
    : userver::components::LoggableComponentBase(config, context),
      impl_(std::make_unique<Impl>(config, context)) {}

AuthApplicationComponent::~AuthApplicationComponent() = default;

userver::yaml_config::Schema AuthApplicationComponent::GetStaticConfigSchema() {
  using userver::components::LoggableComponentBase;
  using userver::yaml_config::MergeSchemas;

  return MergeSchemas<LoggableComponentBase>(R"(
type: object
description: Auth application component config
additionalProperties: false
properties:
  passkey-origin:
    type: string
    description: Exact HTTPS origin for passkeys, empty disables ceremonies
  infra-component:
    type: string
    description: Auth infrastructure component name
    default: auth-infra
  security-component:
    type: string
    description: Auth security component name
    default: auth-security
)");
}

application::services::AuthenticationService&
AuthApplicationComponent::GetAuthenticationService() noexcept {
  return impl_->authentication_service;
}

application::services::IdentityService&
AuthApplicationComponent::GetIdentityService() noexcept {
  return impl_->identity_service;
}

application::services::PasswordService&
AuthApplicationComponent::GetPasswordService() noexcept {
  return impl_->password_service;
}

application::services::SessionService&
AuthApplicationComponent::GetSessionService() noexcept {
  return impl_->session_service;
}

application::services::QrService&
AuthApplicationComponent::GetQrService() noexcept {
  return impl_->qr_service;
}

application::services::PasskeyService&
AuthApplicationComponent::GetPasskeyService() noexcept {
  return impl_->passkey_service;
}

application::services::DeviceService&
AuthApplicationComponent::GetDeviceService() noexcept {
  return impl_->device_service;
}
application::services::AccountService&
AuthApplicationComponent::GetAccountService() noexcept {
  return impl_->account_service;
}
}  // namespace smirkly::auth::components
