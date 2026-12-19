#include <auth/components/auth_application_component.hpp>

#include <string>

#include <userver/components/component_config.hpp>
#include <userver/components/component_context.hpp>
#include <userver/dynamic_config/storage/component.hpp>
#include <userver/yaml_config/merge_schemas.hpp>

#include <auth/components/auth_infra_component.hpp>
#include <auth/components/auth_security_component.hpp>
#include <auth/config/runtime_config_providers.hpp>
#include <auth/services/usecases/authentication_service.hpp>
#include <auth/services/usecases/identity_service.hpp>
#include <auth/services/usecases/password_service.hpp>
#include <auth/services/usecases/session_service.hpp>

namespace smirkly::auth::components {

struct AuthApplicationComponent::Impl final {
  AuthInfraComponent& infra;
  AuthSecurityComponent& security;
  config::DynamicConfigAuthRuntimePolicyProvider runtime_policy_provider;
  services::usecases::IdentityService identity_service;
  services::usecases::AuthenticationService authentication_service;
  services::usecases::SessionService session_service;
  services::usecases::PasswordService password_service;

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
        identity_service(services::usecases::IdentityService::Dependencies{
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
            services::usecases::AuthenticationService::Dependencies{
                .transactions = infra.GetTransactionManager(),
                .users = infra.GetUserRepository(),
                .attempts = infra.GetSignInAttemptRepository(),
                .passwords = security.GetPasswordHasher(),
                .refresh_token_hasher = security.GetRefreshTokenHasher(),
                .tokens = security.GetJwtTokenProvider(),
                .devices = infra.GetDeviceRepository(),
                .sessions = infra.GetSessionRepository(),
                .ids = security.GetIdGenerator(),
                .policies = runtime_policy_provider,
            }),
        session_service(infra.GetTransactionManager(),
                        infra.GetSessionRepository()),
        password_service(services::usecases::PasswordService::Dependencies{
            .transactions = infra.GetTransactionManager(),
            .users = infra.GetUserRepository(),
            .resets = infra.GetPasswordResetRepository(),
            .outbox = infra.GetEmailOutboxRepository(),
            .sessions = infra.GetSessionRepository(),
            .passwords = security.GetPasswordHasher(),
            .reset_token_hasher = security.GetRefreshTokenHasher(),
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

services::usecases::AuthenticationService&
AuthApplicationComponent::GetAuthenticationService() noexcept {
  return impl_->authentication_service;
}

services::usecases::IdentityService&
AuthApplicationComponent::GetIdentityService() noexcept {
  return impl_->identity_service;
}

services::usecases::PasswordService&
AuthApplicationComponent::GetPasswordService() noexcept {
  return impl_->password_service;
}

services::usecases::SessionService&
AuthApplicationComponent::GetSessionService() noexcept {
  return impl_->session_service;
}

}  // namespace smirkly::auth::components
