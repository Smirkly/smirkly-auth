#include <auth/components/auth_infra_component.hpp>

#include <auth/infrastructure/postgres/repositories/postgres_account_repository.hpp>
#include <auth/infrastructure/postgres/repositories/postgres_qr_repository.hpp>
#include <string>
#include <utility>

#include <userver/components/component_config.hpp>
#include <userver/components/component_context.hpp>
#include <userver/storages/postgres/component.hpp>
#include <userver/yaml_config/merge_schemas.hpp>

#include <auth/infrastructure/postgres/repositories/postgres_device_repository.hpp>
#include <auth/infrastructure/postgres/repositories/postgres_email_outbox_repository.hpp>
#include <auth/infrastructure/postgres/repositories/postgres_email_verification_repository.hpp>
#include <auth/infrastructure/postgres/repositories/postgres_factor_repository.hpp>
#include <auth/infrastructure/postgres/repositories/postgres_passkey_repository.hpp>
#include <auth/infrastructure/postgres/repositories/postgres_password_reset_repository.hpp>
#include <auth/infrastructure/postgres/repositories/postgres_session_repository.hpp>
#include <auth/infrastructure/postgres/repositories/postgres_sign_in_attempt_repository.hpp>
#include <auth/infrastructure/postgres/repositories/postgres_sign_up_attempt_repository.hpp>
#include <auth/infrastructure/postgres/repositories/postgres_user_repository.hpp>
#include <auth/infrastructure/postgres/transactions/postgres_transaction_manager.hpp>

namespace smirkly::auth::components {
namespace {
userver::storages::postgres::ClusterPtr GetPostgresCluster(
    const userver::components::ComponentConfig& cfg,
    const userver::components::ComponentContext& ctx) {
  const auto component_name =
      cfg["postgres-component"].As<std::string>("postgres-auth");
  return ctx.FindComponent<userver::components::Postgres>(component_name)
      .GetCluster();
}
}  // namespace

struct AuthInfraComponent::Impl {
  infrastructure::postgres::PostgresAccountRepository account_repo;
  infrastructure::postgres::PostgresQrRepository qr_repo;
  infrastructure::postgres::PostgresPasskeyRepository passkey_repo;
  infrastructure::postgres::PostgresFactorRepository factor_repo;
  infrastructure::postgres::PostgresDeviceRepository device_repo;
  infrastructure::postgres::PostgresSessionRepository session_repo;
  infrastructure::postgres::PostgresEmailOutboxRepository email_outbox_repo;
  infrastructure::postgres::PostgresEmailVerificationRepository
      email_verification_repo;
  infrastructure::postgres::PostgresSignUpAttemptRepository
      sign_up_attempt_repo;
  infrastructure::postgres::PostgresSignInAttemptRepository
      sign_in_attempt_repo;
  infrastructure::postgres::PostgresPasswordResetRepository password_reset_repo;
  infrastructure::postgres::PostgresUserRepository user_repo;
  infrastructure::postgres::PgTransactionManager transaction_manager;

  Impl(const userver::components::ComponentConfig& cfg,
       const userver::components::ComponentContext& ctx)
      : Impl(GetPostgresCluster(cfg, ctx)) {}

  explicit Impl(const userver::storages::postgres::ClusterPtr& pg_cluster)
      : device_repo(pg_cluster),
        session_repo(pg_cluster),
        email_verification_repo(pg_cluster),
        sign_in_attempt_repo(pg_cluster),
        password_reset_repo(pg_cluster),
        user_repo(pg_cluster),
        transaction_manager(pg_cluster) {}
};

AuthInfraComponent::AuthInfraComponent(
    const userver::components::ComponentConfig& cfg,
    const userver::components::ComponentContext& ctx)
    : userver::components::LoggableComponentBase(cfg, ctx),
      impl_(std::make_unique<Impl>(cfg, ctx)) {}

AuthInfraComponent::~AuthInfraComponent() = default;

userver::yaml_config::Schema AuthInfraComponent::GetStaticConfigSchema() {
  using userver::components::LoggableComponentBase;
  using userver::yaml_config::MergeSchemas;

  return MergeSchemas<LoggableComponentBase>(R"(
type: object
description: Auth infrastructure (db repos + tx manager)
additionalProperties: false
properties:
  postgres-component:
    type: string
    description: Name of Postgres component to use
    default: postgres-auth
)");
}

application::ports::UserRepository&
AuthInfraComponent::GetUserRepository() noexcept {
  return impl_->user_repo;
}

const application::ports::UserRepository&
AuthInfraComponent::GetUserRepository() const noexcept {
  return impl_->user_repo;
}

application::ports::EmailOutboxRepository&
AuthInfraComponent::GetEmailOutboxRepository() noexcept {
  return impl_->email_outbox_repo;
}

const application::ports::EmailOutboxRepository&
AuthInfraComponent::GetEmailOutboxRepository() const noexcept {
  return impl_->email_outbox_repo;
}

application::ports::EmailVerificationRepository&
AuthInfraComponent::GetEmailVerificationRepository() noexcept {
  return impl_->email_verification_repo;
}

const application::ports::EmailVerificationRepository&
AuthInfraComponent::GetEmailVerificationRepository() const noexcept {
  return impl_->email_verification_repo;
}

application::ports::SignUpAttemptRepository&
AuthInfraComponent::GetSignUpAttemptRepository() noexcept {
  return impl_->sign_up_attempt_repo;
}

const application::ports::SignUpAttemptRepository&
AuthInfraComponent::GetSignUpAttemptRepository() const noexcept {
  return impl_->sign_up_attempt_repo;
}

application::ports::SignInAttemptRepository&
AuthInfraComponent::GetSignInAttemptRepository() noexcept {
  return impl_->sign_in_attempt_repo;
}

const application::ports::SignInAttemptRepository&
AuthInfraComponent::GetSignInAttemptRepository() const noexcept {
  return impl_->sign_in_attempt_repo;
}

application::ports::PasswordResetRepository&
AuthInfraComponent::GetPasswordResetRepository() noexcept {
  return impl_->password_reset_repo;
}

const application::ports::PasswordResetRepository&
AuthInfraComponent::GetPasswordResetRepository() const noexcept {
  return impl_->password_reset_repo;
}

application::ports::QrRepository&
AuthInfraComponent::GetQrRepository() noexcept {
  return impl_->qr_repo;
}

application::ports::PasskeyRepository&
AuthInfraComponent::GetPasskeyRepository() noexcept {
  return impl_->passkey_repo;
}

application::ports::FactorRepository&
AuthInfraComponent::GetFactorRepository() noexcept {
  return impl_->factor_repo;
}

application::ports::DeviceRepository&
AuthInfraComponent::GetDeviceRepository() noexcept {
  return impl_->device_repo;
}

const application::ports::DeviceRepository&
AuthInfraComponent::GetDeviceRepository() const noexcept {
  return impl_->device_repo;
}

application::ports::SessionRepository&
AuthInfraComponent::GetSessionRepository() noexcept {
  return impl_->session_repo;
}

const application::ports::SessionRepository&
AuthInfraComponent::GetSessionRepository() const noexcept {
  return impl_->session_repo;
}

application::ports::TransactionManager&
AuthInfraComponent::GetTransactionManager() noexcept {
  return impl_->transaction_manager;
}

const application::ports::TransactionManager&
AuthInfraComponent::GetTransactionManager() const noexcept {
  return impl_->transaction_manager;
}
application::ports::AccountRepository&
AuthInfraComponent::GetAccountRepository() noexcept {
  return impl_->account_repo;
}
}  // namespace smirkly::auth::components
