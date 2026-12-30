#pragma once

#include <memory>
#include <string_view>

#include <userver/components/loggable_component_base.hpp>
#include <userver/yaml_config/schema.hpp>

namespace smirkly::auth::application::ports {
class AccountRepository;
class EmailOutboxRepository;
class EmailVerificationRepository;
class PasswordResetRepository;
class SignInAttemptRepository;
class SignUpAttemptRepository;
class UserRepository;
class TransactionManager;
class QrRepository;
class PasskeyRepository;
class FactorRepository;
class DeviceRepository;
class SessionRepository;
}  // namespace smirkly::auth::application::ports

namespace smirkly::auth::components {
class AuthInfraComponent final
    : public userver::components::LoggableComponentBase {
 public:
  static constexpr std::string_view kName = "auth-infra";

  AuthInfraComponent(const userver::components::ComponentConfig& cfg,
                     const userver::components::ComponentContext& ctx);

  ~AuthInfraComponent() override;

  static userver::yaml_config::Schema GetStaticConfigSchema();

  application::ports::UserRepository& GetUserRepository() noexcept;

  const application::ports::UserRepository& GetUserRepository() const noexcept;

  application::ports::EmailOutboxRepository&
  GetEmailOutboxRepository() noexcept;

  const application::ports::EmailOutboxRepository& GetEmailOutboxRepository()
      const noexcept;

  application::ports::EmailVerificationRepository&
  GetEmailVerificationRepository() noexcept;

  const application::ports::EmailVerificationRepository&
  GetEmailVerificationRepository() const noexcept;

  application::ports::SignUpAttemptRepository&
  GetSignUpAttemptRepository() noexcept;

  const application::ports::SignUpAttemptRepository&
  GetSignUpAttemptRepository() const noexcept;

  application::ports::SignInAttemptRepository&
  GetSignInAttemptRepository() noexcept;

  const application::ports::SignInAttemptRepository&
  GetSignInAttemptRepository() const noexcept;

  application::ports::PasswordResetRepository&
  GetPasswordResetRepository() noexcept;

  const application::ports::PasswordResetRepository&
  GetPasswordResetRepository() const noexcept;

  application::ports::QrRepository& GetQrRepository() noexcept;
  application::ports::PasskeyRepository& GetPasskeyRepository() noexcept;
  application::ports::FactorRepository& GetFactorRepository() noexcept;

  application::ports::DeviceRepository& GetDeviceRepository() noexcept;

  const application::ports::DeviceRepository& GetDeviceRepository()
      const noexcept;

  application::ports::SessionRepository& GetSessionRepository() noexcept;

  const application::ports::SessionRepository& GetSessionRepository()
      const noexcept;

  application::ports::TransactionManager& GetTransactionManager() noexcept;

  const application::ports::TransactionManager& GetTransactionManager()
      const noexcept;

  application::ports::AccountRepository& GetAccountRepository() noexcept;

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};
}  // namespace smirkly::auth::components
