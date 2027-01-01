#pragma once

#include <string>

#include <auth/application/contracts/auth_context.hpp>
#include <auth/application/contracts/change_password.hpp>
#include <auth/application/contracts/password_reset.hpp>
#include <auth/application/contracts/request_meta.hpp>
#include <auth/application/policies/password_policy.hpp>
#include <auth/application/ports/config/auth_runtime_policy_provider.hpp>
#include <auth/application/ports/repositories/email_outbox_repository.hpp>
#include <auth/application/ports/repositories/password_reset_repository.hpp>
#include <auth/application/ports/repositories/session_repository.hpp>
#include <auth/application/ports/repositories/user_repository.hpp>
#include <auth/application/ports/security/password_hasher.hpp>
#include <auth/application/ports/security/token_generator.hpp>
#include <auth/application/ports/security/token_hasher.hpp>
#include <auth/application/ports/uow/transaction_manager.hpp>
#include <auth/application/validation/password_validator.hpp>

namespace smirkly::auth::application::services {

class PasswordService final {
 public:
  struct Dependencies final {
    ports::TransactionManager& transactions;
    ports::UserRepository& users;
    ports::PasswordResetRepository& resets;
    ports::EmailOutboxRepository& outbox;
    ports::SessionRepository& sessions;
    ports::PasswordHasher& passwords;
    ports::security::TokenHasher& reset_token_hasher;
    ports::security::TokenGenerator& reset_tokens;
    const ports::config::AuthRuntimePolicyProvider& policies;
  };

  explicit PasswordService(Dependencies deps,
                           policies::PasswordPolicy password_policy = {});

  class PreparedChange final {
    friend class PasswordService;
    PreparedChange() = default;
    contracts::ChangePasswordCommand command;
    std::string normalized_password;
  };

  [[nodiscard]] PreparedChange PrepareChange(
      contracts::ChangePasswordCommand cmd) const;
  void ChangePassword(const contracts::AuthContext& context,
                      const PreparedChange& change);

  void RequestReset(const contracts::RequestPasswordResetCommand& cmd,
                    const contracts::RequestMeta& meta = {});

  void ConfirmReset(const contracts::ConfirmPasswordResetCommand& cmd,
                    const contracts::RequestMeta& meta = {});

 private:
  Dependencies deps_;
  validation::PasswordValidator password_validator_;
};

}  // namespace smirkly::auth::application::services
