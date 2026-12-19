#pragma once

#include <cstddef>

#include <auth/services/contracts/auth_context.hpp>
#include <auth/services/contracts/change_password.hpp>
#include <auth/services/contracts/password_reset.hpp>
#include <auth/services/contracts/request_meta.hpp>
#include <auth/services/policies/password_policy.hpp>
#include <auth/services/ports/config/auth_runtime_policy_provider.hpp>
#include <auth/services/ports/repositories/email_outbox_repository.hpp>
#include <auth/services/ports/repositories/password_reset_repository.hpp>
#include <auth/services/ports/repositories/session_repository.hpp>
#include <auth/services/ports/repositories/user_repository.hpp>
#include <auth/services/ports/security/password_hasher.hpp>
#include <auth/services/ports/security/token_generator.hpp>
#include <auth/services/ports/security/token_hasher.hpp>
#include <auth/services/ports/uow/transaction_manager.hpp>
#include <auth/services/validation/password_validator.hpp>

namespace smirkly::auth::services::usecases {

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

  void ChangePassword(const contracts::AuthContext& context,
                      const contracts::ChangePasswordCommand& cmd);

  void RequestReset(const contracts::RequestPasswordResetCommand& cmd,
                    const contracts::RequestMeta& meta = {});

  void ConfirmReset(const contracts::ConfirmPasswordResetCommand& cmd,
                    const contracts::RequestMeta& meta = {});

 private:
  Dependencies deps_;
  std::size_t max_password_length_;
  validation::PasswordValidator password_validator_;
};

}  // namespace smirkly::auth::services::usecases
