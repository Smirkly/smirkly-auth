#pragma once

#include <auth/services/contracts/auth_context.hpp>
#include <auth/services/contracts/request_meta.hpp>
#include <auth/services/contracts/sign_up.hpp>
#include <auth/services/contracts/verify_email.hpp>
#include <auth/services/policies/sign_up_policy.hpp>
#include <auth/services/ports/config/auth_runtime_policy_provider.hpp>
#include <auth/services/ports/repositories/email_outbox_repository.hpp>
#include <auth/services/ports/repositories/email_verification_repository.hpp>
#include <auth/services/ports/repositories/sign_up_attempt_repository.hpp>
#include <auth/services/ports/repositories/user_repository.hpp>
#include <auth/services/ports/security/password_hasher.hpp>
#include <auth/services/ports/security/verification_code_hasher.hpp>
#include <auth/services/ports/support/verification_code_generator.hpp>
#include <auth/services/ports/uow/transaction_manager.hpp>
#include <auth/services/validation/sign_up_validator.hpp>

namespace smirkly::auth::services::usecases {

class IdentityService final {
 public:
  struct Dependencies final {
    ports::TransactionManager& transactions;
    ports::UserRepository& users;
    ports::EmailOutboxRepository& outbox;
    ports::EmailVerificationRepository& verifications;
    ports::SignUpAttemptRepository& attempts;
    ports::PasswordHasher& passwords;
    ports::security::VerificationCodeHasher& code_hasher;
    ports::VerificationCodeGenerator& codes;
    const ports::config::AuthRuntimePolicyProvider& policies;
  };

  explicit IdentityService(Dependencies deps,
                           policies::SignUpPolicy sign_up_policy = {});

  contracts::SignUpResult SignUp(const contracts::SignUpCommand& cmd,
                                 const contracts::RequestMeta& meta = {});

  void VerifyEmail(const contracts::VerifyEmailCommand& cmd,
                   const contracts::RequestMeta& meta = {});

  void ResendEmailVerification(
      const contracts::ResendEmailVerificationCommand& cmd,
      const contracts::RequestMeta& meta = {});

  contracts::MeResult GetCurrentUser(
      const contracts::AuthContext& context) const;

 private:
  Dependencies deps_;
  validation::SignUpValidator sign_up_validator_;
};

}  // namespace smirkly::auth::services::usecases
