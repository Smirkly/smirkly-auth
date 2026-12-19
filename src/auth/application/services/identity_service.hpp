#pragma once

#include <auth/application/contracts/auth_context.hpp>
#include <auth/application/contracts/request_meta.hpp>
#include <auth/application/contracts/sign_up.hpp>
#include <auth/application/contracts/verify_email.hpp>
#include <auth/application/policies/sign_up_policy.hpp>
#include <auth/application/ports/config/auth_runtime_policy_provider.hpp>
#include <auth/application/ports/repositories/email_outbox_repository.hpp>
#include <auth/application/ports/repositories/email_verification_repository.hpp>
#include <auth/application/ports/repositories/sign_up_attempt_repository.hpp>
#include <auth/application/ports/repositories/user_repository.hpp>
#include <auth/application/ports/security/password_hasher.hpp>
#include <auth/application/ports/security/verification_code_hasher.hpp>
#include <auth/application/ports/support/verification_code_generator.hpp>
#include <auth/application/ports/uow/transaction_manager.hpp>
#include <auth/application/validation/sign_up_validator.hpp>

namespace smirkly::auth::application::services {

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

}  // namespace smirkly::auth::application::services
