#pragma once

#include <auth/application/ports/repositories/account_repository.hpp>
#include <auth/application/ports/repositories/email_outbox_repository.hpp>
#include <auth/application/ports/repositories/email_verification_repository.hpp>
#include <auth/application/ports/repositories/password_reset_repository.hpp>
#include <auth/application/ports/security/verification_code_hasher.hpp>
#include <auth/application/ports/support/verification_code_generator.hpp>
#include <auth/application/services/authentication_service.hpp>
#include <auth/domain/value_objects/email.hpp>
#include <auth/domain/value_objects/phone.hpp>
#include <auth/domain/value_objects/username.hpp>

namespace smirkly::auth::application::services {
class AccountService final {
 public:
  struct Dependencies {
    ports::TransactionManager& transactions;
    ports::AccountRepository& accounts;
    AuthenticationService& authentication;
    const ports::config::AuthRuntimePolicyProvider& policies;
    ports::support::IdGenerator& ids;
    ports::security::VerificationCodeHasher& code_hasher;
    ports::VerificationCodeGenerator& codes;
    ports::EmailOutboxRepository& outbox;
    ports::PasswordResetRepository& resets;
    ports::EmailVerificationRepository& verifications;
    ports::SessionRepository& sessions;
  };

  explicit AccountService(Dependencies deps) : deps_(deps) {}
  void Rename(const contracts::AuthContext&,
              const domain::value_objects::Username&, const std::string& proof);

  void ChangePhone(const contracts::AuthContext&,
                   const domain::value_objects::Phone&, bool remove,
                   const std::string& proof);

  std::string RequestEmail(const contracts::AuthContext&,
                           const domain::value_objects::Email&,
                           const std::string& proof,
                           const contracts::RequestMeta&);
  void ConfirmEmail(const contracts::AuthContext&, const std::string& id,
                    const std::string& code, const contracts::RequestMeta&);

  void CancelEmail(const contracts::AuthContext&, const std::string& id,
                   const std::string& proof);

  std::optional<std::int64_t> Suspend(const contracts::AuthContext&,
                                      bool deletion, const std::string& proof);
  void Restore(const contracts::SignInCommand&, bool deletion,
               const contracts::RequestMeta&);

 private:
  void LimitEmail(ports::DbTransaction&, const contracts::AuthContext&,
                  const std::string& email, const contracts::RequestMeta&,
                  const policies::EmailVerificationPolicy&,
                  ports::EmailAttempt);
  void CancelRecovery(ports::DbTransaction&, const domain::UserId&);
  Dependencies deps_;
};
}  // namespace smirkly::auth::application::services
