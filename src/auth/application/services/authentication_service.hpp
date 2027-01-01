#pragma once

#include <auth/application/ports/repositories/account_repository.hpp>
#include <auth/application/ports/repositories/factor_repository.hpp>
#include <auth/application/ports/security/factor_security.hpp>
#include <optional>
#include <string_view>

#include <auth/application/contracts/auth_context.hpp>
#include <auth/application/contracts/auth_tokens.hpp>
#include <auth/application/contracts/refresh.hpp>
#include <auth/application/contracts/request_meta.hpp>
#include <auth/application/contracts/sign_in.hpp>
#include <auth/application/policies/session_window.hpp>
#include <auth/application/ports/config/auth_runtime_policy_provider.hpp>
#include <auth/application/ports/repositories/device_repository.hpp>
#include <auth/application/ports/repositories/session_repository.hpp>
#include <auth/application/ports/repositories/sign_in_attempt_repository.hpp>
#include <auth/application/ports/repositories/user_repository.hpp>
#include <auth/application/ports/security/jwt_token_provider.hpp>
#include <auth/application/ports/security/password_hasher.hpp>
#include <auth/application/ports/security/token_generator.hpp>
#include <auth/application/ports/security/token_hasher.hpp>
#include <auth/application/ports/support/id_generator.hpp>
#include <auth/application/ports/uow/transaction_manager.hpp>
#include <auth/application/validation/sign_in_validator.hpp>

namespace smirkly::auth::application::services {

class AuthenticationService final {
 public:
  struct Dependencies final {
    ports::TransactionManager& transactions;
    ports::UserRepository& users;
    ports::SignInAttemptRepository& attempts;
    ports::PasswordHasher& passwords;
    ports::security::TokenHasher& refresh_token_hasher;
    ports::security::TokenHasher& binding_hasher;
    ports::security::JwtTokenProvider& access_tokens;
    ports::security::TokenGenerator& refresh_tokens;
    const ports::security::FactorSecurity& factor_security;
    ports::FactorRepository& factors;
    ports::DeviceRepository& devices;
    ports::SessionRepository& sessions;
    ports::support::IdGenerator& ids;
    const ports::config::AuthRuntimePolicyProvider& policies;
  };

  explicit AuthenticationService(Dependencies deps);

  contracts::SignInResult SignIn(const contracts::SignInCommand& cmd,
                                 const contracts::RequestMeta& meta = {});

  contracts::RefreshResult Refresh(const contracts::RefreshCommand& cmd,
                                   const contracts::RequestMeta& meta = {});

  contracts::RefreshResult Reauthenticate(
      std::string_view access_token, std::string_view password,
      const contracts::RequestMeta& meta = {}, const std::string& totp = {});

  [[nodiscard]] bool HasChatAccess(std::string_view access_token) const;

  contracts::MeResult AuthenticateCurrentUser(std::string_view access_token);
  contracts::AuthContext AuthenticateAccessToken(std::string_view access_token);

  void RestoreAccount(ports::AccountRepository&,
                      const contracts::SignInCommand&, bool deletion,
                      const contracts::RequestMeta&);

  std::string ConfirmAction(const contracts::AuthContext&,
                            const std::string& action,
                            const std::string& target,
                            const std::string& password,
                            const contracts::RequestMeta&,
                            const std::string& totp);
  void ConsumeActionProof(ports::DbTransaction&, const contracts::AuthContext&,
                          const std::string& action, const std::string& target,
                          const std::string& proof);
  std::vector<std::string> ReplaceRecoveryCodes(const contracts::AuthContext&,
                                                const std::string& proof);

  struct Enrollment final {
    std::string token;
    std::string secret;
  };
  Enrollment BeginEnrollment(const contracts::AuthContext&,
                             const std::string& proof);
  Enrollment BeginRecovery(const contracts::SignInCommand&,
                           const std::string& code,
                           const contracts::RequestMeta&);
  std::vector<std::string> ConfirmEnrollment(
      const std::optional<contracts::AuthContext>&, const std::string& token,
      const std::string& code);
  std::string TrustDevice(const contracts::AuthContext&,
                          const std::string& device_id,
                          const std::string& proof);
  void DisableTotp(const contracts::AuthContext&, const std::string& proof);

 private:
  friend class QrService;
  friend class PasskeyService;
  contracts::SignInResult IssueSession(ports::DbTransaction&,
                                       const domain::entities::User&,
                                       const contracts::SignInCommand&,
                                       const contracts::RequestMeta&,
                                       const policies::SessionPolicy&);
  std::string IssueActionProof(ports::DbTransaction&,
                               const contracts::AuthContext&,
                               const std::string&, const std::string&);
  void VerifyFactor(
      ports::DbTransaction&, const domain::UserId&, const std::string& code,
      contracts::CredentialUse use = contracts::CredentialUse::kAction);
  std::vector<std::string> IssueRecoveryCodes(ports::DbTransaction&,
                                              const domain::UserId&);
  domain::entities::Session LockCurrent(ports::DbTransaction&,
                                        const contracts::AuthContext&);
  void VerifyCredentials(
      const std::optional<domain::entities::User>& user,
      std::string_view password, std::string_view login_identifier,
      const contracts::RequestMeta& meta, const policies::SignInPolicy& policy,
      contracts::CredentialUse use = contracts::CredentialUse::kAction);

  contracts::RefreshResult Rotate(ports::DbTransaction& tx,
                                  const domain::entities::Session& session,
                                  const contracts::RequestMeta& meta,
                                  const policies::SessionWindow& window);

  Dependencies deps_;
  validation::SignInValidator sign_in_validator_;
};

}  // namespace smirkly::auth::application::services
