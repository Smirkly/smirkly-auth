#pragma once
#include <auth/application/contracts/request_meta.hpp>
#include <auth/application/contracts/sign_in.hpp>
#include <auth/application/ports/repositories/passkey_repository.hpp>
#include <auth/application/services/authentication_service.hpp>

namespace smirkly::auth::application::services {

class PasskeyService final {
 public:
  struct Options final {
    std::string rp_id;
    std::string challenge;
    std::string username;
    std::vector<ports::PasskeySummary> keys;
  };
  struct Dependencies {
    AuthenticationService& authentication;
    ports::TransactionManager& transactions;
    ports::UserRepository& users;
    const ports::config::AuthRuntimePolicyProvider& policies;
    ports::security::TokenGenerator& tokens;
    const ports::security::FactorSecurity& factor_security;
    const ports::security::TokenHasher& budget_hasher;
    ports::PasskeyRepository& keys;
    const ports::security::WebAuthn& webauthn;
  };
  PasskeyService(Dependencies, std::string origin);
  static bool CanConfirm(const std::string& action);
  Options Begin(const ports::PasskeyScope&, const contracts::RequestMeta&);

  void Register(const contracts::AuthContext&,
                const ports::security::PasskeyResponse&,
                const std::string& proof);
  std::vector<ports::PasskeySummary> List(const contracts::AuthContext&);

  contracts::SignInResult SignIn(const ports::security::PasskeyAssertion&,
                                 const contracts::RequestMeta&,
                                 std::optional<contracts::Installation>);
  void Cancel(const std::optional<contracts::AuthContext>&,
              const std::string& purpose, const std::string& challenge);

  std::string Confirm(const contracts::AuthContext&,
                      const ports::security::PasskeyAssertion&);
  void Remove(const contracts::AuthContext&, const std::string& id,
              const std::string& proof);

 private:
  ports::PasskeyScope Verify(ports::DbTransaction&,
                             const std::optional<contracts::AuthContext>&,
                             const ports::security::PasskeyAssertion&,
                             const ports::PasskeyRepository::Credential&);
  std::string Verifier(const std::string& challenge) const;
  Dependencies deps_;
  std::string origin_;
  std::string rp_id_;
};
}  // namespace smirkly::auth::application::services
