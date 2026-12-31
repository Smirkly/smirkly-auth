#pragma once
#include <auth/application/contracts/request_meta.hpp>
#include <auth/application/ports/repositories/qr_repository.hpp>
#include <auth/application/services/authentication_service.hpp>

namespace smirkly::auth::application::services {

class QrService final {
 public:
  struct Dependencies {
    AuthenticationService& authentication;
    ports::TransactionManager& transactions;
    ports::UserRepository& users;
    const ports::config::AuthRuntimePolicyProvider& policies;
    ports::security::TokenGenerator& tokens;
    const ports::security::FactorSecurity& factor_security;
    const ports::security::TokenHasher& budget_hasher;
    ports::QrRepository& requests;
    ports::SessionRepository& sessions;
    ports::support::IdGenerator& ids;
  };
  explicit QrService(Dependencies deps) : deps_(deps) {}
  struct Created final {
    ports::QrId id;
    std::string scan;
    std::string secret;
    std::string match;
  };

  struct Review final {
    ports::QrState state;
    std::string username{};
    std::optional<ports::QrRequest> preview{};
  };

  Review Phone(const contracts::AuthContext&, const ports::QrId&,
               const std::string& action, const std::string& scan,
               const std::string& match, const std::string& proof);
  Created Create(const contracts::Installation&, const contracts::RequestMeta&);
  struct Outcome final {
    ports::QrState state;
    std::optional<contracts::SignInResult> login{};
  };

  Outcome Desktop(const ports::QrId&, const std::string& secret,
                  const std::string& action, const contracts::RequestMeta&);

 private:
  Dependencies deps_;
};
}  // namespace smirkly::auth::application::services
