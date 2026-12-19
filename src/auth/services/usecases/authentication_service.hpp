#pragma once

#include <string_view>

#include <auth/services/contracts/auth_context.hpp>
#include <auth/services/contracts/refresh.hpp>
#include <auth/services/contracts/request_meta.hpp>
#include <auth/services/contracts/sign_in.hpp>
#include <auth/services/ports/config/auth_runtime_policy_provider.hpp>
#include <auth/services/ports/repositories/device_repository.hpp>
#include <auth/services/ports/repositories/session_repository.hpp>
#include <auth/services/ports/repositories/sign_in_attempt_repository.hpp>
#include <auth/services/ports/repositories/user_repository.hpp>
#include <auth/services/ports/security/jwt_token_provider.hpp>
#include <auth/services/ports/security/password_hasher.hpp>
#include <auth/services/ports/security/token_hasher.hpp>
#include <auth/services/ports/support/id_generator.hpp>
#include <auth/services/ports/uow/transaction_manager.hpp>
#include <auth/services/validation/sign_in_validator.hpp>

namespace smirkly::auth::services::usecases {

class AuthenticationService final {
 public:
  struct Dependencies final {
    ports::TransactionManager& transactions;
    ports::UserRepository& users;
    ports::SignInAttemptRepository& attempts;
    ports::PasswordHasher& passwords;
    ports::security::TokenHasher& refresh_token_hasher;
    ports::security::JwtTokenProvider& tokens;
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

  contracts::AuthContext AuthenticateAccessToken(std::string_view access_token);

 private:
  Dependencies deps_;
  validation::SignInValidator sign_in_validator_;
};

}  // namespace smirkly::auth::services::usecases
