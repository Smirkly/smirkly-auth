#pragma once

#include <chrono>
#include <optional>
#include <string>

#include <auth/domain/models/user.hpp>
#include <auth/domain/types/identifiers.hpp>
#include <auth/services/contracts/auth_tokens.hpp>

namespace smirkly::auth::services::contracts {
struct SignInCommand final {
  std::optional<std::string> username;
  std::optional<std::string> email;
  std::optional<std::string> phone;
  std::string password;
};

struct SignInResult final {
  domain::models::User user;
  AuthTokens tokens;
  domain::SessionId session_id;
  std::chrono::seconds refresh_token_max_age;
};
}  // namespace smirkly::auth::services::contracts
