#pragma once

#include <chrono>
#include <optional>
#include <string>

#include <auth/application/contracts/auth_tokens.hpp>
#include <auth/domain/entities/user.hpp>
#include <auth/domain/types/identifiers.hpp>

namespace smirkly::auth::application::contracts {
struct SignInCommand final {
  std::optional<std::string> username;
  std::optional<std::string> email;
  std::optional<std::string> phone;
  std::string password;
};

struct SignInResult final {
  domain::entities::User user;
  AuthTokens tokens;
  domain::SessionId session_id;
  std::chrono::seconds refresh_token_max_age;
};
}  // namespace smirkly::auth::application::contracts
