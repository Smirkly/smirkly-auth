#pragma once

#include <optional>
#include <string>

#include <auth/domain/entities/user.hpp>

namespace smirkly::auth::application::contracts {
struct SignUpCommand final {
  std::string username;
  std::string password;
  std::optional<std::string> phone;
  std::optional<std::string> email;
};

struct SignUpResult final {
  domain::entities::User user;
};
}  // namespace smirkly::auth::application::contracts
