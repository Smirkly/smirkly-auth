#pragma once

#include <string>

namespace smirkly::auth::application::contracts {
struct ChangePasswordCommand final {
  std::string current_password;
  std::string new_password;
};
}  // namespace smirkly::auth::application::contracts
