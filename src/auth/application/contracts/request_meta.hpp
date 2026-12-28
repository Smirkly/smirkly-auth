#pragma once

#include <optional>
#include <string>

namespace smirkly::auth::application::contracts {
struct RequestMeta final {
  std::optional<std::string> ip;
  std::optional<std::string> user_agent;
  std::string email_locale{"en"};
};
}  // namespace smirkly::auth::application::contracts
