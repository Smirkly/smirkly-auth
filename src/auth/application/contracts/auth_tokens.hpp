#pragma once

#include <string>

namespace smirkly::auth::application::contracts {
struct AuthTokens final {
  std::string access_token;
  std::string refresh_token;
};
}  // namespace smirkly::auth::application::contracts
