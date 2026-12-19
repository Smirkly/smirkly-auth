#pragma once

#include <chrono>
#include <string>

#include <auth/domain/types/identifiers.hpp>

namespace smirkly::auth::application::contracts {
struct RefreshCommand final {
  std::string refresh_token;
};

struct RefreshResult final {
  std::string access_token;
  std::string refresh_token;
  domain::SessionId session_id;
  std::chrono::seconds refresh_token_max_age;
};
}  // namespace smirkly::auth::application::contracts
