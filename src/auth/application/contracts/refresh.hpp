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
  std::chrono::seconds access_token_ttl;
  std::chrono::system_clock::time_point authenticated_at;
  std::chrono::system_clock::time_point absolute_expires_at;
};
}  // namespace smirkly::auth::application::contracts
