#pragma once

#include <vector>

#include <auth/domain/models/session.hpp>
#include <auth/domain/models/user.hpp>
#include <auth/domain/types/identifiers.hpp>

namespace smirkly::auth::services::contracts {
struct AuthContext final {
  domain::UserId user_id;
  domain::SessionId session_id;
};

struct MeResult final {
  domain::models::User user;
  domain::SessionId session_id;
};

struct SessionsResult final {
  std::vector<domain::models::Session> sessions;
};
}  // namespace smirkly::auth::services::contracts
