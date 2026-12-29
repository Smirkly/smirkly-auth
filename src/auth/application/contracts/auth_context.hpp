#pragma once

#include <vector>

#include <auth/domain/entities/session.hpp>
#include <auth/domain/entities/user.hpp>
#include <auth/domain/types/identifiers.hpp>

namespace smirkly::auth::application::contracts {
struct AuthContext final {
  domain::UserId user_id;
  domain::SessionId session_id;
};

struct MeResult final {
  domain::entities::User user;
  domain::SessionId session_id;
};

struct SessionsResult final {
  std::vector<domain::entities::SessionSummary> sessions;
};
}  // namespace smirkly::auth::application::contracts
