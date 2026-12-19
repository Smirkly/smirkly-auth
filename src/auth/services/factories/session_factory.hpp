#pragma once

#include <chrono>
#include <string>

#include <auth/domain/models/session.hpp>
#include <auth/domain/types/identifiers.hpp>
#include <auth/services/contracts/request_meta.hpp>
#include <auth/services/ports/repositories/session_repository.hpp>

namespace smirkly::auth::services::factories {
class SessionFactory final {
 public:
  [[nodiscard]] static ports::NewSessionData CreateForSignIn(
      domain::SessionId session_id, domain::UserId user_id,
      std::string device_id, std::string refresh_token_hash,
      domain::TokenFamilyId token_family_id, const contracts::RequestMeta& meta,
      std::chrono::seconds refresh_token_ttl);

  [[nodiscard]] static ports::NewSessionData CreateForRefreshRotation(
      domain::SessionId session_id,
      const domain::models::Session& previous_session,
      std::string refresh_token_hash, const contracts::RequestMeta& meta,
      std::chrono::seconds refresh_token_ttl);
};
}  // namespace smirkly::auth::services::factories
