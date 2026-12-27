#pragma once

#include <string>

#include <auth/application/contracts/request_meta.hpp>
#include <auth/application/policies/session_window.hpp>
#include <auth/application/ports/repositories/session_repository.hpp>
#include <auth/domain/entities/session.hpp>
#include <auth/domain/types/identifiers.hpp>

namespace smirkly::auth::application::factories {
class SessionFactory final {
 public:
  [[nodiscard]] static ports::NewSessionData CreateForSignIn(
      domain::SessionId session_id, domain::UserId user_id,
      std::string device_id, std::string refresh_token_hash,
      domain::TokenFamilyId token_family_id, const contracts::RequestMeta& meta,
      const policies::SessionWindow& window);

  [[nodiscard]] static ports::NewSessionData CreateForRotation(
      domain::SessionId session_id,
      const domain::entities::Session& previous_session,
      std::string refresh_token_hash, const contracts::RequestMeta& meta,
      const policies::SessionWindow& window);
};
}  // namespace smirkly::auth::application::factories
