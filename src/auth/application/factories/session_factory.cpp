#include <auth/application/factories/session_factory.hpp>

#include <utility>

namespace smirkly::auth::application::factories {
ports::NewSessionData SessionFactory::CreateForSignIn(
    domain::SessionId session_id, domain::UserId user_id, std::string device_id,
    std::string refresh_token_hash, domain::TokenFamilyId token_family_id,
    const contracts::RequestMeta& meta, const policies::SessionWindow& window) {
  return ports::NewSessionData{
      .id = std::move(session_id),
      .user_id = std::move(user_id),
      .device_id = std::move(device_id),
      .refresh_token_hash = std::move(refresh_token_hash),
      .ip = meta.ip,
      .user_agent = meta.user_agent,
      .expires_at = window.expires_at,
      .authenticated_at = window.authenticated_at,
      .absolute_expires_at = window.absolute_expires_at,
      .token_family_id = std::move(token_family_id),
      .replaced_by_session_id = std::nullopt,
  };
}

ports::NewSessionData SessionFactory::CreateForRotation(
    domain::SessionId session_id,
    const domain::entities::Session& previous_session,
    std::string refresh_token_hash, const contracts::RequestMeta& meta,
    const policies::SessionWindow& window) {
  return ports::NewSessionData{
      .id = std::move(session_id),
      .user_id = previous_session.user_id,
      .device_id = previous_session.device_id,
      .refresh_token_hash = std::move(refresh_token_hash),
      .ip = meta.ip ? meta.ip : previous_session.ip,
      .user_agent =
          meta.user_agent ? meta.user_agent : previous_session.user_agent,
      .expires_at = window.expires_at,
      .authenticated_at = window.authenticated_at,
      .absolute_expires_at = window.absolute_expires_at,
      .token_family_id = previous_session.token_family_id,
      .replaced_by_session_id = std::nullopt,
  };
}
}  // namespace smirkly::auth::application::factories
