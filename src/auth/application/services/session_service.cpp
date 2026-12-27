#include <auth/application/services/session_service.hpp>

#include <auth/application/errors/access_token_errors.hpp>
#include <auth/application/policies/session_window.hpp>

namespace smirkly::auth::application::services {

SessionService::SessionService(ports::TransactionManager& transaction_manager,
                               ports::SessionRepository& session_repo)
    : transaction_manager_(transaction_manager), session_repo_(session_repo) {}

contracts::SessionsResult SessionService::ListSessions(
    const contracts::AuthContext& context) const {
  return {
      .sessions = session_repo_.ListActiveByUserId(
          context.user_id, ports::ReadConsistency::kStrong),
  };
}

bool SessionService::RevokeSession(const contracts::AuthContext& context,
                                   const domain::SessionId& session_id) {
  const auto target_session =
      session_repo_.FindById(session_id, ports::ReadConsistency::kStrong);
  if (!target_session) {
    throw errors::SessionNotFound("session not found");
  }
  if (target_session->user_id != context.user_id) {
    throw errors::SessionForbidden("session belongs to another user");
  }
  // Refresh may already have replaced the requested session id.
  auto tx = transaction_manager_.Begin("auth.sessions.revoke");
  const auto current =
      session_repo_.LockById(*tx, context.user_id, context.session_id);
  if (!current || current->revoked_at ||
      policies::IsExpired(*current, std::chrono::system_clock::now())) {
    throw errors::AuthSessionRevoked("current session is no longer active");
  }
  session_repo_.RevokeByTokenFamily(*tx, context.user_id,
                                    target_session->token_family_id);
  tx->Commit();
  return current->token_family_id == target_session->token_family_id;
}

void SessionService::RevokeCurrentSession(
    const contracts::AuthContext& context) {
  (void)RevokeSession(context, context.session_id);
}

void SessionService::RevokeOtherSessions(
    const contracts::AuthContext& context) {
  auto tx = transaction_manager_.Begin("auth.sessions.revoke_others");
  const auto current =
      session_repo_.LockById(*tx, context.user_id, context.session_id);
  if (!current || current->revoked_at ||
      policies::IsExpired(*current, std::chrono::system_clock::now())) {
    throw errors::AuthSessionRevoked("current session is no longer active");
  }
  session_repo_.RevokeOtherFamilies(*tx, context.user_id,
                                    current->token_family_id);
  tx->Commit();
}

void SessionService::RevokeAllSessions(const contracts::AuthContext& context) {
  auto tx = transaction_manager_.Begin("auth.sessions.revoke_all");
  session_repo_.RevokeAllByUserId(*tx, context.user_id);
  tx->Commit();
}

}  // namespace smirkly::auth::application::services
