#include <auth/infrastructure/postgres/mappers/session_mapper.hpp>

namespace smirkly::auth::infrastructure::postgres::mappers {
namespace {
namespace pg = USERVER_NAMESPACE::storages::postgres;

std::chrono::system_clock::time_point ToSys(pg::TimePointTz tp) {
  return tp.GetUnderlying();
}

std::optional<std::chrono::system_clock::time_point> ToSysOpt(
    const std::optional<pg::TimePointTz>& tp) {
  if (!tp) return std::nullopt;
  return tp->GetUnderlying();
}
}  // namespace

domain::entities::Session ToDomain(const types::SessionPg& r) {
  const auto expires_at = ToSys(r.expires_at);
  const auto absolute_expires_at = ToSys(r.absolute_expires_at);
  const auto now = std::chrono::system_clock::now();
  return domain::entities::Session{
      .id = domain::SessionId{r.id},
      .user_id = domain::UserId{r.user_id},
      .device_id = r.device_id,
      .refresh_token_hash = r.refresh_token_hash,
      .ip = r.ip,
      .user_agent = r.user_agent,
      .created_at = ToSys(r.created_at),
      .last_used_at = ToSysOpt(r.last_used_at),
      .expires_at = expires_at,
      .authenticated_at = ToSys(r.authenticated_at),
      .absolute_expires_at = absolute_expires_at,
      .revoked_at = ToSysOpt(r.revoked_at),
      .token_family_id = domain::TokenFamilyId{r.token_family_id},
      .replaced_by_session_id =
          std::optional<domain::SessionId>{r.replaced_by_session_id},
      .is_active = !r.revoked_at.has_value() && expires_at > now &&
                   absolute_expires_at > now,
  };
}
}  // namespace smirkly::auth::infrastructure::postgres::mappers
