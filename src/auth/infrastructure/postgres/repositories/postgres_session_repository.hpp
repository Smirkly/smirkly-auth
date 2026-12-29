#pragma once

#include <memory>

#include <auth/application/ports/repositories/session_repository.hpp>

USERVER_NAMESPACE_BEGIN
namespace storages::postgres {
class Cluster;
using ClusterPtr = std::shared_ptr<Cluster>;
}  // namespace storages::postgres

USERVER_NAMESPACE_END

namespace smirkly::auth::infrastructure::postgres {
namespace ports = application::ports;

class PostgresSessionRepository final : public ports::SessionRepository {
 public:
  explicit PostgresSessionRepository(
      USERVER_NAMESPACE::storages::postgres::ClusterPtr pg_cluster);

  domain::entities::Session Insert(ports::DbTransaction& tx,
                                   const ports::NewSessionData& data) override;

  std::optional<domain::entities::Session> FindById(
      const domain::SessionId& session_id,
      ports::ReadConsistency consistency) override;

  bool HasActiveFamily(const domain::UserId& user_id,
                       const domain::SessionId& session_id) override;

  std::optional<domain::entities::Session> LockById(
      ports::DbTransaction& tx, const domain::UserId& user_id,
      const domain::SessionId& session_id) override;

  std::optional<domain::entities::Session> LockByRefreshTokenHash(
      ports::DbTransaction& tx, const std::string& refresh_token_hash) override;

  std::vector<domain::entities::SessionSummary> ListActiveByUserId(
      const domain::UserId& user_id,
      ports::ReadConsistency consistency) override;

  void RevokeAllByUserId(ports::DbTransaction& tx,
                         const domain::UserId& user_id) override;

  void RevokeOtherFamilies(ports::DbTransaction& tx,
                           const domain::UserId& user_id,
                           const domain::TokenFamilyId& keep) override;

  bool RevokeAndReplace(
      ports::DbTransaction& tx, const domain::SessionId& session_id,
      const domain::SessionId& replacement_session_id) override;

  void RevokeByTokenFamily(
      ports::DbTransaction& tx, const domain::UserId& user_id,
      const domain::TokenFamilyId& token_family_id) override;

  bool UpdateLastUsed(
      ports::DbTransaction& tx, const domain::SessionId& session_id,
      std::chrono::system_clock::time_point last_used_at) override;

 private:
  USERVER_NAMESPACE::storages::postgres::ClusterPtr pg_cluster_;
};
}  // namespace smirkly::auth::infrastructure::postgres
