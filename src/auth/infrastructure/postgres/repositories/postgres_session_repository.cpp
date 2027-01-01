#include <utility>

#include <userver/storages/postgres/cluster.hpp>
#include <userver/storages/postgres/cluster_types.hpp>
#include <userver/storages/postgres/io/chrono.hpp>

#include <auth/infrastructure/postgres/mappers/session_mapper.hpp>
#include <auth/infrastructure/postgres/repositories/postgres_session_repository.hpp>
#include <auth/infrastructure/postgres/transactions/pg_transaction.hpp>
#include <auth/infrastructure/postgres/transactions/pg_tx_cast.hpp>
#include <smirkly::auth/sql_queries.hpp>

namespace smirkly::auth::infrastructure::postgres {
namespace pgsql = USERVER_NAMESPACE::storages::postgres;
namespace ports = application::ports;

namespace {
pgsql::ClusterHostType ToPgHost(ports::ReadConsistency consistency) {
  return consistency == ports::ReadConsistency::kStrong
             ? pgsql::ClusterHostType::kMaster
             : pgsql::ClusterHostType::kSlave;
}
}  // namespace

PostgresSessionRepository::PostgresSessionRepository(
    USERVER_NAMESPACE::storages::postgres::ClusterPtr pg_cluster)
    : pg_cluster_(std::move(pg_cluster)) {}

domain::entities::Session PostgresSessionRepository::Insert(
    ports::DbTransaction& tx, const ports::NewSessionData& data) {
  auto& pg_tx = AsPgTx(tx, "PostgresSessionRepository::Insert");

  const auto replacement =
      data.replaced_by_session_id
          ? std::optional{data.replaced_by_session_id->Value()}
          : std::nullopt;
  const auto res = pg_tx.Native().Execute(
      sql::kSessionsInsert, data.id.Value(), data.user_id.Value(),
      data.device_id, data.refresh_token_hash, data.ip, data.user_agent,
      pgsql::TimePointTz{data.expires_at},
      pgsql::TimePointTz{data.authenticated_at},
      pgsql::TimePointTz{data.absolute_expires_at},
      data.token_family_id.Value(), replacement);

  const auto row =
      res.AsSingleRow<types::SessionPg>(userver::storages::postgres::kRowTag);
  return mappers::ToDomain(row);
}

std::optional<domain::entities::Session> PostgresSessionRepository::FindById(
    const domain::SessionId& session_id, ports::ReadConsistency consistency) {
  const auto res = pg_cluster_->Execute(
      ToPgHost(consistency), sql::kSessionsSelectById, session_id.Value());

  if (res.IsEmpty()) {
    return std::nullopt;
  }

  const auto row =
      res.AsSingleRow<types::SessionPg>(userver::storages::postgres::kRowTag);
  return mappers::ToDomain(row);
}

bool PostgresSessionRepository::HasActiveFamily(
    const domain::UserId& user_id, const domain::SessionId& session_id) {
  return pg_cluster_
      ->Execute(pgsql::ClusterHostType::kMaster, sql::kSessionsHasActiveFamily,
                user_id.Value(), session_id.Value())
      .AsSingleRow<bool>();
}

std::optional<domain::entities::Session> PostgresSessionRepository::LockById(
    ports::DbTransaction& tx, const domain::UserId& user_id,
    const domain::SessionId& session_id) {
  auto& native = AsPgTx(tx, "PostgresSessionRepository::LockById").Native();
  if (native.Execute(sql::kSessionsLockOwnerById, user_id.Value()).IsEmpty()) {
    return std::nullopt;
  }

  const auto res = native.Execute(sql::kSessionsSelectByIdForUpdate,
                                  session_id.Value(), user_id.Value());
  if (res.IsEmpty()) {
    return std::nullopt;
  }

  return mappers::ToDomain(res.AsSingleRow<types::SessionPg>(pgsql::kRowTag));
}

std::optional<domain::entities::Session>
PostgresSessionRepository::LockByRefreshTokenHash(
    ports::DbTransaction& tx, const std::string& refresh_token_hash) {
  auto& pg_tx = AsPgTx(tx, "PostgresSessionRepository::LockByRefreshTokenHash");
  auto& native = pg_tx.Native();

  // Lock the owner before any session row, in the same order as password
  // changes and revocations. A second statement sees rotations committed
  // while waiting for the lock under READ COMMITTED.
  if (native
          .Execute(sql::kSessionsLockOwnerByRefreshTokenHash,
                   refresh_token_hash)
          .IsEmpty()) {
    return std::nullopt;
  }

  const auto res = native.Execute(sql::kSessionsSelectByRefreshTokenHash,
                                  refresh_token_hash);
  if (res.IsEmpty()) {
    return std::nullopt;
  }

  return mappers::ToDomain(res.AsSingleRow<types::SessionPg>(pgsql::kRowTag));
}

std::vector<domain::entities::SessionSummary>
PostgresSessionRepository::ListActiveByUserId(
    const domain::UserId& user_id, ports::ReadConsistency consistency) {
  const auto res =
      pg_cluster_->Execute(ToPgHost(consistency),
                           sql::kSessionsSelectActiveByUserId, user_id.Value());

  std::vector<domain::entities::SessionSummary> sessions;
  sessions.reserve(res.Size());

  for (const auto& row : res) {
    const auto last =
        row["last_used_at"].As<std::optional<pgsql::TimePointTz>>();
    sessions.push_back(
        {.id = domain::SessionId{row["id"].As<std::string>()},
         .device_id = row["device_id"].As<std::optional<std::string>>(),
         .ip = row["ip"].As<std::optional<std::string>>(),
         .user_agent = row["user_agent"].As<std::optional<std::string>>(),
         .created_at =
             row["created_at"].As<pgsql::TimePointTz>().GetUnderlying(),
         .last_used_at =
             last ? std::optional{last->GetUnderlying()} : std::nullopt,
         .expires_at =
             row["expires_at"].As<pgsql::TimePointTz>().GetUnderlying(),
         .absolute_expires_at = row["absolute_expires_at"]
                                    .As<pgsql::TimePointTz>()
                                    .GetUnderlying()});
  }

  return sessions;
}

void PostgresSessionRepository::RevokeAllByUserId(
    ports::DbTransaction& tx, const domain::UserId& user_id) {
  auto& pg_tx = AsPgTx(tx, "PostgresSessionRepository::RevokeAllByUserId");

  pg_tx.Native().Execute(sql::kSessionsLockOwnerById, user_id.Value());
  pg_tx.Native().Execute(sql::kSessionsRevokeAllByUserId, user_id.Value());
}

void PostgresSessionRepository::RevokeOtherFamilies(
    ports::DbTransaction& tx, const domain::UserId& user_id,
    const domain::TokenFamilyId& keep) {
  auto& native =
      AsPgTx(tx, "PostgresSessionRepository::RevokeOtherFamilies").Native();
  native.Execute(sql::kSessionsRevokeOtherFamilies, user_id.Value(),
                 keep.Value());
}

bool PostgresSessionRepository::RevokeAndReplace(
    ports::DbTransaction& tx, const domain::SessionId& session_id,
    const domain::SessionId& replacement_session_id) {
  auto& pg_tx = AsPgTx(tx, "PostgresSessionRepository::RevokeAndReplace");

  const auto res =
      pg_tx.Native().Execute(sql::kSessionsRevokeAndReplace, session_id.Value(),
                             replacement_session_id.Value());

  return !res.IsEmpty();
}

void PostgresSessionRepository::RevokeByTokenFamily(
    ports::DbTransaction& tx, const domain::UserId& user_id,
    const domain::TokenFamilyId& token_family_id) {
  auto& pg_tx = AsPgTx(tx, "PostgresSessionRepository::RevokeByTokenFamily");

  pg_tx.Native().Execute(sql::kSessionsLockOwnerById, user_id.Value());
  pg_tx.Native().Execute(sql::kSessionsRevokeByTokenFamily, user_id.Value(),
                         token_family_id.Value());
}

bool PostgresSessionRepository::UpdateLastUsed(
    ports::DbTransaction& tx, const domain::SessionId& session_id,
    std::chrono::system_clock::time_point last_used_at) {
  auto& pg_tx = AsPgTx(tx, "PostgresSessionRepository::UpdateLastUsed");

  return !pg_tx.Native()
              .Execute(sql::kSessionsUpdateLastUsed, session_id.Value(),
                       USERVER_NAMESPACE::storages::postgres::TimePointTz{
                           last_used_at})
              .IsEmpty();
}
}  // namespace smirkly::auth::infrastructure::postgres
