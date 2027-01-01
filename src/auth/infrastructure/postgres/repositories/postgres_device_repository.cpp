#include <utility>

#include <userver/storages/postgres/cluster.hpp>
#include <userver/storages/postgres/cluster_types.hpp>

#include <auth/infrastructure/postgres/mappers/device_mapper.hpp>
#include <auth/infrastructure/postgres/repositories/postgres_device_repository.hpp>
#include <auth/infrastructure/postgres/transactions/pg_transaction.hpp>
#include <auth/infrastructure/postgres/transactions/pg_tx_cast.hpp>
#include <auth/infrastructure/postgres/types/device_pg.hpp>
#include <smirkly::auth/sql_queries.hpp>

namespace smirkly::auth::infrastructure::postgres {
PostgresDeviceRepository::PostgresDeviceRepository(
    USERVER_NAMESPACE::storages::postgres::ClusterPtr pg_cluster)
    : pg_cluster_(std::move(pg_cluster)) {}

std::optional<std::string> PostgresDeviceRepository::Recognize(
    application::ports::DbTransaction& tx,
    const application::ports::NewDeviceData& data) {
  auto& pg_tx = AsPgTx(tx, "PostgresDeviceRepository::Recognize");
  const auto result = pg_tx.Native().Execute(
      sql::kDevicesRecognize, data.user_id, data.binding_hash,
      mappers::ToPg(data.device_type), data.os_version, data.app_version,
      data.previous_binding_hash);
  if (result.IsEmpty()) return std::nullopt;
  return result.AsSingleRow<std::string>();
}

domain::entities::Device PostgresDeviceRepository::Insert(
    application::ports::DbTransaction& tx,
    const application::ports::NewDeviceData& data) {
  auto& pg_tx = AsPgTx(tx, "PostgresDeviceRepository::Insert");

  const auto res = pg_tx.Native().Execute(
      sql::kDevicesInsert, data.user_id,
      std::string(mappers::ToPg(data.device_type)), data.device_name,
      data.os_version, data.app_version, data.fingerprint, data.binding_hash);

  const auto row =
      res.AsSingleRow<types::DevicePg>(userver::storages::postgres::kRowTag);
  return mappers::ToDomain(row);
}

std::optional<domain::entities::Device> PostgresDeviceRepository::FindById(
    std::string_view device_id) {
  const auto res =
      pg_cluster_->Execute(userver::storages::postgres::ClusterHostType::kSlave,
                           sql::kDevicesSelectById, device_id);

  if (res.IsEmpty()) {
    return std::nullopt;
  }

  const auto row =
      res.AsSingleRow<types::DevicePg>(userver::storages::postgres::kRowTag);
  return mappers::ToDomain(row);
}
std::vector<application::ports::AccountDevice> PostgresDeviceRepository::List(
    const std::string& owner) {
  namespace pg = userver::storages::postgres;
  const auto rows = pg_cluster_->Execute(pg::ClusterHostType::kMaster,
                                         sql::kDevicesList, owner);
  std::vector<application::ports::AccountDevice> result;
  for (const auto& row : rows) {
    const auto id = row["device_id"].As<std::string>();
    if (result.empty() || result.back().id != id) {
      result.push_back({id, row["device_name"].As<std::optional<std::string>>(),
                        row["client_type"].As<std::string>(),
                        row["os_version"].As<std::optional<std::string>>(),
                        row["app_version"].As<std::optional<std::string>>(),
                        row["activity"].As<pg::TimePointTz>().GetUnderlying(),
                        row["bound"].As<bool>()});
      if (auto until =
              row["trusted_until"].As<std::optional<pg::TimePointTz>>())
        result.back().trusted_until = until->GetUnderlying();
    }
    if (auto sid = row["sid"].As<std::optional<std::string>>()) {
      result.back().sessions.push_back(
          {*sid, row["family_id"].As<std::string>()});
    }
  }
  return result;
}
bool PostgresDeviceRepository::Update(application::ports::DbTransaction& tx,
                                      const std::string& owner,
                                      const std::string& id,
                                      application::ports::DeviceAction action,
                                      const std::optional<std::string>& name) {
  using Action = application::ports::DeviceAction;
  auto& native = AsPgTx(tx, "PostgresDeviceRepository::Update").Native();
  if (action == Action::kRevoke)
    native.Execute(sql::kDevicesRevokeSessions, owner, id);
  return !native
              .Execute(
                  sql::kDevicesUpdate, owner, id, name,
                  action == Action::kRevoke || action == Action::kForgetBinding,
                  action != Action::kRename)
              .IsEmpty();
}
std::vector<application::ports::SecurityEvent> PostgresDeviceRepository::Events(
    const std::string& owner, std::optional<std::int64_t> before,
    std::int32_t limit) {
  namespace pg = userver::storages::postgres;
  const auto rows =
      pg_cluster_->Execute(pg::ClusterHostType::kMaster,
                           sql::kSecurityEventsList, owner, before, limit);
  std::vector<application::ports::SecurityEvent> events;
  for (const auto& row : rows) {
    events.push_back({row["id"].As<std::string>(),
                      row["event_type"].As<std::string>(),
                      row["occurred_at"].As<pg::TimePointTz>().GetUnderlying(),
                      row["outcome"].As<std::string>(),
                      row["device_id"].As<std::optional<std::string>>()});
  }
  return events;
}
}  // namespace smirkly::auth::infrastructure::postgres
