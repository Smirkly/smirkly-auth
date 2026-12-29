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
      mappers::ToPg(data.device_type), data.os_version, data.app_version);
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
}  // namespace smirkly::auth::infrastructure::postgres
