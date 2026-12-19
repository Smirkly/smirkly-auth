#include <auth/infrastructure/postgres/transactions/postgres_transaction_manager.hpp>

#include <string>
#include <utility>

#include <userver/storages/postgres/cluster.hpp>

#include <auth/infrastructure/postgres/transactions/pg_transaction.hpp>

namespace smirkly::auth::infrastructure::postgres {
PgTransactionManager::PgTransactionManager(
    USERVER_NAMESPACE::storages::postgres::ClusterPtr pg_cluster)
    : pg_cluster_(std::move(pg_cluster)) {}

std::unique_ptr<application::ports::DbTransaction> PgTransactionManager::Begin(
    std::string_view tx_name) {
  auto tx = pg_cluster_->Begin(
      std::string{tx_name},
      USERVER_NAMESPACE::storages::postgres::ClusterHostType::kMaster,
      USERVER_NAMESPACE::storages::postgres::TransactionOptions{});

  return std::unique_ptr<application::ports::DbTransaction>(
      new PgTransaction(std::move(tx)));
}
}  // namespace smirkly::auth::infrastructure::postgres
