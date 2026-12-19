#pragma once

#include <memory>

#include <userver/storages/postgres/postgres_fwd.hpp>

#include <auth/application/ports/uow/transaction_manager.hpp>

namespace smirkly::auth::infrastructure::postgres {
class PgTransactionManager final
    : public application::ports::TransactionManager {
 public:
  explicit PgTransactionManager(
      USERVER_NAMESPACE::storages::postgres::ClusterPtr pg_cluster);

  std::unique_ptr<application::ports::DbTransaction> Begin(
      std::string_view tx_name) override;

 private:
  USERVER_NAMESPACE::storages::postgres::ClusterPtr pg_cluster_;
};
}  // namespace smirkly::auth::infrastructure::postgres
