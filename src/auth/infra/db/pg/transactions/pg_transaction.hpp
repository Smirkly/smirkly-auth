#pragma once

#include <userver/storages/postgres/transaction.hpp>

#include <auth/services/ports/uow/db_transaction.hpp>

namespace smirkly::auth::infra::db::pg {
class PgTransactionManager;

class PgTransaction final : public services::ports::DbTransaction {
  friend class PgTransactionManager;

  explicit PgTransaction(USERVER_NAMESPACE::storages::postgres::Transaction tx);

 public:
  PgTransaction(const PgTransaction&) = delete;

  PgTransaction& operator=(const PgTransaction&) = delete;

  PgTransaction(PgTransaction&&) = default;

  PgTransaction& operator=(PgTransaction&&) = default;

  ~PgTransaction() noexcept override;

  void Commit() override;

  USERVER_NAMESPACE::storages::postgres::Transaction& Native() noexcept;

  const USERVER_NAMESPACE::storages::postgres::Transaction& Native()
      const noexcept;

 private:
  USERVER_NAMESPACE::storages::postgres::Transaction tx_;
  bool committed_;
};
}  // namespace smirkly::auth::infra::db::pg
