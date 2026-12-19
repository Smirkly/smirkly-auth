#pragma once

#include <userver/storages/postgres/transaction.hpp>

#include <auth/application/ports/uow/db_transaction.hpp>

namespace smirkly::auth::infrastructure::postgres {
class PgTransactionManager;

class PgTransaction final : public application::ports::DbTransaction {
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

 private:
  USERVER_NAMESPACE::storages::postgres::Transaction tx_;
  bool committed_;
};
}  // namespace smirkly::auth::infrastructure::postgres
