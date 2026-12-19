#include <auth/infra/db/pg/transactions/pg_transaction.hpp>

#include <stdexcept>
#include <utility>

namespace smirkly::auth::infra::db::pg {
PgTransaction::PgTransaction(
    USERVER_NAMESPACE::storages::postgres::Transaction tx)
    : tx_(std::move(tx)), committed_(false) {}

PgTransaction::~PgTransaction() noexcept = default;

void PgTransaction::Commit() {
  if (committed_) {
    throw std::logic_error("Transaction already committed");
  }

  tx_.Commit();
  committed_ = true;
}

USERVER_NAMESPACE::storages::postgres::Transaction&
PgTransaction::Native() noexcept {
  return tx_;
}

const USERVER_NAMESPACE::storages::postgres::Transaction&
PgTransaction::Native() const noexcept {
  return tx_;
}
}  // namespace smirkly::auth::infra::db::pg
