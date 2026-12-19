#pragma once

#include <stdexcept>
#include <string>
#include <string_view>

#include <auth/infra/db/pg/transactions/pg_transaction.hpp>
#include <auth/application/ports/uow/db_transaction.hpp>

namespace smirkly::auth::infra::db::pg {

inline PgTransaction& AsPgTx(application::ports::DbTransaction& tx,
                             std::string_view where) {
  auto* pg_tx = dynamic_cast<PgTransaction*>(&tx);
  if (!pg_tx) {
    throw std::logic_error(std::string{where} + ": tx is not PgTransaction");
  }
  return *pg_tx;
}

}  // namespace smirkly::auth::infra::db::pg
