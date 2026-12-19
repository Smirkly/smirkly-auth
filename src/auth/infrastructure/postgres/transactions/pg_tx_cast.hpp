#pragma once

#include <stdexcept>
#include <string>
#include <string_view>

#include <auth/application/ports/uow/db_transaction.hpp>
#include <auth/infrastructure/postgres/transactions/pg_transaction.hpp>

namespace smirkly::auth::infrastructure::postgres {

inline PgTransaction& AsPgTx(application::ports::DbTransaction& tx,
                             std::string_view where) {
  auto* pg_tx = dynamic_cast<PgTransaction*>(&tx);
  if (!pg_tx) {
    throw std::logic_error(std::string{where} + ": tx is not PgTransaction");
  }
  return *pg_tx;
}

}  // namespace smirkly::auth::infrastructure::postgres
