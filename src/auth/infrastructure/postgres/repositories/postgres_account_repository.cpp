#include <auth/infrastructure/postgres/repositories/postgres_account_repository.hpp>

#include <auth/application/errors/sign_up_errors.hpp>
#include <auth/infrastructure/postgres/transactions/pg_tx_cast.hpp>
#include <smirkly::auth/sql_queries.hpp>
#include <userver/storages/postgres/cluster.hpp>

namespace smirkly::auth::infrastructure::postgres {
namespace pg = userver::storages::postgres;

void PostgresAccountRepository::Rename(Tx& tx, const UserId& owner,
                                       const std::string& username) {
  try {
    if (AsPgTx(tx, "rename account")
            .Native()
            .Execute(sql::kAccountRename, owner.Value(), username)
            .IsEmpty())
      throw application::errors::UsernameTaken("unchanged username");
  } catch (const pg::UniqueViolation& e) {
    if (e.GetConstraint() != "users_username_uniq") throw;
    throw application::errors::UsernameTaken("username taken");
  }
}

void PostgresAccountRepository::ChangePhone(Tx& tx, const UserId& owner,
                                            const std::string& number,
                                            bool remove) {
  try {
    if (AsPgTx(tx, "change phone")
            .Native()
            .Execute(sql::kAccountPhone, owner.Value(), number, remove)
            .IsEmpty())
      throw application::errors::PhoneTaken("phone conflict");
  } catch (const pg::UniqueViolation& e) {
    if (e.GetConstraint() != "users_phone_uniq") throw;
    throw application::errors::PhoneTaken("phone taken");
  }
}
}  // namespace smirkly::auth::infrastructure::postgres
