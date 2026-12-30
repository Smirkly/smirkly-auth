#include <auth/infrastructure/postgres/repositories/postgres_factor_repository.hpp>
#include <auth/infrastructure/postgres/transactions/pg_tx_cast.hpp>
#include <smirkly::auth/sql_queries.hpp>
#include <userver/storages/postgres/io/array_types.hpp>

namespace smirkly::auth::infrastructure::postgres {
using application::contracts::AuthContext;
using application::ports::DbTransaction;

void PostgresFactorRepository::Issue(DbTransaction& tx, const AuthContext& ctx,
                                     const std::string& verifier) {
  AsPgTx(tx, "issue proof")
      .Native()
      .Execute(sql::kFactorsIssue, ctx.user_id.Value(), ctx.session_id.Value(),
               verifier);
}

bool PostgresFactorRepository::Consume(DbTransaction& tx,
                                       const AuthContext& ctx,
                                       const std::string& verifier) {
  return !AsPgTx(tx, "consume proof")
              .Native()
              .Execute(sql::kFactorsConsume, ctx.user_id.Value(),
                       ctx.session_id.Value(), verifier)
              .IsEmpty();
}

void PostgresFactorRepository::ReplaceCodes(
    DbTransaction& tx, const domain::UserId& owner,
    const std::vector<std::string>& verifiers) {
  auto& native = AsPgTx(tx, "replace recovery codes").Native();
  native.Execute(sql::kFactorsDropCodes, owner.Value());
  native.Execute(sql::kFactorsSetCodes, owner.Value(), verifiers);
}
}  // namespace smirkly::auth::infrastructure::postgres
