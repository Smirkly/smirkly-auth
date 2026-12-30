#include <auth/infrastructure/postgres/repositories/postgres_passkey_repository.hpp>
#include <auth/infrastructure/postgres/transactions/pg_tx_cast.hpp>
#include <smirkly::auth/sql_queries.hpp>

namespace smirkly::auth::infrastructure::postgres {
using application::ports::PasskeySummary;
bool PostgresPasskeyRepository::Issue(Tx& tx, const Scope& scope,
                                      const std::string& verifier,
                                      const std::string& bucket) {
  std::optional<std::string> owner, session;
  if (scope.context) {
    owner = scope.context->user_id.Value();
    session = scope.context->session_id.Value();
  }
  return !AsPgTx(tx, "issue passkey challenge")
              .Native()
              .Execute(sql::kPasskeysIssue, verifier, scope.purpose, owner,
                       session, scope.action, scope.target, bucket)
              .IsEmpty();
}
std::vector<PasskeySummary> PostgresPasskeyRepository::List(
    Tx& tx, const UserId& owner) {
  const auto rows = AsPgTx(tx, "list passkeys")
                        .Native()
                        .Execute(sql::kPasskeysList, owner.Value());
  std::vector<PasskeySummary> result;
  for (const auto& row : rows)
    result.push_back(
        {row["credential_id"].As<std::string>(), row["name"].As<std::string>(),
         row["backup_eligible"].As<bool>(), row["backed_up"].As<bool>(),
         row["last_used"].As<std::optional<std::int64_t>>()});
  return result;
}
}  // namespace smirkly::auth::infrastructure::postgres
