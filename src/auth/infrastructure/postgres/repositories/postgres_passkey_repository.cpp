#include <auth/infrastructure/postgres/repositories/postgres_passkey_repository.hpp>
#include <auth/infrastructure/postgres/transactions/pg_tx_cast.hpp>
#include <smirkly::auth/sql_queries.hpp>

namespace smirkly::auth::infrastructure::postgres {
using application::ports::PasskeySummary;
bool PostgresPasskeyRepository::Issue(
    Tx& tx, const Scope& scope, const std::string& verifier,
    const application::ports::security::RequestBucket& bucket) {
  std::optional<std::string> owner, session;
  if (scope.context) {
    owner = scope.context->user_id.Value();
    session = scope.context->session_id.Value();
  }
  auto& native = AsPgTx(tx, "issue passkey challenge").Native();
  // Authenticated requests already serialize under the owner lock.
  if (!scope.context)
    native.Execute(sql::kPasskeysLockBucket, bucket.current, bucket.next);
  return !native
              .Execute(sql::kPasskeysIssue, verifier, scope.purpose, owner,
                       session, scope.action, scope.target, bucket.current,
                       bucket.next)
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

std::optional<application::ports::PasskeyScope>
PostgresPasskeyRepository::Consume(
    Tx& tx, const std::string& verifier, const std::string& purpose,
    const std::optional<application::contracts::AuthContext>& ctx,
    const std::optional<std::string>& credential_id) {
  std::optional<std::string> owner, session;
  if (ctx) {
    owner = ctx->user_id.Value();
    session = ctx->session_id.Value();
  }
  const auto rows = AsPgTx(tx, "consume passkey challenge")
                        .Native()
                        .Execute(sql::kPasskeysConsume, verifier, purpose,
                                 owner, session, credential_id);
  if (rows.IsEmpty()) return std::nullopt;
  const auto row = rows.Front();
  return Scope{purpose, ctx, row["action"].As<std::string>(),
               row["target"].As<std::string>()};
}
bool PostgresPasskeyRepository::Add(Tx& tx, const UserId& user,
                                    const std::string& id,
                                    const std::string& name, const Key& key) {
  return !AsPgTx(tx, "register passkey")
              .Native()
              .Execute(sql::kPasskeysAdd, user.Value(), id, name,
                       key.public_key, key.backup_eligible, key.backed_up,
                       key.sign_count)
              .IsEmpty();
}

std::optional<PostgresPasskeyRepository::Credential>
PostgresPasskeyRepository::Find(Tx& tx, const std::string& id) {
  const auto rows =
      AsPgTx(tx, "find passkey").Native().Execute(sql::kPasskeysFind, id);
  if (rows.IsEmpty()) return std::nullopt;
  const auto row = rows.Front();
  return Credential{
      UserId{row["user_id"].As<std::string>()},
      Key{row["public_key"].As<std::string>(),
          row["backup_eligible"].As<bool>(), row["backed_up"].As<bool>(),
          row["sign_count"].As<std::int64_t>()}};
}
bool PostgresPasskeyRepository::Use(Tx& tx, const UserId& user,
                                    const std::string& id, const Key& key) {
  return !AsPgTx(tx, "record passkey use")
              .Native()
              .Execute(sql::kPasskeysUse, user.Value(), id, key.public_key,
                       key.sign_count, key.backed_up, key.backup_eligible)
              .IsEmpty();
}

bool PostgresPasskeyRepository::Remove(Tx& tx, const UserId& owner,
                                       const std::string& id) {
  return !AsPgTx(tx, "remove passkey")
              .Native()
              .Execute(sql::kPasskeysRemove, owner.Value(), id)
              .IsEmpty();
}
}  // namespace smirkly::auth::infrastructure::postgres
