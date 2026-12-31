#include <auth/infrastructure/postgres/repositories/postgres_account_repository.hpp>

#include <auth/application/errors/access_token_errors.hpp>
#include <auth/application/errors/sign_up_errors.hpp>
#include <auth/application/errors/verify_email_errors.hpp>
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

void PostgresAccountRepository::RequestEmail(Tx& tx, const Context& ctx,
                                             const std::string& id,
                                             const std::string& email,
                                             const std::string& hash,
                                             std::int32_t ttl) {
  if (AsPgTx(tx, "request email")
          .Native()
          .Execute(sql::kAccountRequestEmail, ctx.user_id.Value(),
                   ctx.session_id.Value(), id, email, hash, ttl)
          .IsEmpty())
    throw application::errors::EmailTaken("email taken");
}
std::string PostgresAccountRepository::PendingEmail(Tx& tx, const Context& ctx,
                                                    const std::string& id) {
  auto rows = AsPgTx(tx, "pending email")
                  .Native()
                  .Execute(sql::kAccountPendingEmail, ctx.user_id.Value(),
                           ctx.session_id.Value(), id);
  if (rows.IsEmpty())
    throw application::errors::CodeExpired("no pending request");
  return rows.AsSingleRow<std::string>();
}
std::string PostgresAccountRepository::AttemptEmail(Tx& tx, const Context& ctx,
                                                    const std::string& id,
                                                    std::int32_t limit) {
  auto rows = AsPgTx(tx, "check email")
                  .Native()
                  .Execute(sql::kAccountEmailAttempt, ctx.user_id.Value(),
                           ctx.session_id.Value(), id, limit);
  if (rows.IsEmpty())
    throw application::errors::CodeExpired("no pending request");
  return rows.AsSingleRow<std::string>();
}
void PostgresAccountRepository::ConfirmEmail(Tx& tx, const UserId& owner,
                                             const std::string& id) {
  auto& sql_tx = AsPgTx(tx, "confirm email").Native();
  // Snapshot the old verified mailbox before replacing it. The new alert must
  // be a separate statement so its trigger observes the new mailbox.
  sql_tx.Execute(sql::kAccountPreviousEmail, owner.Value());
  try {
    if (sql_tx.Execute(sql::kAccountConfirmEmail, owner.Value(), id).IsEmpty())
      throw application::errors::CodeExpired("no pending request");
  } catch (const pg::UniqueViolation& e) {
    if (e.GetConstraint() != "users_email_uniq") throw;
    throw application::errors::EmailTaken("email taken");
  }
  sql_tx.Execute(sql::kAccountEmailChanged, owner.Value());
}

void PostgresAccountRepository::CancelEmail(Tx& tx, const UserId& owner,
                                            const std::string& id) {
  if (AsPgTx(tx, "cancel email")
          .Native()
          .Execute(sql::kAccountCancelEmail, owner.Value(), id)
          .IsEmpty())
    throw application::errors::CodeExpired("no pending request");
}

std::optional<std::int64_t> PostgresAccountRepository::Suspend(
    Tx& tx, const UserId& owner, bool deletion) {
  const auto rows = AsPgTx(tx, "suspend")
                        .Native()
                        .Execute(sql::kAccountSuspend, owner.Value(), deletion);
  if (rows.IsEmpty())
    throw application::errors::AuthSessionRevoked("inactive account");
  return rows.AsSingleRow<std::optional<std::int64_t>>();
}

PostgresAccountRepository::Suspension PostgresAccountRepository::FindSuspended(
    Tx& tx, const std::string& username, bool deletion) {
  const auto rows = AsPgTx(tx, "lookup suspension")
                        .Native()
                        .Execute(sql::kAccountSuspended, username, deletion);
  if (rows.IsEmpty()) return {};
  const auto row = rows.Front();
  domain::entities::User owner;
  owner.id = row["id"].As<std::string>();
  owner.username = row["username"].As<std::string>();
  owner.password = row["password_hash"].As<std::string>();
  owner.email = row["email"].As<std::optional<std::string>>();
  owner.is_email_verified = row["is_email_verified"].As<bool>();
  return {std::move(owner), row["suspension_id"].As<std::string>()};
}
bool PostgresAccountRepository::LockSuspended(Tx& tx,
                                              const Suspension& snapshot) {
  return !AsPgTx(tx, "lock suspension")
              .Native()
              .Execute(sql::kAccountLockSuspended, snapshot.owner->id,
                       snapshot.id, snapshot.owner->password)
              .IsEmpty();
}
bool PostgresAccountRepository::Restore(Tx& tx, const Suspension& snapshot,
                                        bool deletion) {
  return !AsPgTx(tx, "restore account")
              .Native()
              .Execute(sql::kAccountRestore, snapshot.owner->id, snapshot.id,
                       deletion)
              .IsEmpty();
}
}  // namespace smirkly::auth::infrastructure::postgres
