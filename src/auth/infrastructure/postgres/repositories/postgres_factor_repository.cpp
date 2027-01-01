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

namespace smirkly::auth::infrastructure::postgres {
std::optional<application::ports::ActiveTotp> PostgresFactorRepository::Current(
    Tx& tx, const UserId& id) {
  auto rows = AsPgTx(tx, "current factor")
                  .Native()
                  .Execute(sql::kFactorsCurrent, id.Value());
  if (rows.IsEmpty()) return std::nullopt;
  const auto row = rows.Front();
  return ActiveTotp{row["sealed_seed"].As<std::string>(),
                    row["last_step"].As<std::int64_t>()};
}

bool PostgresFactorRepository::Accept(Tx& tx, const UserId& id,
                                      std::int64_t step) {
  return !AsPgTx(tx, "accept factor")
              .Native()
              .Execute(sql::kFactorsAccept, id.Value(), step)
              .IsEmpty();
}

bool PostgresFactorRepository::Allowed(Tx& tx, const UserId& id) {
  return AsPgTx(tx, "check factor limit")
      .Native()
      .Execute(sql::kFactorsAllowed, id.Value())
      .AsSingleRow<bool>();
}

void PostgresFactorRepository::Reject(
    Tx& tx, const UserId& id, application::contracts::CredentialUse use) {
  AsPgTx(tx, "record factor attempt")
      .Native()
      .Execute(sql::kFactorsReject, id.Value(), EventType(use));
}

bool PostgresFactorRepository::Enroll(
    Tx& tx, const UserId& id, const std::string& verifier,
    const std::string& sealed, const std::optional<std::string>& session,
    const std::optional<std::string>& recovery) {
  return !AsPgTx(tx, "enroll factor")
              .Native()
              .Execute(sql::kFactorsEnroll, id.Value(), verifier, sealed,
                       session, recovery)
              .IsEmpty();
}

std::optional<domain::UserId> PostgresFactorRepository::RecoveryOwner(
    Tx& tx, const std::string& verifier) {
  auto rows = AsPgTx(tx, "lookup recovery owner")
                  .Native()
                  .Execute(sql::kFactorsOwner, verifier);
  if (rows.IsEmpty()) return std::nullopt;
  return UserId{rows.AsSingleRow<std::string>()};
}

std::optional<std::string> PostgresFactorRepository::Pending(
    Tx& tx, const UserId& id, const std::string& verifier,
    const std::optional<std::string>& session) {
  auto rows = AsPgTx(tx, "pending factor")
                  .Native()
                  .Execute(sql::kFactorsPending, id.Value(), verifier, session);
  if (rows.IsEmpty()) return std::nullopt;
  return rows.AsSingleRow<std::string>();
}

bool PostgresFactorRepository::Activate(Tx& tx, const UserId& id,
                                        const std::string& verifier,
                                        std::int64_t step, bool recovery) {
  auto& native = AsPgTx(tx, "activate factor").Native();
  if (native
          .Execute(sql::kFactorsActivate, id.Value(), verifier, step,
                   std::string{recovery ? "totp_recovered" : "totp_enabled"})
          .IsEmpty())
    return false;
  native.Execute(sql::kFactorsClear, id.Value());
  native.Execute(sql::kFactorsRevokeTrust, id.Value());
  return true;
}

bool PostgresFactorRepository::GrantTrust(Tx& tx, const AuthContext& ctx,
                                          const std::string& device_id,
                                          const std::string& verifier) {
  return !AsPgTx(tx, "grant trust")
              .Native()
              .Execute(sql::kFactorsGrantTrust, ctx.user_id.Value(), device_id,
                       ctx.session_id.Value(), verifier)
              .IsEmpty();
}

bool PostgresFactorRepository::Trusted(Tx& tx, const UserId& id,
                                       const std::string& device_id,
                                       const std::string& verifier) {
  return AsPgTx(tx, "check trust")
      .Native()
      .Execute(sql::kFactorsTrusted, id.Value(), device_id, verifier)
      .AsSingleRow<bool>();
}

bool PostgresFactorRepository::Disable(Tx& tx, const UserId& id) {
  auto& native = AsPgTx(tx, "disable factor").Native();
  if (native.Execute(sql::kFactorsDisable, id.Value()).IsEmpty()) return false;
  native.Execute(sql::kFactorsClear, id.Value());
  native.Execute(sql::kFactorsRevokeTrust, id.Value());
  native.Execute(sql::kFactorsDropCodes, id.Value());
  return true;
}
}  // namespace smirkly::auth::infrastructure::postgres
