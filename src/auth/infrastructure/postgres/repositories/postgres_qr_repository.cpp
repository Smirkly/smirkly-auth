#include <auth/infrastructure/postgres/mappers/device_mapper.hpp>
#include <auth/infrastructure/postgres/repositories/postgres_qr_repository.hpp>
#include <auth/infrastructure/postgres/transactions/pg_tx_cast.hpp>
#include <smirkly::auth/sql_queries.hpp>

namespace smirkly::auth::infrastructure::postgres {
bool PostgresQrRepository::Create(
    Tx& tx, const Id& id, const std::string& scan, const std::string& secret,
    const std::string& match,
    const application::ports::security::RequestBucket& bucket,
    const application::contracts::Installation& device) {
  auto& native = AsPgTx(tx, "create QR request").Native();
  native.Execute(sql::kQrBudget, bucket.current, bucket.next);
  return !native
              .Execute(sql::kQrCreate, id.Value(), scan, secret, match,
                       bucket.current, mappers::ToPg(device.type), device.name,
                       device.os_version, device.app_version, bucket.next)
              .IsEmpty();
}

std::optional<PostgresQrRepository::Request> PostgresQrRepository::Lock(
    Tx& tx, const Id& id, const application::ports::QrAccess& access) {
  std::optional<std::string> owner, session;
  if (access.approver) {
    owner = access.approver->user_id.Value();
    session = access.approver->session_id.Value();
  }
  const auto rows =
      AsPgTx(tx, "lock QR request")
          .Native()
          .Execute(sql::kQrLock, id.Value(), access.secret_verifier,
                   access.scan_verifier, owner, session);
  if (rows.IsEmpty()) return std::nullopt;
  const auto row = rows.Front();
  auto state = application::ports::ParseQrState(row["state"].As<std::string>());
  if (row["expired"].As<bool>() && Pending(state))
    state = application::ports::QrState::kExpired;
  std::optional<application::contracts::AuthContext> approver;
  if (auto owner = row["user_id"].As<std::optional<std::string>>())
    approver = application::contracts::AuthContext{
        domain::UserId{*owner},
        domain::SessionId{row["session_id"].As<std::string>()}};
  return Request{
      state,
      row["match_code"].As<std::string>(),
      {mappers::DeviceTypeFromPg(row["client_type"].As<std::string>()),
       row["device_name"].As<std::string>(),
       row["os_version"].As<std::string>(),
       row["app_version"].As<std::string>(), std::nullopt},
      approver};
}

bool PostgresQrRepository::Transition(
    Tx& tx, const Id& id, application::ports::QrState state,
    const std::optional<application::contracts::AuthContext>& ctx) {
  std::optional<std::string> owner, session;
  if (ctx) {
    owner = ctx->user_id.Value();
    session = ctx->session_id.Value();
  }
  return !AsPgTx(tx, "advance QR request")
              .Native()
              .Execute(sql::kQrTransition, id.Value(), QrStateName(state),
                       owner, session)
              .IsEmpty();
}
}  // namespace smirkly::auth::infrastructure::postgres
