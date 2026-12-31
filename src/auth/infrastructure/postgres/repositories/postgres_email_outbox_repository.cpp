#include <auth/infrastructure/postgres/repositories/postgres_email_outbox_repository.hpp>

#include <userver/logging/log.hpp>
#include <utility>

#include <userver/formats/json/serialize.hpp>
#include <userver/formats/json/value_builder.hpp>
#include <userver/storages/postgres/io/chrono.hpp>

#include <auth/infrastructure/postgres/transactions/pg_tx_cast.hpp>
#include <smirkly::auth/sql_queries.hpp>

namespace smirkly::auth::infrastructure::postgres {
void PostgresEmailOutboxRepository::Insert(
    application::ports::DbTransaction& tx,
    const application::ports::EnqueueEmail& job) {
  auto& pg_tx = AsPgTx(tx, "PostgresEmailOutboxRepository::Insert");

  USERVER_NAMESPACE::formats::json::ValueBuilder payload;
  for (const auto& [key, value] : job.payload) {
    payload[key] = value;
  }

  const auto staged = pg_tx.Native().Execute(
      sql::kEmailOutboxInsert, job.to_email, job.template_name,
      USERVER_NAMESPACE::formats::json::ToString(payload.ExtractValue()),
      job.correlation_id);
  // Only the random database job ID crosses into worker logs. The caller
  // may still roll the transaction back.
  LOG_INFO() << "mail staged job_id=" << staged.AsSingleRow<std::string>();
}

std::chrono::seconds PostgresEmailOutboxRepository::OldestReadyAge(
    application::ports::DbTransaction& tx) {
  auto& pg_tx = AsPgTx(tx, "PostgresEmailOutboxRepository::OldestReadyAge");
  return std::chrono::seconds{pg_tx.Native()
                                  .Execute(sql::kEmailOutboxOldestReady)
                                  .AsSingleRow<std::int64_t>()};
}

std::optional<application::ports::EmailOutboxEntry>
PostgresEmailOutboxRepository::ClaimNext(
    application::ports::DbTransaction& tx,
    const application::ports::EmailOutboxClaim& options) {
  auto& pg_tx = AsPgTx(tx, "PostgresEmailOutboxRepository::ClaimNext");
  const auto res = pg_tx.Native().Execute(
      sql::kEmailOutboxClaimNext, options.delivery_enabled,
      static_cast<std::int32_t>(options.lease.count()),
      static_cast<std::int32_t>(options.max_attempts),
      static_cast<std::int32_t>(options.max_code_attempts),
      static_cast<std::int32_t>(options.max_token_attempts));
  if (res.IsEmpty()) return std::nullopt;

  const auto row = res[0];
  application::ports::EmailOutboxEntry entry;
  entry.id = row["id"].As<std::string>();
  entry.discarded = row["status"].As<std::string>() == "dead";
  if (entry.discarded) return entry;
  entry.expires_utc = row["expires_utc"].As<std::string>();
  entry.created_at = row["created_at"]
                         .As<userver::storages::postgres::TimePointTz>()
                         .GetUnderlying();
  entry.lease_id = row["lease_id"].As<std::string>();
  entry.to_email = row["to_email"].As<std::string>();
  entry.correlation_id = row["correlation_id"].As<std::string>();
  entry.template_name = row["template"].As<std::string>();
  entry.attempts = row["attempts"].As<std::int32_t>();
  entry.payload_json = USERVER_NAMESPACE::formats::json::ToString(
      row["payload"].As<USERVER_NAMESPACE::formats::json::Value>());
  return entry;
}

application::ports::DeliveryDecision
PostgresEmailOutboxRepository::BeginDelivery(
    application::ports::DbTransaction& tx,
    const application::ports::EmailOutboxEntry& job,
    const application::ports::EmailOutboxClaim& options) {
  using application::ports::DeliveryDecision;
  auto& pg_tx = AsPgTx(tx, "PostgresEmailOutboxRepository::BeginDelivery");
  const auto res = pg_tx.Native().Execute(
      sql::kEmailOutboxBeginDelivery, job.id, job.lease_id,
      options.delivery_enabled,
      static_cast<std::int32_t>(options.lease.count()),
      static_cast<std::int32_t>(options.max_attempts),
      static_cast<std::int32_t>(options.max_code_attempts),
      static_cast<std::int32_t>(options.max_token_attempts));
  if (res.IsEmpty()) return DeliveryDecision::kLeaseLost;
  const auto status = res[0]["status"].As<std::string>();
  if (status == "processing") return DeliveryDecision::kReady;
  if (status == "pending") return DeliveryDecision::kPaused;
  return DeliveryDecision::kDiscarded;
}

bool PostgresEmailOutboxRepository::MarkSent(
    application::ports::DbTransaction& tx, std::string_view id,
    std::string_view lease_id, std::chrono::system_clock::time_point now,
    std::string_view last_error) {
  auto& pg_tx = AsPgTx(tx, "PostgresEmailOutboxRepository::MarkSent");

  const USERVER_NAMESPACE::storages::postgres::TimePointTz now_tz{now};

  const auto res = pg_tx.Native().Execute(sql::kEmailOutboxMarkSent, id,
                                          lease_id, last_error, now_tz);

  return !res.IsEmpty();
}

bool PostgresEmailOutboxRepository::Reschedule(
    application::ports::DbTransaction& tx, std::string_view id,
    std::string_view lease_id, std::chrono::system_clock::time_point next_at,
    std::string_view last_error) {
  auto& pg_tx = AsPgTx(tx, "PostgresEmailOutboxRepository::Reschedule");

  const USERVER_NAMESPACE::storages::postgres::TimePointTz next_at_tz{next_at};
  const USERVER_NAMESPACE::storages::postgres::TimePointTz update_at_tz{
      std::chrono::system_clock::now()};

  const auto res =
      pg_tx.Native().Execute(sql::kEmailOutboxReschedule, id, lease_id,
                             next_at_tz, last_error, update_at_tz);

  return !res.IsEmpty();
}

bool PostgresEmailOutboxRepository::MarkDead(
    application::ports::DbTransaction& tx, std::string_view id,
    std::string_view lease_id, std::chrono::system_clock::time_point now,
    std::string_view last_error) {
  auto& pg_tx = AsPgTx(tx, "PostgresEmailOutboxRepository::MarkDead");

  const USERVER_NAMESPACE::storages::postgres::TimePointTz now_tz{now};

  const auto res = pg_tx.Native().Execute(sql::kEmailOutboxMarkDead, id,
                                          lease_id, last_error, now_tz);

  return !res.IsEmpty();
}
}  // namespace smirkly::auth::infrastructure::postgres
