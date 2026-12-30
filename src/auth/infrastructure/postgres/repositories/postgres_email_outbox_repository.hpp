#pragma once

#include <auth/application/ports/repositories/email_outbox_repository.hpp>

namespace smirkly::auth::infrastructure::postgres {
class PostgresEmailOutboxRepository final
    : public application::ports::EmailOutboxRepository {
 public:
  void Insert(application::ports::DbTransaction& tx,
              const application::ports::EnqueueEmail& job) override;

  std::chrono::seconds OldestReadyAge(
      application::ports::DbTransaction& tx) override;

  std::optional<application::ports::EmailOutboxEntry> ClaimNext(
      application::ports::DbTransaction& tx,
      const application::ports::EmailOutboxClaim& options) override;

  [[nodiscard]] application::ports::DeliveryDecision BeginDelivery(
      application::ports::DbTransaction& tx,
      const application::ports::EmailOutboxEntry& job,
      const application::ports::EmailOutboxClaim& options) override;

  [[nodiscard]] bool MarkSent(application::ports::DbTransaction& tx,
                              std::string_view id, std::string_view lease_id,
                              std::chrono::system_clock::time_point now,
                              std::string_view last_error = {}) override;

  [[nodiscard]] bool Reschedule(application::ports::DbTransaction& tx,
                                std::string_view id, std::string_view lease_id,
                                std::chrono::system_clock::time_point next_at,
                                std::string_view last_error) override;

  [[nodiscard]] bool MarkDead(application::ports::DbTransaction& tx,
                              std::string_view id, std::string_view lease_id,
                              std::chrono::system_clock::time_point now,
                              std::string_view last_error) override;
};
}  // namespace smirkly::auth::infrastructure::postgres
