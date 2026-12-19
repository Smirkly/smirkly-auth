#pragma once

#include <auth/services/ports/repositories/email_outbox_repository.hpp>

namespace smirkly::auth::infra::db::pg {
class PostgresEmailOutboxRepository final
    : public services::ports::EmailOutboxRepository {
 public:
  void Insert(services::ports::DbTransaction& tx,
              const services::ports::EnqueueEmail& job) override;

  std::vector<services::ports::EmailOutboxEntry> ClaimBatch(
      services::ports::DbTransaction& tx, std::size_t batch_size,
      std::chrono::system_clock::time_point now,
      std::chrono::seconds stuck_timeout, std::size_t max_attempts) override;

  [[nodiscard]] bool MarkSent(services::ports::DbTransaction& tx,
                              std::string_view id, std::string_view lease_id,
                              std::chrono::system_clock::time_point now,
                              std::string_view last_error = {}) override;

  [[nodiscard]] bool Reschedule(services::ports::DbTransaction& tx,
                                std::string_view id, std::string_view lease_id,
                                std::chrono::system_clock::time_point next_at,
                                std::string_view last_error) override;

  [[nodiscard]] bool MarkDead(services::ports::DbTransaction& tx,
                              std::string_view id, std::string_view lease_id,
                              std::chrono::system_clock::time_point now,
                              std::string_view last_error) override;
};
}  // namespace smirkly::auth::infra::db::pg
