#pragma once

#include <auth/application/ports/repositories/email_outbox_repository.hpp>

namespace smirkly::auth::infrastructure::postgres {
class PostgresEmailOutboxRepository final
    : public application::ports::EmailOutboxRepository {
 public:
  void Insert(application::ports::DbTransaction& tx,
              const application::ports::EnqueueEmail& job) override;

  std::vector<application::ports::EmailOutboxEntry> ClaimBatch(
      application::ports::DbTransaction& tx, std::size_t batch_size,
      std::chrono::system_clock::time_point now,
      std::chrono::seconds stuck_timeout, std::size_t max_attempts) override;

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
