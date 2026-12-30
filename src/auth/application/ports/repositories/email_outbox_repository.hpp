#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>

#include <auth/application/ports/uow/db_transaction.hpp>

namespace smirkly::auth::application::ports {
struct EnqueueEmail {
  std::string to_email;
  std::string template_name;
  std::unordered_map<std::string, std::string> payload;
  std::string correlation_id;
};

struct EmailOutboxEntry {
  std::string id;
  std::string lease_id;
  std::string to_email;
  std::string template_name;
  std::string payload_json;
  std::string correlation_id;
  std::int32_t attempts{0};
  std::string expires_utc;
  bool discarded{false};
  std::chrono::system_clock::time_point created_at{};
};

struct EmailOutboxClaim {
  bool delivery_enabled;
  std::chrono::seconds lease;
  std::size_t max_attempts;
  std::size_t max_code_attempts;
  std::size_t max_token_attempts;
};

enum class DeliveryDecision { kReady, kPaused, kDiscarded, kLeaseLost };

class EmailOutboxRepository {
 public:
  virtual ~EmailOutboxRepository() = default;

  virtual void Insert(DbTransaction& tx, const EnqueueEmail& msg) = 0;

  virtual std::chrono::seconds OldestReadyAge(DbTransaction& tx) = 0;

  virtual std::optional<EmailOutboxEntry> ClaimNext(
      DbTransaction& tx, const EmailOutboxClaim& options) = 0;

  [[nodiscard]] virtual DeliveryDecision BeginDelivery(
      DbTransaction& tx, const EmailOutboxEntry& job,
      const EmailOutboxClaim& options) = 0;

  [[nodiscard]] virtual bool MarkSent(DbTransaction& tx, std::string_view id,
                                      std::string_view lease_id,
                                      std::chrono::system_clock::time_point now,
                                      std::string_view last_error = {}) = 0;

  [[nodiscard]] virtual bool Reschedule(
      DbTransaction& tx, std::string_view id, std::string_view lease_id,
      std::chrono::system_clock::time_point next_at,
      std::string_view last_error) = 0;

  [[nodiscard]] virtual bool MarkDead(DbTransaction& tx, std::string_view id,
                                      std::string_view lease_id,
                                      std::chrono::system_clock::time_point now,
                                      std::string_view last_error) = 0;
};
}  // namespace smirkly::auth::application::ports
