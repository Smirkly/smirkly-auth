#pragma once

#include <chrono>
#include <cstddef>
#include <optional>
#include <string>

namespace smirkly::auth::application::ports {

enum class EmailAttempt { kDelivery, kConfirmation };

struct EmailAttemptRequest final {
  EmailAttempt purpose;
  std::string email;
  std::optional<std::string> user_id;
  std::optional<std::string> ip;
  std::optional<std::string> user_agent;
  std::chrono::system_clock::time_point now;
  std::chrono::system_clock::time_point since;
  std::size_t max_attempts_per_email;
  std::size_t max_attempts_per_user;
  std::size_t max_attempts_per_ip;
};

}  // namespace smirkly::auth::application::ports
