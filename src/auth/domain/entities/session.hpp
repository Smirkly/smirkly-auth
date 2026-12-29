#pragma once

#include <chrono>
#include <optional>
#include <string>

#include <auth/domain/types/identifiers.hpp>

namespace smirkly::auth::domain::entities {
struct SessionSummary final {
  SessionId id;
  std::optional<std::string> device_id;
  std::optional<std::string> ip;
  std::optional<std::string> user_agent;
  std::chrono::system_clock::time_point created_at;
  std::optional<std::chrono::system_clock::time_point> last_used_at;
  std::chrono::system_clock::time_point expires_at;
  std::chrono::system_clock::time_point absolute_expires_at;
};
struct Session {
  SessionId id;
  UserId user_id;
  std::optional<std::string> device_id;
  std::string refresh_token_hash;
  std::optional<std::string> ip;
  std::optional<std::string> user_agent;
  std::chrono::system_clock::time_point created_at;
  std::optional<std::chrono::system_clock::time_point> last_used_at;
  std::chrono::system_clock::time_point expires_at;
  std::chrono::system_clock::time_point authenticated_at{};
  std::chrono::system_clock::time_point absolute_expires_at{};
  std::optional<std::chrono::system_clock::time_point> revoked_at;
  TokenFamilyId token_family_id;
  std::optional<SessionId> replaced_by_session_id;
  bool is_active = false;
};
}  // namespace smirkly::auth::domain::entities
