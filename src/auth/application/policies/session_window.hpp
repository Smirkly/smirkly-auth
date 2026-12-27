#pragma once

#include <algorithm>
#include <chrono>

#include <auth/domain/entities/session.hpp>

namespace smirkly::auth::application::policies {

// Only a successful authentication starts a new overall timeout. A rotated
// credential may have a shorter lifetime, but never outlives that timeout.
struct SessionWindow final {
  using Clock = std::chrono::system_clock;
  static constexpr auto kOverallTimeout = std::chrono::days{30};

  Clock::time_point issued_at;
  Clock::time_point authenticated_at;
  Clock::time_point absolute_expires_at;
  Clock::time_point expires_at;

  [[nodiscard]] static SessionWindow AfterAuthentication(
      Clock::time_point now, std::chrono::seconds ttl) {
    return {now, now, now + kOverallTimeout,
            now + std::min<std::chrono::seconds>(ttl, kOverallTimeout)};
  }

  [[nodiscard]] static SessionWindow AfterRefresh(
      Clock::time_point now, std::chrono::seconds ttl,
      const domain::entities::Session& previous) {
    const auto expires =
        now + std::min<std::chrono::seconds>(ttl, kOverallTimeout);
    return {now, previous.authenticated_at, previous.absolute_expires_at,
            std::min(expires, previous.absolute_expires_at)};
  }

  [[nodiscard]] std::chrono::seconds MaxAge() const {
    return std::chrono::floor<std::chrono::seconds>(expires_at - issued_at);
  }
};

inline bool IsExpired(const domain::entities::Session& session,
                      std::chrono::system_clock::time_point now) {
  return now >= session.expires_at || now >= session.absolute_expires_at;
}

}  // namespace smirkly::auth::application::policies
