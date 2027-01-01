#pragma once

#include <algorithm>

#include <auth/application/services/authentication_service.hpp>
#include <auth/application/services/identity_service.hpp>
#include <auth/application/services/session_service.hpp>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <map>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

namespace smirkly::auth::tests {
namespace auth = smirkly::auth;
namespace contracts = auth::application::contracts;
namespace domain = auth::domain::entities;
using auth::domain::SessionId;
using auth::domain::TokenFamilyId;
using auth::domain::UserId;
namespace errors = auth::application::errors;
namespace policies = auth::application::policies;
namespace ports = auth::application::ports;

class FakeTransaction final : public ports::DbTransaction {
 public:
  void Commit() override { committed = true; }

  bool committed{false};
};

class FakeTransactionManager final : public ports::TransactionManager {
 public:
  std::unique_ptr<ports::DbTransaction> Begin(std::string_view) override {
    ++begin_count;
    return std::make_unique<FakeTransaction>();
  }

  int begin_count{0};
};

class FakePasswordHasher final : public ports::PasswordHasher {
 public:
  [[nodiscard]] std::string Hash(std::string_view password) const override {
    ++hash_count;
    return "hash:" + std::string{password};
  }

  [[nodiscard]] bool Verify(std::string_view password,
                            std::string_view hash) const override {
    ++verify_count;
    return hash == "hash:" + std::string{password};
  }

  mutable std::size_t hash_count{0};
  mutable std::size_t verify_count{0};
};

class FakeVerificationCodeHasher final
    : public ports::security::VerificationCodeHasher {
 public:
  [[nodiscard]] std::string Hash(std::string_view user_id,
                                 std::string_view code) const override {
    ++hash_count;
    last_user_id = user_id;
    last_code = code;
    return MakeHash(user_id, code);
  }

  [[nodiscard]] bool Verify(std::string_view user_id, std::string_view code,
                            std::string_view hash) const override {
    ++verify_count;
    last_user_id = user_id;
    last_code = code;
    last_hash = hash;
    return hash == MakeHash(user_id, code);
  }

  mutable std::size_t hash_count{0};
  mutable std::size_t verify_count{0};
  mutable std::string last_user_id;
  mutable std::string last_code;
  mutable std::string last_hash;

 private:
  [[nodiscard]] static std::string MakeHash(std::string_view user_id,
                                            std::string_view code) {
    return "verification-code-hash:" + std::string{user_id} + ":" +
           std::string{code};
  }
};

class FakeTokenHasher final : public ports::security::TokenHasher {
 public:
  [[nodiscard]] std::string Hash(std::string_view token) const override {
    ++hash_count;
    return "token-hash:" + std::string{token};
  }

  [[nodiscard]] bool Verify(std::string_view token,
                            std::string_view hash) const override {
    ++verify_count;
    return hash == "token-hash:" + std::string{token};
  }

  mutable std::size_t hash_count{0};
  mutable std::size_t verify_count{0};
};

class FakeJwtTokenProvider final : public ports::security::JwtTokenProvider {
 public:
  [[nodiscard]] ports::security::IssuedAccessToken GenerateAccessToken(
      const UserId&, const SessionId& session_id,
      std::chrono::system_clock::time_point,
      std::chrono::seconds max_age) const override {
    return {"access:" + session_id.Value(),
            std::min(max_age, std::chrono::seconds{900})};
  }

  [[nodiscard]] ports::security::AccessTokenClaims ParseAccessToken(
      std::string_view access_token) const override {
    return access_claims.at(std::string{access_token});
  }

  std::unordered_map<std::string, ports::security::AccessTokenClaims>
      access_claims;
};

class FakeTokenGenerator final : public ports::security::TokenGenerator {
 public:
  [[nodiscard]] std::string Generate() override {
    return "opaque-" + std::to_string(++count);
  }

  std::size_t count{0};
};

class FakeIdGenerator final : public ports::support::IdGenerator {
 public:
  [[nodiscard]] std::string Generate() override {
    if (ids.empty()) {
      throw std::logic_error("no fake ids left");
    }

    auto id = ids.front();
    ids.pop_front();
    return id;
  }

  std::deque<std::string> ids;
};

inline domain::Session MakeSession(std::string id, std::string user_id,
                                   std::string token_family_id,
                                   std::string refresh_token_hash,
                                   bool revoked = false) {
  const auto now = std::chrono::system_clock::now();

  return domain::Session{
      .id = SessionId{std::move(id)},
      .user_id = UserId{std::move(user_id)},
      .device_id = "device-id",
      .refresh_token_hash = std::move(refresh_token_hash),
      .ip = "127.0.0.1",
      .user_agent = "unit-test",
      .created_at = now,
      .last_used_at = now,
      .expires_at = now + std::chrono::hours{24},
      .authenticated_at = now,
      .absolute_expires_at = now + std::chrono::days{30},
      .revoked_at = revoked ? std::make_optional(now) : std::nullopt,
      .token_family_id = TokenFamilyId{std::move(token_family_id)},
      .replaced_by_session_id = std::nullopt,
      .is_active = !revoked,
  };
}

inline domain::User MakeUser(std::string id, std::string password_hash) {
  const auto now = std::chrono::system_clock::now();

  domain::User user;
  user.id = std::move(id);
  user.username = "unit_user";
  user.password = std::move(password_hash);
  user.email = "unit@example.com";
  user.is_email_verified = true;
  user.created_at = now;
  user.password_updated_at = now;
  return user;
}

inline ports::EmailVerification MakeEmailVerification(
    std::string id, std::string user_id, std::string code_hash,
    std::int32_t attempts = 0) {
  ports::EmailVerification verification;
  verification.id = std::move(id);
  verification.user_id = std::move(user_id);
  verification.code_hash = std::move(code_hash);
  verification.expires_at =
      std::chrono::system_clock::now() + std::chrono::minutes{15};
  verification.attempts = attempts;
  return verification;
}

class FakeSessionRepository final : public ports::SessionRepository {
 public:
  domain::Session Insert(ports::DbTransaction&,
                         const ports::NewSessionData& data) override {
    const auto now = std::chrono::system_clock::now();
    domain::Session session{
        .id = data.id,
        .user_id = data.user_id,
        .device_id = data.device_id,
        .refresh_token_hash = data.refresh_token_hash,
        .ip = data.ip,
        .user_agent = data.user_agent,
        .created_at = now,
        .last_used_at = now,
        .expires_at = data.expires_at,
        .authenticated_at = data.authenticated_at,
        .absolute_expires_at = data.absolute_expires_at,
        .revoked_at = std::nullopt,
        .token_family_id = data.token_family_id,
        .replaced_by_session_id = data.replaced_by_session_id,
        .is_active = true,
    };

    sessions.insert_or_assign(session.id.Value(), session);
    return session;
  }

  std::optional<domain::Session> FindById(
      const SessionId& session_id,
      ports::ReadConsistency consistency) override {
    last_find_by_id_consistency = consistency;
    const auto& source = SessionsFor(consistency);
    const auto it = source.find(session_id.Value());
    if (it == source.end()) {
      return std::nullopt;
    }
    return it->second;
  }

  bool HasActiveFamily(const UserId& user_id, const SessionId& id) override {
    auto session = FindById(id, ports::ReadConsistency::kStrong);
    if (!session || session->user_id != user_id) return false;
    const auto now = std::chrono::system_clock::now();
    return std::any_of(
        sessions.begin(), sessions.end(), [&](const auto& entry) {
          const auto& candidate = entry.second;
          return candidate.user_id == user_id &&
                 candidate.token_family_id == session->token_family_id &&
                 !candidate.revoked_at && candidate.expires_at > now &&
                 candidate.absolute_expires_at > now;
        });
  }

  std::optional<domain::Session> LockById(ports::DbTransaction&,
                                          const UserId& user_id,
                                          const SessionId& id) override {
    auto session = FindById(id, ports::ReadConsistency::kStrong);
    if (!session || session->user_id != user_id) return std::nullopt;
    return session;
  }

  std::optional<domain::Session> LockByRefreshTokenHash(
      ports::DbTransaction&, const std::string& refresh_token_hash) override {
    for (const auto& [_, session] : sessions) {
      if (session.refresh_token_hash == refresh_token_hash) {
        return session;
      }
    }
    return std::nullopt;
  }

  std::vector<domain::SessionSummary> ListActiveByUserId(
      const UserId& user_id, ports::ReadConsistency consistency) override {
    last_list_consistency = consistency;
    const auto& source = SessionsFor(consistency);
    std::vector<domain::SessionSummary> result;
    for (const auto& [_, session] : source) {
      if (session.user_id == user_id && !session.revoked_at) {
        result.push_back({session.id, session.device_id, session.ip,
                          session.user_agent, session.created_at,
                          session.last_used_at, session.expires_at,
                          session.absolute_expires_at});
      }
    }
    return result;
  }

  void RevokeAllByUserId(ports::DbTransaction&,
                         const UserId& user_id) override {
    for (auto& [_, session] : sessions) {
      if (session.user_id == user_id && !session.revoked_at) {
        session.revoked_at = std::chrono::system_clock::now();
        session.is_active = false;
      }
    }
  }

  void RevokeOtherFamilies(ports::DbTransaction&, const UserId& user_id,
                           const auth::domain::TokenFamilyId& keep) override {
    for (auto& [_, session] : sessions) {
      if (session.user_id == user_id && session.token_family_id != keep &&
          !session.revoked_at) {
        session.revoked_at = std::chrono::system_clock::now();
        session.is_active = false;
      }
    }
  }

  bool RevokeAndReplace(ports::DbTransaction&, const SessionId& session_id,
                        const SessionId& replacement_session_id) override {
    auto& session = sessions.at(session_id.Value());
    if (session.revoked_at) {
      return false;
    }

    session.revoked_at = std::chrono::system_clock::now();
    session.replaced_by_session_id = replacement_session_id;
    session.is_active = false;
    return true;
  }

  void RevokeByTokenFamily(ports::DbTransaction&, const UserId& user_id,
                           const TokenFamilyId& token_family_id) override {
    for (auto& [_, session] : sessions) {
      if (session.user_id == user_id &&
          session.token_family_id == token_family_id && !session.revoked_at) {
        session.revoked_at = std::chrono::system_clock::now();
        session.is_active = false;
      }
    }
  }

  bool UpdateLastUsed(
      ports::DbTransaction&, const SessionId& session_id,
      std::chrono::system_clock::time_point last_used_at) override {
    ++update_last_used_count;
    sessions.at(session_id.Value()).last_used_at = last_used_at;
    return true;
  }

  std::map<std::string, domain::Session> sessions;
  std::map<std::string, domain::Session> replica_sessions;
  std::size_t update_last_used_count{0};
  ports::ReadConsistency last_find_by_id_consistency{
      ports::ReadConsistency::kEventual};
  ports::ReadConsistency last_list_consistency{
      ports::ReadConsistency::kEventual};

 private:
  [[nodiscard]] const std::map<std::string, domain::Session>& SessionsFor(
      ports::ReadConsistency consistency) const {
    if (consistency == ports::ReadConsistency::kEventual &&
        !replica_sessions.empty()) {
      return replica_sessions;
    }
    return sessions;
  }
};

class FakeUserRepository final : public ports::UserRepository {
 public:
  [[nodiscard]] bool ExistsByUsername(std::string_view) override {
    return false;
  }
  [[nodiscard]] bool ExistsByEmail(std::string_view) override { return false; }
  [[nodiscard]] bool ExistsByPhone(std::string_view) override { return false; }
  [[nodiscard]] std::optional<domain::User> FindById(
      std::string_view id, ports::ReadConsistency consistency) override {
    last_find_consistency = consistency;
    const auto& source = UsersFor(consistency);
    const auto it = source.find(std::string{id});
    if (it != source.end()) {
      return it->second;
    }
    return std::nullopt;
  }
  std::optional<domain::User> locked_user_override;

  [[nodiscard]] std::optional<domain::User> LockById(
      ports::DbTransaction&, std::string_view id) override {
    if (locked_user_override) return locked_user_override;
    return FindById(id, ports::ReadConsistency::kStrong);
  }

  [[nodiscard]] std::optional<domain::User> FindByUsername(
      std::string_view username, ports::ReadConsistency consistency) override {
    last_find_consistency = consistency;
    for (const auto& [_, user] : UsersFor(consistency)) {
      if (user.username == username) {
        return user;
      }
    }
    return std::nullopt;
  }
  [[nodiscard]] std::optional<domain::User> FindByEmail(
      std::string_view email, ports::ReadConsistency consistency) override {
    last_find_consistency = consistency;
    for (const auto& [_, user] : UsersFor(consistency)) {
      if (user.email == email) {
        return user;
      }
    }
    return std::nullopt;
  }
  [[nodiscard]] std::optional<domain::User> FindByPhone(
      std::string_view phone, ports::ReadConsistency consistency) override {
    last_find_consistency = consistency;
    for (const auto& [_, user] : UsersFor(consistency)) {
      if (user.phone == phone) {
        return user;
      }
    }
    return std::nullopt;
  }
  [[nodiscard]] domain::User Insert(ports::DbTransaction&,
                                    const ports::NewUserData& data) override {
    const auto now = std::chrono::system_clock::now();
    domain::User user{
        .id = next_insert_id,
        .username = data.username,
        .password = data.password_hash,
        .phone = data.phone,
        .email = data.email,
        .is_email_verified = false,
        .is_phone_verified = false,
        .created_at = now,
        .password_updated_at = now,
        .deleted_at = std::nullopt,
    };
    users[user.id] = user;
    return user;
  }
  void SetEmailVerified(ports::DbTransaction&, std::string_view,
                        bool) override {}
  void SetPhoneVerified(ports::DbTransaction&, std::string_view,
                        bool) override {}
  void SoftDelete(ports::DbTransaction&, std::string_view) override {}
  void UpdatePasswordHash(ports::DbTransaction&, std::string_view user_id,
                          std::string_view new_password_hash) override {
    users.at(std::string{user_id}).password = std::string{new_password_hash};
  }

  std::map<std::string, domain::User> users;
  std::map<std::string, domain::User> replica_users;
  std::string next_insert_id{"inserted-user-id"};
  ports::ReadConsistency last_find_consistency{
      ports::ReadConsistency::kEventual};

 private:
  [[nodiscard]] const std::map<std::string, domain::User>& UsersFor(
      ports::ReadConsistency consistency) const {
    if (consistency == ports::ReadConsistency::kEventual &&
        !replica_users.empty()) {
      return replica_users;
    }
    return users;
  }
};

class UnusedEmailOutboxRepository final : public ports::EmailOutboxRepository {
 public:
  void Insert(ports::DbTransaction&, const ports::EnqueueEmail& job) override {
    ++insert_count;
    last_job = job;
  }
  std::chrono::seconds OldestReadyAge(ports::DbTransaction&) override {
    return std::chrono::seconds::zero();
  }
  std::optional<ports::EmailOutboxEntry> ClaimNext(
      ports::DbTransaction&, const ports::EmailOutboxClaim&) override {
    return {};
  }
  ports::DeliveryDecision BeginDelivery(
      ports::DbTransaction&, const ports::EmailOutboxEntry&,
      const ports::EmailOutboxClaim&) override {
    throw std::logic_error("fake outbox never claims messages");
  }
  bool MarkSent(ports::DbTransaction&, std::string_view, std::string_view,
                std::chrono::system_clock::time_point,
                std::string_view) override {
    return true;
  }
  bool Reschedule(ports::DbTransaction&, std::string_view, std::string_view,
                  std::chrono::system_clock::time_point,
                  std::string_view) override {
    return true;
  }
  bool MarkDead(ports::DbTransaction&, std::string_view, std::string_view,
                std::chrono::system_clock::time_point,
                std::string_view) override {
    return true;
  }

  std::size_t insert_count{0};
  std::optional<ports::EnqueueEmail> last_job;
};

class FakeEmailVerificationRepository final
    : public ports::EmailVerificationRepository {
 public:
  ports::EmailVerification Insert(
      ports::DbTransaction&,
      const ports::NewEmailVerificationData& data) override {
    ++insert_count;
    last_insert = data;
    active = ports::EmailVerification{
        .id = next_insert_id,
        .user_id = data.user_id,
        .code_hash = data.code_hash,
        .expires_at = data.expires_at,
        .used_at = std::nullopt,
        .attempts = 0,
    };
    return *active;
  }
  std::optional<ports::EmailVerification> FindActiveByUserId(
      std::string_view user_id, std::chrono::system_clock::time_point,
      std::size_t max_attempts) override {
    last_find_max_attempts = max_attempts;
    if (!active || active->user_id != user_id ||
        active->attempts >= static_cast<std::int32_t>(max_attempts) ||
        active->used_at.has_value()) {
      return std::nullopt;
    }
    return active;
  }
  bool MarkUsed(ports::DbTransaction&, std::string_view verification_id,
                std::chrono::system_clock::time_point used_at,
                std::size_t max_attempts) override {
    ++mark_used_count;
    if (!active || active->id != verification_id || active->used_at ||
        active->expires_at <= used_at ||
        active->attempts >= static_cast<std::int32_t>(max_attempts)) {
      return false;
    }
    active->used_at = used_at;
    return true;
  }
  void MarkActiveUsedByUserId(
      ports::DbTransaction&, std::string_view user_id,
      std::chrono::system_clock::time_point used_at) override {
    ++mark_active_used_by_user_id_count;
    if (active && active->user_id == user_id) {
      active->used_at = used_at;
    }
  }
  void IncrementAttempts(ports::DbTransaction&,
                         std::string_view verification_id,
                         std::chrono::system_clock::time_point,
                         std::size_t max_attempts) override {
    ++increment_attempts_count;
    last_increment_max_attempts = max_attempts;
    if (active && active->id == verification_id &&
        active->attempts < static_cast<std::int32_t>(max_attempts)) {
      ++active->attempts;
    }
  }
  bool TryRecordAttempt(ports::DbTransaction&,
                        const ports::EmailAttemptRequest& request) override {
    std::size_t by_email = 0, by_user = 0, by_ip = 0;
    for (const auto& prior : attempts) {
      if (prior.purpose != request.purpose || prior.now < request.since)
        continue;
      if (prior.email == request.email) ++by_email;
      if (request.user_id && prior.user_id == request.user_id) ++by_user;
      if (request.ip && prior.ip == request.ip) ++by_ip;
    }
    const auto exceeded = [](std::size_t count, std::size_t limit) {
      return limit > 0 && count >= limit;
    };
    if (exceeded(by_email, request.max_attempts_per_email) ||
        exceeded(by_user, request.max_attempts_per_user) ||
        exceeded(by_ip, request.max_attempts_per_ip)) {
      return false;
    }

    ++record_attempt_count;
    attempts.push_back(request);
    return true;
  }

  std::optional<ports::EmailVerification> active;
  std::optional<ports::NewEmailVerificationData> last_insert;
  std::string next_insert_id{"inserted-verification-id"};
  std::vector<ports::EmailAttemptRequest> attempts;
  std::size_t insert_count{0};
  std::size_t last_find_max_attempts{0};
  std::size_t last_increment_max_attempts{0};
  std::size_t record_attempt_count{0};
  std::size_t increment_attempts_count{0};
  std::size_t mark_used_count{0};
  std::size_t mark_active_used_by_user_id_count{0};
};

class FakeSignInAttemptRepository final
    : public ports::SignInAttemptRepository {
 public:
  ports::SignInAttemptCounters CountRecentAttempts(
      std::string_view login_identifier,
      const std::optional<std::string>& user_id,
      const std::optional<std::string>& ip,
      std::chrono::system_clock::time_point) override {
    ++count_recent_attempts_count;
    last_login_identifier = std::string{login_identifier};
    last_user_id = user_id;
    last_ip = ip;
    return counters;
  }

  bool TryRecordAttempt(ports::DbTransaction&,
                        std::string_view login_identifier,
                        const std::optional<std::string>& user_id,
                        const std::optional<std::string>& ip,
                        const std::optional<std::string>& user_agent,
                        std::chrono::system_clock::time_point,
                        std::chrono::system_clock::time_point,
                        std::size_t max_attempts_per_identifier,
                        std::size_t max_attempts_per_user,
                        std::size_t max_attempts_per_ip) override {
    const auto exceeded = [](std::size_t count, std::size_t limit) {
      return limit > 0 && count >= limit;
    };
    if (exceeded(counters.identifier, max_attempts_per_identifier) ||
        (user_id && exceeded(counters.user, max_attempts_per_user)) ||
        (ip && exceeded(counters.ip, max_attempts_per_ip))) {
      return false;
    }

    ++record_attempt_count;
    last_login_identifier = std::string{login_identifier};
    last_user_id = user_id;
    last_ip = ip;
    last_user_agent = user_agent;
    ++counters.identifier;
    if (user_id) {
      ++counters.user;
    }
    if (ip) {
      ++counters.ip;
    }
    return true;
  }

  ports::SignInAttemptCounters counters;
  std::size_t count_recent_attempts_count{0};
  std::size_t record_attempt_count{0};
  std::string last_login_identifier;
  std::optional<std::string> last_user_id;
  std::optional<std::string> last_ip;
  std::optional<std::string> last_user_agent;
};

class FakeSignUpAttemptRepository final
    : public ports::SignUpAttemptRepository {
 public:
  bool TryRecordAttempt(ports::DbTransaction&, std::string_view ip,
                        std::chrono::system_clock::time_point,
                        std::chrono::system_clock::time_point,
                        std::size_t max_attempts_per_ip) override {
    ++try_record_count;
    last_ip = std::string{ip};
    last_max_attempts_per_ip = max_attempts_per_ip;
    if (!allow_attempt) {
      return false;
    }
    ++record_attempt_count;
    return true;
  }

  bool allow_attempt{true};
  std::size_t try_record_count{0};
  std::size_t record_attempt_count{0};
  std::size_t last_max_attempts_per_ip{0};
  std::string last_ip;
};

class FakeDeviceRepository final : public ports::DeviceRepository {
 public:
  std::vector<ports::SecurityEvent> Events(const std::string&,
                                           std::optional<std::int64_t>,
                                           std::int32_t) override {
    throw std::logic_error("unexpected DeviceRepository::Events");
  }
  bool Update(ports::DbTransaction&, const std::string&, const std::string&,
              ports::DeviceAction, const std::optional<std::string>&) override {
    throw std::logic_error("unexpected DeviceRepository::Update");
  }
  std::vector<ports::AccountDevice> List(const std::string&) override {
    throw std::logic_error("unexpected DeviceRepository::List");
  }
  std::optional<std::string> Recognize(ports::DbTransaction&,
                                       const ports::NewDeviceData&) override {
    throw std::logic_error("unexpected DeviceRepository::Recognize");
  }
  domain::Device Insert(ports::DbTransaction&,
                        const ports::NewDeviceData& data) override {
    domain::Device device;
    device.id = "device-id";
    device.user_id = data.user_id;
    device.device_type = data.device_type;
    device.device_name = data.device_name;
    device.os_version = data.os_version;
    device.app_version = data.app_version;
    device.fingerprint = data.fingerprint;
    device.created_at = std::chrono::system_clock::now();
    device.last_seen_at = device.created_at;
    return device;
  }

  std::optional<domain::Device> FindById(std::string_view) override {
    throw std::logic_error("unexpected DeviceRepository::FindById");
  }
};

class UnusedVerificationCodeGenerator final
    : public ports::VerificationCodeGenerator {
 public:
  std::string Generate() override {
    ++generate_count;
    return code;
  }

  std::string code{"123456"};
  std::size_t generate_count{0};
};

}  // namespace smirkly::auth::tests
