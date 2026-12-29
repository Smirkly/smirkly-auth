#pragma once

#include <chrono>
#include <optional>
#include <string>
#include <vector>

#include <auth/application/ports/repositories/read_consistency.hpp>
#include <auth/application/ports/uow/db_transaction.hpp>
#include <auth/domain/entities/session.hpp>
#include <auth/domain/types/identifiers.hpp>

namespace smirkly::auth::application::ports {
struct NewSessionData final {
  domain::SessionId id;
  domain::UserId user_id;
  std::optional<std::string> device_id;
  std::string refresh_token_hash;
  std::optional<std::string> ip;
  std::optional<std::string> user_agent;
  std::chrono::system_clock::time_point expires_at;
  std::chrono::system_clock::time_point authenticated_at{};
  std::chrono::system_clock::time_point absolute_expires_at{};
  domain::TokenFamilyId token_family_id;
  std::optional<domain::SessionId> replaced_by_session_id;
};

class SessionRepository {
 public:
  virtual ~SessionRepository() = default;

  virtual domain::entities::Session Insert(DbTransaction& tx,
                                           const NewSessionData& data) = 0;

  virtual std::optional<domain::entities::Session> FindById(
      const domain::SessionId& session_id,
      ReadConsistency consistency = ReadConsistency::kEventual) = 0;

  // Check the owner and live replacement on the primary without recording
  // activity.
  virtual bool HasActiveFamily(const domain::UserId& user_id,
                               const domain::SessionId& session_id) = 0;

  virtual std::optional<domain::entities::Session> LockById(
      DbTransaction& tx, const domain::UserId& user_id,
      const domain::SessionId& session_id) = 0;

  // Serialize rotation and replay detection with the owner's revocations.
  // Revoked sessions must still be found so that replay can revoke descendants.
  virtual std::optional<domain::entities::Session> LockByRefreshTokenHash(
      DbTransaction& tx, const std::string& refresh_token_hash) = 0;

  virtual std::vector<domain::entities::SessionSummary> ListActiveByUserId(
      const domain::UserId& user_id,
      ReadConsistency consistency = ReadConsistency::kEventual) = 0;

  virtual void RevokeAllByUserId(DbTransaction& tx,
                                 const domain::UserId& user_id) = 0;

  virtual void RevokeOtherFamilies(DbTransaction& tx,
                                   const domain::UserId& user_id,
                                   const domain::TokenFamilyId& keep) = 0;

  virtual bool RevokeAndReplace(
      DbTransaction& tx, const domain::SessionId& session_id,
      const domain::SessionId& replacement_session_id) = 0;

  virtual void RevokeByTokenFamily(
      DbTransaction& tx, const domain::UserId& user_id,
      const domain::TokenFamilyId& token_family_id) = 0;

  virtual bool UpdateLastUsed(
      DbTransaction& tx, const domain::SessionId& session_id,
      std::chrono::system_clock::time_point last_used_at) = 0;
};
}  // namespace smirkly::auth::application::ports
