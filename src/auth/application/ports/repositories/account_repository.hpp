#pragma once

#include <auth/application/contracts/auth_context.hpp>
#include <auth/application/ports/uow/db_transaction.hpp>
#include <auth/domain/entities/user.hpp>
#include <auth/domain/types/identifiers.hpp>
#include <cstdint>
#include <optional>

namespace smirkly::auth::application::ports {
class AccountRepository {
 public:
  using Tx = DbTransaction;
  using Context = contracts::AuthContext;
  using UserId = domain::UserId;
  struct Suspension {
    std::optional<domain::entities::User> owner;
    std::string id;
  };

  virtual ~AccountRepository() = default;
  virtual void Rename(Tx&, const UserId&, const std::string& username) = 0;
  virtual void ChangePhone(Tx&, const UserId&, const std::string&,
                           bool remove) = 0;
  virtual void RequestEmail(Tx&, const Context&, const std::string& id,
                            const std::string& email, const std::string& hash,
                            std::int32_t ttl) = 0;
  virtual std::string PendingEmail(Tx&, const Context&,
                                   const std::string& id) = 0;
  virtual std::string AttemptEmail(Tx&, const Context&, const std::string& id,
                                   std::int32_t limit) = 0;
  virtual void ConfirmEmail(Tx&, const UserId&, const std::string& id) = 0;
  virtual void CancelEmail(Tx&, const UserId&, const std::string& id) = 0;
  virtual std::optional<std::int64_t> Suspend(Tx&, const UserId&,
                                              bool deletion) = 0;
  virtual Suspension FindSuspended(Tx&, const std::string& username,
                                   bool deletion) = 0;
  virtual bool LockSuspended(Tx&, const Suspension&) = 0;
  virtual bool Restore(Tx&, const Suspension&, bool deletion) = 0;
};
}  // namespace smirkly::auth::application::ports
