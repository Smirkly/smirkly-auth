#pragma once

#include <auth/application/contracts/auth_context.hpp>
#include <auth/application/ports/uow/db_transaction.hpp>
#include <auth/domain/types/identifiers.hpp>
#include <cstdint>

namespace smirkly::auth::application::ports {
class AccountRepository {
 public:
  using Tx = DbTransaction;
  using Context = contracts::AuthContext;
  using UserId = domain::UserId;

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
};
}  // namespace smirkly::auth::application::ports
