#pragma once

#include <auth/application/ports/uow/db_transaction.hpp>
#include <auth/domain/types/identifiers.hpp>

namespace smirkly::auth::application::ports {
class AccountRepository {
 public:
  using Tx = DbTransaction;
  using UserId = domain::UserId;

  virtual ~AccountRepository() = default;
  virtual void Rename(Tx&, const UserId&, const std::string& username) = 0;
  virtual void ChangePhone(Tx&, const UserId&, const std::string&,
                           bool remove) = 0;
};
}  // namespace smirkly::auth::application::ports
