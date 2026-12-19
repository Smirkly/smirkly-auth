#pragma once

#include <memory>
#include <string_view>

#include <auth/application/ports/uow/db_transaction.hpp>

namespace smirkly::auth::application::ports {
class TransactionManager {
 public:
  virtual ~TransactionManager() = default;

  virtual std::unique_ptr<DbTransaction> Begin(std::string_view tx_name) = 0;
};
}  // namespace smirkly::auth::application::ports
