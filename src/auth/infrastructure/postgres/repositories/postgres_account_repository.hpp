#pragma once

#include <auth/application/ports/repositories/account_repository.hpp>

namespace smirkly::auth::infrastructure::postgres {
class PostgresAccountRepository final
    : public application::ports::AccountRepository {
 public:
  void Rename(Tx&, const UserId&, const std::string&) override;
  void ChangePhone(Tx&, const UserId&, const std::string&,
                   bool remove) override;
};
}  // namespace smirkly::auth::infrastructure::postgres
