#pragma once

#include <auth/application/ports/repositories/account_repository.hpp>

namespace smirkly::auth::infrastructure::postgres {
class PostgresAccountRepository final
    : public application::ports::AccountRepository {
 public:
  void Rename(Tx&, const UserId&, const std::string&) override;
  void ChangePhone(Tx&, const UserId&, const std::string&,
                   bool remove) override;
  void RequestEmail(Tx&, const Context&, const std::string& id,
                    const std::string& email, const std::string& hash,
                    std::int32_t ttl) override;
  std::string PendingEmail(Tx&, const Context&, const std::string& id) override;
  std::string AttemptEmail(Tx&, const Context&, const std::string& id,
                           std::int32_t limit) override;
  void ConfirmEmail(Tx&, const UserId&, const std::string& id) override;
  void CancelEmail(Tx&, const UserId&, const std::string& id) override;
  std::optional<std::int64_t> Suspend(Tx&, const UserId&,
                                      bool deletion) override;
  Suspension FindSuspended(Tx&, const std::string& username,
                           bool deletion) override;
  bool LockSuspended(Tx&, const Suspension&) override;
  bool Restore(Tx&, const Suspension&, bool deletion) override;
};
}  // namespace smirkly::auth::infrastructure::postgres
