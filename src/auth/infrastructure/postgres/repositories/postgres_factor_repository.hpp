#pragma once

#include <auth/application/ports/repositories/factor_repository.hpp>

namespace smirkly::auth::infrastructure::postgres {
class PostgresFactorRepository final
    : public application::ports::FactorRepository {
 public:
  std::optional<ActiveTotp> Current(Tx&, const UserId&) override;
  bool Accept(Tx&, const UserId&, std::int64_t) override;
  bool Allowed(Tx&, const UserId&) override;
  void Reject(Tx&, const UserId&,
              smirkly::auth::application::contracts::CredentialUse) override;
  bool Enroll(Tx&, const UserId&, const std::string&, const std::string&,
              const std::optional<std::string>&,
              const std::optional<std::string>&) override;
  std::optional<UserId> RecoveryOwner(Tx&, const std::string&) override;
  std::optional<std::string> Pending(
      Tx&, const UserId&, const std::string&,
      const std::optional<std::string>&) override;
  bool Activate(Tx&, const UserId&, const std::string&, std::int64_t,
                bool) override;
  bool GrantTrust(Tx&, const application::contracts::AuthContext&,
                  const std::string&, const std::string&) override;
  bool Trusted(Tx&, const UserId&, const std::string&,
               const std::string&) override;
  bool Disable(Tx&, const UserId&) override;
  void Issue(application::ports::DbTransaction&,
             const application::contracts::AuthContext&,
             const std::string&) override;
  bool Consume(application::ports::DbTransaction&,
               const application::contracts::AuthContext&,
               const std::string&) override;
  void ReplaceCodes(application::ports::DbTransaction&, const domain::UserId&,
                    const std::vector<std::string>&) override;
};
}  // namespace smirkly::auth::infrastructure::postgres
