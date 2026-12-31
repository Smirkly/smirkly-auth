#pragma once
#include <auth/application/contracts/credential_use.hpp>

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include <auth/application/contracts/auth_context.hpp>
#include <auth/application/ports/uow/db_transaction.hpp>

namespace smirkly::auth::application::ports {
struct ActiveTotp final {
  std::string sealed;
  std::int64_t last_step;
};

class FactorRepository {
 public:
  using Tx = DbTransaction;
  using UserId = domain::UserId;
  using ActiveTotp = smirkly::auth::application::ports::ActiveTotp;
  virtual ~FactorRepository() = default;
  virtual std::optional<ActiveTotp> Current(Tx&, const UserId&) = 0;
  virtual bool Accept(Tx&, const UserId&, std::int64_t) = 0;
  virtual bool Allowed(Tx&, const UserId&) = 0;
  virtual void Reject(Tx&, const UserId&,
                      smirkly::auth::application::contracts::CredentialUse) = 0;
  virtual bool Enroll(Tx&, const UserId&, const std::string&,
                      const std::string&, const std::optional<std::string>&,
                      const std::optional<std::string>&) = 0;
  virtual std::optional<UserId> RecoveryOwner(Tx&, const std::string&) = 0;
  virtual std::optional<std::string> Pending(
      Tx&, const UserId&, const std::string&,
      const std::optional<std::string>&) = 0;
  virtual bool Activate(Tx&, const UserId&, const std::string&, std::int64_t,
                        bool) = 0;
  virtual bool GrantTrust(Tx&, const contracts::AuthContext&,
                          const std::string& device_id,
                          const std::string& verifier) = 0;
  virtual bool Trusted(Tx&, const UserId&, const std::string& device_id,
                       const std::string& verifier) = 0;
  virtual bool Disable(Tx&, const UserId&) = 0;
  virtual void Issue(DbTransaction&, const contracts::AuthContext&,
                     const std::string& verifier) = 0;
  virtual bool Consume(DbTransaction&, const contracts::AuthContext&,
                       const std::string& verifier) = 0;
  virtual void ReplaceCodes(DbTransaction&, const domain::UserId&,
                            const std::vector<std::string>& verifiers) = 0;
};
}  // namespace smirkly::auth::application::ports
