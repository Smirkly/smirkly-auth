#pragma once

#include <string>
#include <vector>

#include <auth/application/contracts/auth_context.hpp>
#include <auth/application/ports/uow/db_transaction.hpp>

namespace smirkly::auth::application::ports {
class FactorRepository {
 public:
  virtual ~FactorRepository() = default;
  virtual void Issue(DbTransaction&, const contracts::AuthContext&,
                     const std::string& verifier) = 0;
  virtual bool Consume(DbTransaction&, const contracts::AuthContext&,
                       const std::string& verifier) = 0;
  virtual void ReplaceCodes(DbTransaction&, const domain::UserId&,
                            const std::vector<std::string>& verifiers) = 0;
};
}  // namespace smirkly::auth::application::ports
