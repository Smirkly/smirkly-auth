#pragma once

#include <auth/application/ports/repositories/factor_repository.hpp>

namespace smirkly::auth::infrastructure::postgres {
class PostgresFactorRepository final
    : public application::ports::FactorRepository {
 public:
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
