#pragma once
#include <auth/application/ports/repositories/passkey_repository.hpp>
namespace smirkly::auth::infrastructure::postgres {
class PostgresPasskeyRepository final
    : public application::ports::PasskeyRepository {
 public:
  bool Issue(Tx&, const Scope&, const std::string&,
             const std::string&) override;
  std::vector<application::ports::PasskeySummary> List(Tx&,
                                                       const UserId&) override;
};
}  // namespace smirkly::auth::infrastructure::postgres
