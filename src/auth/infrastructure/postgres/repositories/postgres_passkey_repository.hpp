#pragma once
#include <auth/application/ports/repositories/passkey_repository.hpp>
namespace smirkly::auth::infrastructure::postgres {
class PostgresPasskeyRepository final
    : public application::ports::PasskeyRepository {
 public:
  std::optional<Scope> Consume(
      Tx&, const std::string&, const std::string&,
      const std::optional<application::contracts::AuthContext>&,
      const std::optional<std::string>&) override;
  bool Add(Tx&, const UserId&, const std::string&, const std::string&,
           const Key&) override;
  std::optional<Credential> Find(Tx&, const std::string&) override;
  bool Use(Tx&, const UserId&, const std::string&, const Key&) override;
  bool Remove(Tx&, const UserId&, const std::string&) override;
  bool Issue(Tx&, const Scope&, const std::string&,
             const application::ports::security::RequestBucket&) override;
  std::vector<application::ports::PasskeySummary> List(Tx&,
                                                       const UserId&) override;
};
}  // namespace smirkly::auth::infrastructure::postgres
