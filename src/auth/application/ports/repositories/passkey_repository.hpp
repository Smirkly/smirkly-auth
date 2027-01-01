#pragma once
#include <auth/application/ports/security/request_bucket.hpp>

#include <auth/application/contracts/auth_context.hpp>
#include <auth/application/ports/security/webauthn.hpp>
#include <auth/application/ports/uow/db_transaction.hpp>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace smirkly::auth::application::ports {
struct PasskeySummary final {
  std::string id;
  std::string name;
  bool backup_eligible;
  bool backed_up;
  std::optional<std::int64_t> last_used;
};

struct PasskeyScope final {
  std::string purpose;
  std::optional<contracts::AuthContext> context;
  std::string action;
  std::string target;
};

class PasskeyRepository {
 public:
  using Tx = DbTransaction;
  using UserId = domain::UserId;
  using Scope = PasskeyScope;
  using Key = security::VerifiedKey;
  virtual std::optional<Scope> Consume(
      Tx&, const std::string& verifier, const std::string& purpose,
      const std::optional<contracts::AuthContext>&,
      const std::optional<std::string>& credential_id = std::nullopt) = 0;
  virtual bool Add(Tx&, const UserId&, const std::string& id,
                   const std::string& name, const Key&) = 0;
  struct Credential final {
    UserId owner;
    Key key;
  };
  virtual std::optional<Credential> Find(Tx&, const std::string& id) = 0;
  virtual bool Use(Tx&, const UserId&, const std::string& id, const Key&) = 0;
  virtual bool Remove(Tx&, const UserId&, const std::string& id) = 0;
  virtual ~PasskeyRepository() = default;
  virtual bool Issue(Tx&, const Scope&, const std::string& verifier,
                     const ports::security::RequestBucket& bucket) = 0;
  virtual std::vector<PasskeySummary> List(Tx&, const UserId&) = 0;
};
}  // namespace smirkly::auth::application::ports
