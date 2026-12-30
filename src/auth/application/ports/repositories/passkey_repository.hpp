#pragma once

#include <auth/application/contracts/auth_context.hpp>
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
  virtual ~PasskeyRepository() = default;
  virtual bool Issue(Tx&, const Scope&, const std::string& verifier,
                     const std::string& bucket) = 0;
  virtual std::vector<PasskeySummary> List(Tx&, const UserId&) = 0;
};
}  // namespace smirkly::auth::application::ports
