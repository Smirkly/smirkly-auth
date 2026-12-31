#pragma once

#include <auth/application/contracts/auth_context.hpp>
#include <auth/application/contracts/sign_in.hpp>
#include <auth/application/ports/uow/db_transaction.hpp>

namespace smirkly::auth::application::ports {

using QrId = domain::Id<struct QrIdTag>;

struct QrRequest final {
  std::string state;
  std::string match;
  contracts::Installation device;
  std::optional<contracts::AuthContext> approver;
};

class QrRepository {
 public:
  virtual ~QrRepository() = default;
  virtual bool Create(DbTransaction&, const QrId&,
                      const std::string& scan_verifier,
                      const std::string& secret_verifier,
                      const std::string& match, const std::string& bucket,
                      const contracts::Installation&) = 0;
  virtual std::optional<QrRequest> Lock(DbTransaction&, const QrId&,
                                        const std::string& secret_verifier) = 0;
};
}  // namespace smirkly::auth::application::ports
