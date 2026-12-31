#pragma once
#include <auth/application/ports/security/request_bucket.hpp>

#include <auth/application/contracts/auth_context.hpp>
#include <auth/application/contracts/sign_in.hpp>
#include <auth/application/ports/uow/db_transaction.hpp>

namespace smirkly::auth::application::ports {

using QrId = domain::Id<struct QrIdTag>;

struct QrAccess final {
  std::optional<std::string> secret_verifier{};
  std::optional<std::string> scan_verifier{};
  std::optional<contracts::AuthContext> approver{};
};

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
                      const std::string& match,
                      const ports::security::RequestBucket& bucket,
                      const contracts::Installation&) = 0;
  virtual std::optional<QrRequest> Lock(DbTransaction&, const QrId&,
                                        const QrAccess&) = 0;
  // Only for the row locked in this transaction. Recheck the deadline after
  // waiting on the approver lock, before granting a state change.
  virtual bool Transition(DbTransaction&, const QrId&, const std::string& state,
                          const std::optional<contracts::AuthContext>&) = 0;
};
}  // namespace smirkly::auth::application::ports
