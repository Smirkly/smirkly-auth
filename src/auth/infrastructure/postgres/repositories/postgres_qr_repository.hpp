#pragma once
#include <auth/application/ports/repositories/qr_repository.hpp>

namespace smirkly::auth::infrastructure::postgres {
class PostgresQrRepository final : public application::ports::QrRepository {
 public:
  using Tx = application::ports::DbTransaction;
  using Id = application::ports::QrId;
  using Request = application::ports::QrRequest;
  bool Create(Tx&, const Id&, const std::string&, const std::string&,
              const std::string&,
              const application::ports::security::RequestBucket&,
              const application::contracts::Installation&) override;
  std::optional<Request> Lock(Tx&, const Id&,
                              const application::ports::QrAccess&) override;
  bool Transition(
      Tx&, const Id&, application::ports::QrState,
      const std::optional<application::contracts::AuthContext>&) override;
};
}  // namespace smirkly::auth::infrastructure::postgres
