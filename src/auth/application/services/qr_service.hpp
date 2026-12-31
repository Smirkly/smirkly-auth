#pragma once
#include <auth/application/contracts/request_meta.hpp>
#include <auth/application/ports/repositories/qr_repository.hpp>

namespace smirkly::auth::application::services {
class AuthenticationService;

class QrService final {
 public:
  QrService(AuthenticationService& auth, ports::QrRepository& requests)
      : auth_(auth), requests_(requests) {}

  struct Created final {
    ports::QrId id;
    std::string scan;
    std::string secret;
    std::string match;
  };

  Created Create(const contracts::Installation&, const contracts::RequestMeta&);
  std::string Status(const ports::QrId&, const std::string& secret);

 private:
  AuthenticationService& auth_;
  ports::QrRepository& requests_;
};
}  // namespace smirkly::auth::application::services
