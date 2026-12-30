#pragma once
#include <auth/application/contracts/request_meta.hpp>
#include <auth/application/ports/repositories/passkey_repository.hpp>

namespace smirkly::auth::application::services {
class AuthenticationService;
class PasskeyService final {
 public:
  struct Options final {
    std::string rp_id;
    std::string challenge;
    std::string username;
    std::vector<ports::PasskeySummary> keys;
  };
  PasskeyService(AuthenticationService&, ports::PasskeyRepository&,
                 std::string origin);
  Options Begin(const ports::PasskeyScope&, const contracts::RequestMeta&);

 private:
  std::string Verifier(const std::string& challenge) const;
  AuthenticationService& auth_;
  ports::PasskeyRepository& keys_;
  std::string origin_;
  std::string rp_id_;
};
}  // namespace smirkly::auth::application::services
