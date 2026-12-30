#pragma once

#include <auth/application/ports/security/factor_security.hpp>
#include <userver/crypto/hash.hpp>

namespace smirkly::auth::infrastructure::security {

class FactorSecurity final
    : public application::ports::security::FactorSecurity {
 public:
  std::string Verifier(std::string_view input) const override {
    return userver::crypto::hash::Sha256(input);
  }
};

}  // namespace smirkly::auth::infrastructure::security
