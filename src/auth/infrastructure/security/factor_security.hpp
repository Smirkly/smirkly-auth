#pragma once

#include <auth/application/ports/security/factor_security.hpp>
#include <common/strings/secret_string.hpp>
#include <userver/crypto/hash.hpp>

namespace smirkly::auth::infrastructure::security {

class FactorSecurity final
    : public application::ports::security::FactorSecurity {
 private:
  common::strings::SecretString key_;

 public:
  explicit FactorSecurity(const common::strings::SecretString& key)
      : key_(key) {}
  application::ports::security::TotpSeed Generate(
      const domain::UserId&) const override;
  std::optional<std::int64_t> Match(const domain::UserId&, const std::string&,
                                    const std::string&) const override;
  std::string Verifier(std::string_view input) const override {
    return userver::crypto::hash::Sha256(input);
  }
};

}  // namespace smirkly::auth::infrastructure::security
