#pragma once
#include <auth/application/ports/security/webauthn.hpp>

namespace smirkly::auth::infrastructure::security {
class FidoWebAuthn final : public application::ports::security::WebAuthn {
 public:
  application::ports::security::VerifiedKey Verify(
      const std::string&, const std::string&, const std::string&,
      const application::ports::security::PasskeyAssertion&,
      const application::ports::security::VerifiedKey&) const override;
  application::ports::security::VerifiedKey Register(
      const std::string&, const std::string&,
      const application::ports::security::PasskeyResponse&) const override;
};
}  // namespace smirkly::auth::infrastructure::security
