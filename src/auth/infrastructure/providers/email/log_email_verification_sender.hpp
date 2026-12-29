#pragma once

#include <auth/application/ports/notifications/email_verification_sender.hpp>
#include <auth/domain/entities/user.hpp>

namespace smirkly::auth::infrastructure::providers::email {
class LogEmailVerificationSender final
    : public application::ports::EmailVerificationSender {
 public:
  explicit LogEmailVerificationSender(
      application::ports::EmailVerificationSender& inner,
      std::string tag = "email_verification");

  void SendSecurityAlert(const application::ports::SecurityAlert& msg) override;
  void SendVerificationEmail(
      const application::ports::VerificationEmail& msg) override;

  void SendPasswordResetEmail(
      const application::ports::PasswordResetEmail& msg) override;

 private:
  application::ports::EmailVerificationSender& inner_;
  std::string tag_;
};
}  // namespace smirkly::auth::infrastructure::providers::email
