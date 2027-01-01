#pragma once

#include <memory>

#include <auth/application/ports/notifications/email_verification_sender.hpp>

namespace smirkly::auth::infrastructure::messaging {
class SmtpEmailSender;
}

namespace smirkly::auth::infrastructure::providers::email {
class SmtpEmailVerificationSender final
    : public application::ports::EmailVerificationSender {
 public:
  explicit SmtpEmailVerificationSender(
      std::unique_ptr<messaging::SmtpEmailSender> smtp_sender);

  void SendSecurityAlert(const application::ports::SecurityAlert& msg) override;
  void SendVerificationEmail(
      const application::ports::VerificationEmail& msg) override;

  void SendPasswordResetEmail(
      const application::ports::PasswordResetEmail& msg) override;

 private:
  std::unique_ptr<messaging::SmtpEmailSender> smtp_sender_;
};
}  // namespace smirkly::auth::infrastructure::providers::email
