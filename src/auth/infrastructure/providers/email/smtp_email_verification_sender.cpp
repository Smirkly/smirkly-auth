#include <auth/infrastructure/providers/email/smtp_email_verification_sender.hpp>

#include <sstream>
#include <stdexcept>
#include <utility>

#include <auth/infrastructure/messaging/smtp/smtp_email_sender.hpp>

namespace smirkly::auth::infrastructure::providers::email {
SmtpEmailVerificationSender::SmtpEmailVerificationSender(
    std::unique_ptr<messaging::SmtpEmailSender> smtp_sender)
    : smtp_sender_(std::move(smtp_sender)) {
  if (!smtp_sender_)
    throw std::runtime_error(
        "SmtpEmailVerificationSender: smtp_sender is null");
}

void SmtpEmailVerificationSender::SendVerificationEmail(
    const application::ports::VerificationEmail& msg) {
  const auto result = smtp_sender_->SendVerificationCode(
      msg.to_email, msg.code, msg.locale, msg.expires_utc);

  if (!result.ok) {
    std::ostringstream oss;
    oss << "SMTP send failed" << " kind=" << static_cast<int>(result.kind)
        << " retryable=" << (result.retryable ? 1 : 0)
        << " error=" << result.error
        << " correlation_id=" << msg.correlation_id;
    throw application::ports::EmailDeliveryError(oss.str(), result.retryable);
  }
}

void SmtpEmailVerificationSender::SendPasswordResetEmail(
    const application::ports::PasswordResetEmail& msg) {
  const auto result = smtp_sender_->SendPasswordResetToken(
      msg.to_email, msg.token, msg.locale, msg.expires_utc);

  if (!result.ok) {
    std::ostringstream oss;
    oss << "SMTP send failed" << " kind=" << static_cast<int>(result.kind)
        << " retryable=" << (result.retryable ? 1 : 0)
        << " error=" << result.error
        << " correlation_id=" << msg.correlation_id;
    throw application::ports::EmailDeliveryError(oss.str(), result.retryable);
  }
}
}  // namespace smirkly::auth::infrastructure::providers::email
