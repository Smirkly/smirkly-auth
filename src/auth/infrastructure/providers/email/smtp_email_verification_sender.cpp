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

void SmtpEmailVerificationSender::SendSecurityAlert(
    const application::ports::SecurityAlert& msg) {
  std::string description;
  if (msg.event_type == "new_device")
    description = "New device signed in";
  else if (msg.event_type == "binding_removed")
    description = "Device binding removed";
  else if (msg.event_type == "device_trusted")
    description = "Device trusted for password sign-in";
  else if (msg.event_type == "device_untrusted")
    description = "Device trust revoked";
  else if (msg.event_type == "passkey_added")
    description = "Passkey registered";
  else if (msg.event_type == "passkey_removed")
    description = "Passkey removed";
  else if (msg.event_type == "totp_enabled")
    description = "Authenticator app registered";
  else if (msg.event_type == "totp_disabled")
    description = "Authenticator app removed";
  else if (msg.event_type == "totp_recovered")
    description = "Authenticator app replaced using a recovery code";
  else if (msg.event_type == "recovery_codes_replaced")
    description = "Recovery codes replaced";
  else if (msg.event_type == "username_changed")
    description = "Sign-in username changed";
  else if (msg.event_type == "phone_changed")
    description = "Sign-in phone changed";
  else if (msg.event_type == "phone_removed")
    description = "Sign-in phone removed";
  else if (msg.event_type == "email_change_requested")
    description = "Email change requested";
  else if (msg.event_type == "email_replaced")
    description = "Your email was removed from this account";
  else if (msg.event_type == "email_changed")
    description = "Email address confirmed";
  else if (msg.event_type == "email_change_cancelled")
    description = "Email change cancelled";
  else if (msg.event_type == "account_deactivated")
    description = "Account deactivated";
  else if (msg.event_type == "deletion_requested")
    description = "Account deletion requested";
  else if (msg.event_type == "deletion_cancelled")
    description = "Account deletion cancelled";
  else if (msg.event_type == "account_reactivated")
    description = "Account reactivated";
  else if (msg.event_type == "password_changed")
    description = "Password changed";
  else
    throw application::ports::EmailDeliveryError("unknown security alert",
                                                 false);
  const auto result = smtp_sender_->SendPlaintext(
      msg.to_email, "Smirkly security alert",
      description + " at " + msg.occurred_utc +
          " UTC.\r\n\r\nOpen Smirkly and go to Settings > Devices to review "
          "your sessions. If you did not make this change, revoke unfamiliar "
          "sessions and change your password.\r\n");
  if (!result.ok)
    throw application::ports::EmailDeliveryError(
        "security alert delivery failed", result.retryable);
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
