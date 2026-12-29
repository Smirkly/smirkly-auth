#include <auth/infrastructure/providers/email/log_email_verification_sender.hpp>

#include <userver/logging/log.hpp>

namespace smirkly::auth::infrastructure::providers::email {
LogEmailVerificationSender::LogEmailVerificationSender(
    application::ports::EmailVerificationSender& inner, std::string tag)
    : inner_(inner), tag_(std::move(tag)) {}

void LogEmailVerificationSender::SendSecurityAlert(
    const application::ports::SecurityAlert& msg) {
  inner_.SendSecurityAlert(msg);
  LOG_INFO() << tag_ << " send_security_alert OK";
}

void LogEmailVerificationSender::SendVerificationEmail(
    const application::ports::VerificationEmail& msg) {
  LOG_INFO() << tag_ << " send_verification_email"
             << " correlation_id=" << msg.correlation_id
             << " locale=" << msg.locale;

  try {
    inner_.SendVerificationEmail(msg);
    LOG_INFO() << tag_ << " send_verification_email OK"
               << " correlation_id=" << msg.correlation_id;
  } catch (const std::exception&) {
    LOG_WARNING() << tag_ << " send_verification_email FAILED"
                  << " correlation_id=" << msg.correlation_id;
    throw;
  }
}

void LogEmailVerificationSender::SendPasswordResetEmail(
    const application::ports::PasswordResetEmail& msg) {
  LOG_INFO() << tag_ << " send_password_reset_email"
             << " correlation_id=" << msg.correlation_id
             << " locale=" << msg.locale;

  try {
    inner_.SendPasswordResetEmail(msg);
    LOG_INFO() << tag_ << " send_password_reset_email OK"
               << " correlation_id=" << msg.correlation_id;
  } catch (const std::exception&) {
    LOG_WARNING() << tag_ << " send_password_reset_email FAILED"
                  << " correlation_id=" << msg.correlation_id;
    throw;
  }
}
}  // namespace smirkly::auth::infrastructure::providers::email
