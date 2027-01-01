#pragma once

#include <string>

#include <auth/infrastructure/messaging/smtp/curl_smtp_client.hpp>
#include <common/strings/secret_string.hpp>

namespace smirkly::auth::infrastructure::messaging {
class SmtpEmailSender final {
 public:
  SmtpEmailSender(smtp::SmtpConfig smtp_config,
                  const common::strings::SecretString& password,
                  std::string from_email, std::string from_name = {});

  smtp::SmtpSendResult SendPlaintext(const std::string& to_email,
                                     const std::string& subject,
                                     const std::string& body);

  smtp::SmtpSendResult SendVerificationCode(const std::string& to_email,
                                            const std::string& code,
                                            const std::string& locale,
                                            const std::string& expires_utc);

  smtp::SmtpSendResult SendPasswordResetToken(const std::string& to_email,
                                              const std::string& token,
                                              const std::string& locale,
                                              const std::string& expires_utc);

 private:
  smtp::CurlSmtpClient client_;
  std::string from_email_;
  std::string from_name_;
};
}  // namespace smirkly::auth::infrastructure::messaging
