#pragma once

#include <string_view>

#include <userver/formats/json/value.hpp>

#include <common/strings/secret_string.hpp>

namespace smirkly::auth::config {

[[nodiscard]] bool IsValidSecretValue(std::string_view value) noexcept;

class AuthSecrets final {
 public:
  using SecretString = common::strings::SecretString;

  explicit AuthSecrets(const userver::formats::json::Value& document);

  [[nodiscard]] const SecretString& RefreshTokenPepper() const noexcept;

  [[nodiscard]] const SecretString& VerificationCodePepper() const noexcept;

  [[nodiscard]] const SecretString& SmtpPassword() const noexcept;

  [[nodiscard]] const SecretString& TotpKey() const noexcept {
    return totp_key_;
  }

 private:
  SecretString totp_key_;
  SecretString refresh_token_pepper_;
  SecretString verification_code_pepper_;
  SecretString smtp_password_;
};

}  // namespace smirkly::auth::config
