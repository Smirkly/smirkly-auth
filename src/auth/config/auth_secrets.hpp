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

  [[nodiscard]] const SecretString& TotpKey() const noexcept {
    return totp_key_;
  }

  [[nodiscard]] const SecretString& VerificationCodePepper() const noexcept;

  [[nodiscard]] const SecretString& SmtpPassword() const noexcept;

  [[nodiscard]] const userver::formats::json::Value& JwtRotation()
      const noexcept {
    return jwt_rotation_;
  }

 private:
  userver::formats::json::Value jwt_rotation_;
  SecretString refresh_token_pepper_;
  SecretString verification_code_pepper_;
  SecretString smtp_password_;
  SecretString totp_key_;
};

}  // namespace smirkly::auth::config
