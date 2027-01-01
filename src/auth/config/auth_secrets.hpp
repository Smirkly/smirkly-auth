#pragma once

#include <cstdint>
#include <optional>
#include <string_view>

#include <userver/formats/json/value.hpp>

#include <common/strings/secret_string.hpp>

namespace smirkly::auth::config {

[[nodiscard]] bool IsValidSecretValue(std::string_view value) noexcept;

class AuthSecrets final {
 public:
  using SecretString = common::strings::SecretString;

  struct Pepper {
    SecretString active;
    std::optional<SecretString> previous;
  };

  [[nodiscard]] const Pepper& Refresh() const noexcept { return refresh_; }
  [[nodiscard]] const Pepper& Verification() const noexcept {
    return verification_;
  }
  [[nodiscard]] const Pepper& Reset() const noexcept { return reset_; }
  [[nodiscard]] const Pepper& Binding() const noexcept { return binding_; }

  explicit AuthSecrets(const userver::formats::json::Value& document);

  [[nodiscard]] const SecretString& RefreshTokenPepper() const noexcept;

  [[nodiscard]] std::optional<std::uint64_t> OpenBaoRevision() const noexcept {
    return openbao_revision_;
  }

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
  Pepper refresh_, verification_, reset_, binding_;
  SecretString smtp_password_;
  SecretString totp_key_;
  std::optional<std::uint64_t> openbao_revision_;
};

}  // namespace smirkly::auth::config
