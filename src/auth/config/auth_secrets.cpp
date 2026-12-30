#include <auth/config/auth_secrets.hpp>

#include <stdexcept>
#include <string>
#include <string_view>

#include <common/strings/trim.hpp>

namespace smirkly::auth::config {
namespace {

AuthSecrets::SecretString ReadSecret(const userver::formats::json::Value& auth,
                                     std::string_view field) {
  const auto value = auth[field];
  if (!value.IsString()) {
    throw std::runtime_error("secdist auth." + std::string{field} +
                             " must be a string");
  }
  auto secret = value.As<AuthSecrets::SecretString>();
  if (!IsValidSecretValue(secret.GetUnderlying())) {
    throw std::runtime_error("invalid secdist auth." + std::string{field});
  }
  return secret;
}

}  // namespace

bool IsValidSecretValue(std::string_view value) noexcept {
  // Check the trimmed view only. Spaces can be significant in a real secret.
  const auto text = common::strings::TrimView(value);
  return !text.empty() && text != "<no value>" &&
         text.find('\0') == std::string_view::npos;
}

AuthSecrets::AuthSecrets(const userver::formats::json::Value& document) {
  if (!document.IsObject() || !document["auth"].IsObject()) {
    throw std::runtime_error("secdist auth must be an object");
  }
  const auto auth = document["auth"];
  const auto rotation = auth["rotation"];
  if (!rotation.IsMissing() && !rotation.IsObject()) {
    throw std::runtime_error("secdist auth.rotation must be an object");
  }
  if (rotation.HasMember("jwt")) {
    if (!rotation["jwt"].IsObject()) {
      throw std::runtime_error("invalid secdist auth.rotation.jwt");
    }
    jwt_rotation_ = rotation["jwt"];
  }
  refresh_token_pepper_ = ReadSecret(auth, "refresh_token_pepper");
  verification_code_pepper_ = ReadSecret(auth, "verification_code_pepper");
  smtp_password_ = ReadSecret(auth, "smtp_password");
  if (auth.HasMember("totp_key")) {
    totp_key_ = ReadSecret(auth, "totp_key");
    const auto& key = totp_key_.GetUnderlying();
    if (key.size() != 64 ||
        key.find_first_not_of("0123456789abcdefABCDEF") != std::string::npos)
      throw std::runtime_error("invalid secdist auth.totp_key");
  }
}

const AuthSecrets::SecretString& AuthSecrets::RefreshTokenPepper()
    const noexcept {
  return refresh_token_pepper_;
}

const AuthSecrets::SecretString& AuthSecrets::VerificationCodePepper()
    const noexcept {
  return verification_code_pepper_;
}

const AuthSecrets::SecretString& AuthSecrets::SmtpPassword() const noexcept {
  return smtp_password_;
}

}  // namespace smirkly::auth::config
