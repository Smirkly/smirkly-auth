#include <auth/config/auth_secrets.hpp>

#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>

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
  const auto window = [&](SecretString active, std::string_view previous) {
    Pepper pepper{std::move(active), std::nullopt};
    if (rotation.HasMember(previous)) {
      pepper.previous = ReadSecret(rotation, previous);
      if (pepper.previous->GetUnderlying() == pepper.active.GetUnderlying()) {
        throw std::runtime_error("duplicate secdist pepper version");
      }
    }
    return pepper;
  };
  refresh_ = window(ReadSecret(auth, "refresh_token_pepper"),
                    "previous_refresh_token_pepper");
  verification_ = window(ReadSecret(auth, "verification_code_pepper"),
                         "previous_verification_code_pepper");
  // A v0 deployment used the refresh pepper for both of these purposes.
  reset_ = window(rotation.HasMember("reset_token_pepper")
                      ? ReadSecret(rotation, "reset_token_pepper")
                      : refresh_.active,
                  "previous_reset_token_pepper");
  binding_ = window(rotation.HasMember("binding_pepper")
                        ? ReadSecret(rotation, "binding_pepper")
                        : refresh_.active,
                    "previous_binding_pepper");
  smtp_password_ = ReadSecret(auth, "smtp_password");
  if (auth.HasMember("openbao_revision"))
    openbao_revision_ = auth["openbao_revision"].As<std::uint64_t>();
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
  return refresh_.active;
}

const AuthSecrets::SecretString& AuthSecrets::VerificationCodePepper()
    const noexcept {
  return verification_.active;
}

const AuthSecrets::SecretString& AuthSecrets::SmtpPassword() const noexcept {
  return smtp_password_;
}

}  // namespace smirkly::auth::config
