#include <auth/application/validation/password_validator.hpp>

#include <algorithm>
#include <cstdint>
#include <stdexcept>

#include <openssl/sha.h>
#include <unicode/normalizer2.h>
#include <unicode/unistr.h>
#include <unicode/utf8.h>

namespace smirkly::auth::application::validation {
namespace {

std::size_t CountCodePoints(std::string_view password) {
  if (password.empty()) {
    throw std::invalid_argument("password is required");
  }
  if (password.size() > 4 * policies::kMaxPasswordLength) {
    throw std::invalid_argument("password is too long");
  }

  std::size_t length = 0;
  const auto size = static_cast<std::int32_t>(password.size());
  for (std::int32_t i = 0; i < size;) {
    UChar32 point;
    U8_NEXT(password.data(), i, size, point);
    if (point < 0x20 || point == 0x7f) {
      throw std::invalid_argument(
          "password must be valid UTF-8 without ASCII control characters");
    }
    ++length;
  }
  return length;
}

std::string Normalize(std::string_view password) {
  UErrorCode status = U_ZERO_ERROR;
  const auto* nfc = icu::Normalizer2::getNFCInstance(status);
  if (U_FAILURE(status)) {
    throw std::runtime_error("NFC normalization unavailable");
  }
  const auto normalized =
      nfc->normalize(icu::UnicodeString::fromUTF8(password), status);
  if (U_FAILURE(status)) {
    throw std::runtime_error("password normalization failed");
  }
  std::string result;
  normalized.toUTF8String(result);
  return result;
}

std::string FoldCase(std::string_view value) {
  std::string folded;
  icu::UnicodeString::fromUTF8(value).foldCase().toUTF8String(folded);
  return folded;
}

bool IsCommon(std::string_view password) {
  static constexpr std::string_view kCommonDigests[] = {
#include <auth/application/validation/common_passwords.inc>
  };
  static constexpr std::string_view kExpected[] = {
      "passwordpassword",      "password12345678",
      "123456789012345",       "1234567890123456",
      "qwertyuiopasdfghjkl",   "correct horse battery staple",
      "smirklypassword",       "smirklypassword123",
      "smirklysmirklysmirkly", "smirkly messenger",
      "smirkly12345678"};
  const auto folded = FoldCase(password);
  if (std::ranges::find(kExpected, folded) != std::end(kExpected) ||
      folded.find_first_not_of(' ') == std::string::npos) {
    return true;
  }

  // SHA-256 indexes public blocklist entries only. Account hashes use Argon2id.
  unsigned char digest[SHA256_DIGEST_LENGTH];
  if (!SHA256(reinterpret_cast<const unsigned char*>(folded.data()),
              folded.size(), digest)) {
    throw std::runtime_error("password blocklist check failed");
  }
  constexpr char kHex[] = "0123456789abcdef";
  std::string hex;
  hex.reserve(2 * sizeof(digest));
  for (const auto byte : digest) {
    hex += kHex[byte >> 4];
    hex += kHex[byte & 15];
  }
  return std::ranges::binary_search(kCommonDigests, hex);
}

}  // namespace

PasswordValidator::PasswordValidator(policies::PasswordPolicy policy)
    : policy_(policy) {
  if (policy_.min_length == 0 || policy_.max_length < policy_.min_length ||
      policy_.max_length > policies::kMaxPasswordLength) {
    throw std::invalid_argument("invalid password length policy");
  }
}

std::string PasswordValidator::ValidateAndNormalize(
    std::string_view password) const {
  if (CountCodePoints(password) > policy_.max_length) {
    throw std::invalid_argument("password is too long");
  }
  auto normalized = Normalize(password);
  const auto length = CountCodePoints(normalized);
  if (length < policy_.min_length) {
    throw std::invalid_argument("password must contain at least " +
                                std::to_string(policy_.min_length) +
                                " characters");
  }
  if (length > policy_.max_length) {
    throw std::invalid_argument("password is too long");
  }
  if (IsCommon(normalized)) {
    throw std::invalid_argument(
        "password is too common, choose a unique passphrase");
  }
  return normalized;
}

bool PasswordValidator::MatchesUsername(std::string_view password,
                                        std::string_view username) {
  if (username.empty()) return false;
  const auto folded = FoldCase(password);
  const auto name = FoldCase(username);
  return folded == name || folded == name + "123" || folded == name + "123!" ||
         folded == name + name;
}

void PasswordValidator::ValidateExisting(std::string_view password) {
  if (CountCodePoints(password) > policies::kMaxPasswordLength) {
    throw std::invalid_argument("password is too long");
  }
}

bool VerifyExistingPassword(const ports::PasswordHasher& hasher,
                            std::string_view password, std::string_view hash) {
  const auto normalized = Normalize(password);
  if (hasher.Verify(normalized, hash)) return true;
  // Before NFC was introduced, the original UTF-8 bytes were hashed.
  return password != normalized && hasher.Verify(password, hash);
}

}  // namespace smirkly::auth::application::validation
