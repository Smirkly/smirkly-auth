#include <auth/infrastructure/security/factor_security.hpp>

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <array>
#include <auth/application/errors/sign_in_errors.hpp>
#include <chrono>
#include <memory>
#include <stdexcept>

namespace smirkly::auth::infrastructure::security {
namespace {
using Bytes = unsigned char;
using Seed = std::array<Bytes, 20>;
using Key = std::array<Bytes, 32>;
constexpr size_t kNonce = 12;
constexpr size_t kTag = 16;
using Envelope = std::array<Bytes, kNonce + Seed{}.size() + kTag>;

void Check(bool ok) {
  if (!ok)
    throw application::errors::MfaUnavailable("authenticator unavailable");
}

template <class T>
T Decode(std::string_view hex) {
  T result{};
  Check(hex.size() == result.size() * 2);
  for (size_t i = 0; i < result.size(); ++i) {
    const auto high = OPENSSL_hexchar2int(hex[2 * i]);
    const auto low = OPENSSL_hexchar2int(hex[2 * i + 1]);
    Check(high >= 0 && low >= 0);
    result[i] = static_cast<Bytes>(high * 16 + low);
  }
  return result;
}

std::string Encode(const Envelope& bytes) {
  static constexpr char alphabet[] = "0123456789abcdef";
  std::string hex;
  for (auto b : bytes) {
    hex += alphabet[b >> 4];
    hex += alphabet[b & 15];
  }
  return hex;
}

// RFC 4648, 160 bits, no padding needed.
std::string Base32(const Seed& seed) {
  static constexpr char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  std::string encoded;
  unsigned bits = 0, count = 0;
  for (auto byte : seed) {
    bits = (bits << 8) | byte;
    count += 8;
    while (count >= 5) {
      count -= 5;
      encoded += alphabet[(bits >> count) & 31];
    }
  }
  return encoded;
}

// AES-GCM authenticates both the seed and its owner. Store nonce || ciphertext
// || tag.
void Crypt(Seed& seed, Envelope& blob, std::string_view key,
           const std::string& owner, bool encrypt) {
  auto raw_key = Decode<Key>(key);
  std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)> ctx(
      EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
  auto* nonce = blob.data();
  auto* ciphertext = nonce + kNonce;
  auto* tag = ciphertext + seed.size();
  Check(ctx && EVP_CipherInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr,
                                 raw_key.data(), nonce, encrypt) == 1);
  OPENSSL_cleanse(raw_key.data(), raw_key.size());
  int length = 0;
  Check(EVP_CipherUpdate(ctx.get(), nullptr, &length,
                         reinterpret_cast<const Bytes*>(owner.data()),
                         static_cast<int>(owner.size())) == 1);
  Check(EVP_CipherUpdate(ctx.get(), encrypt ? ciphertext : seed.data(), &length,
                         encrypt ? seed.data() : ciphertext,
                         static_cast<int>(seed.size())) == 1 &&
        length == static_cast<int>(seed.size()));
  if (!encrypt)
    Check(EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_TAG, kTag, tag) == 1);
  std::array<Bytes, EVP_MAX_BLOCK_LENGTH> tail{};
  Check(EVP_CipherFinal_ex(ctx.get(), tail.data(), &length) == 1 &&
        length == 0);
  if (encrypt)
    Check(EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_GET_TAG, kTag, tag) == 1);
}

std::string Totp(const Seed& seed, std::uint64_t step) {
  std::array<Bytes, 8> counter{};
  for (auto it = counter.rbegin(); it != counter.rend(); ++it) {
    *it = static_cast<Bytes>(step);
    step >>= 8;
  }
  std::array<Bytes, EVP_MAX_MD_SIZE> mac{};
  unsigned length = 0;
  Check(HMAC(EVP_sha1(), seed.data(), seed.size(), counter.data(),
             counter.size(), mac.data(), &length) &&
        length == 20);
  auto offset = mac[19] & 15;
  unsigned value = mac[offset] & 127;
  for (int i = 1; i <= 3; ++i) value = value * 256 + mac[offset + i];
  return std::to_string(1000000 + value % 1000000).substr(1);
}
}  // namespace

application::ports::security::TotpSeed FactorSecurity::Generate(
    const domain::UserId& owner) const {
  Seed seed{};
  Envelope blob{};
  Check(RAND_priv_bytes(seed.data(), seed.size()) == 1 &&
        RAND_bytes(blob.data(), kNonce) == 1);
  Crypt(seed, blob, key_.GetUnderlying(), owner.Value(), true);
  auto secret = Base32(seed);
  OPENSSL_cleanse(seed.data(), seed.size());
  return {std::move(secret), Encode(blob)};
}

std::optional<std::int64_t> FactorSecurity::Match(
    const domain::UserId& owner, const std::string& sealed,
    const std::string& code) const {
  if (code.size() != 6) return std::nullopt;
  Seed seed{};
  auto blob = Decode<Envelope>(sealed);
  Crypt(seed, blob, key_.GetUnderlying(), owner.Value(), false);
  const auto step = std::chrono::duration_cast<std::chrono::seconds>(
                        std::chrono::system_clock::now().time_since_epoch())
                        .count() /
                    30;
  std::optional<std::int64_t> matched;
  for (auto candidate = step - 1; candidate <= step + 1; ++candidate)
    if (CRYPTO_memcmp(Totp(seed, candidate).data(), code.data(), 6) == 0)
      matched = candidate;
  OPENSSL_cleanse(seed.data(), seed.size());
  return matched;
}
}  // namespace smirkly::auth::infrastructure::security
