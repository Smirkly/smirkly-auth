#include <auth/infrastructure/security/jwt/jwt_cpp_token_provider.hpp>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <set>
#include <stdexcept>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <jwt/jwt.hpp>
#include <userver/formats/json.hpp>
#include <userver/utils/boost_uuid4.hpp>

#include <auth/application/errors/access_token_errors.hpp>

namespace smirkly::auth::infrastructure::security::jwt {
namespace {
constexpr std::string_view kAccessTokenType = "access";
constexpr std::string_view kIssuerClaim = "iss";
constexpr std::string_view kAudienceClaim = "aud";
constexpr std::string_view kSubjectClaim = "sub";
constexpr std::string_view kSessionIdClaim = "sid";
constexpr std::string_view kTokenTypeClaim = "type";
constexpr std::string_view kKeyIdHeader = "kid";
constexpr std::string_view kAlgorithm = "RS256";

template <typename Id>
Id ReadUuidClaim(const ::jwt::jwt_payload& payload, std::string_view name) {
  const auto uuid = payload.get_claim_value<std::string>(std::string{name});
  return Id{USERVER_NAMESPACE::utils::ToString(
      USERVER_NAMESPACE::utils::BoostUuidFromString(uuid))};
}

std::string Base64UrlEncode(const std::vector<unsigned char>& bytes) {
  if (bytes.empty()) {
    return {};
  }

  const auto encoded_size = 4 * ((bytes.size() + 2) / 3);
  std::string encoded(encoded_size, '\0');

  const auto written =
      EVP_EncodeBlock(reinterpret_cast<unsigned char*>(encoded.data()),
                      bytes.data(), static_cast<int>(bytes.size()));
  if (written < 0) {
    throw std::runtime_error("failed to base64-encode RSA public key");
  }

  encoded.resize(static_cast<std::size_t>(written));
  for (char& c : encoded) {
    if (c == '+') {
      c = '-';
    } else if (c == '/') {
      c = '_';
    }
  }

  while (!encoded.empty() && encoded.back() == '=') {
    encoded.pop_back();
  }

  return encoded;
}

std::vector<unsigned char> ToBytes(const BIGNUM& bn) {
  const auto size = BN_num_bytes(&bn);
  if (size <= 0) {
    throw std::runtime_error("invalid RSA public key integer");
  }

  std::vector<unsigned char> bytes(static_cast<std::size_t>(size));
  BN_bn2bin(&bn, bytes.data());
  return bytes;
}

struct RsaPublicNumbers final {
  std::string modulus;
  std::string exponent;
};

RsaPublicNumbers ExtractRsaPublicNumbers(const std::string& public_key_pem,
                                         const std::string* private_key) {
  using BioPtr = std::unique_ptr<BIO, decltype(&BIO_free)>;
  using PkeyPtr = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
  using BnPtr = std::unique_ptr<BIGNUM, decltype(&BN_free)>;

  BioPtr bio(BIO_new_mem_buf(public_key_pem.data(),
                             static_cast<int>(public_key_pem.size())),
             BIO_free);
  if (!bio) {
    throw std::runtime_error("failed to allocate BIO for JWT public key");
  }

  PkeyPtr pkey(PEM_read_bio_PUBKEY(bio.get(), nullptr, nullptr, nullptr),
               EVP_PKEY_free);
  if (!pkey || !EVP_PKEY_is_a(pkey.get(), "RSA")) {
    throw std::runtime_error("JWT public key must be an RSA PEM public key");
  }
  if (private_key) {
    BioPtr input(BIO_new_mem_buf(private_key->data(),
                                 static_cast<int>(private_key->size())),
                 BIO_free);
    if (!input) throw std::runtime_error("unable to read signing key");
    auto no_prompt = [](char*, int, int, void*) { return 0; };
    PkeyPtr signing(
        PEM_read_bio_PrivateKey(input.get(), nullptr, no_prompt, nullptr),
        EVP_PKEY_free);
    if (!signing || EVP_PKEY_eq(signing.get(), pkey.get()) != 1) {
      throw std::runtime_error("JWT signing key mismatch");
    }
  }

  BIGNUM* raw_n = nullptr;
  BIGNUM* raw_e = nullptr;
  if (EVP_PKEY_get_bn_param(pkey.get(), OSSL_PKEY_PARAM_RSA_N, &raw_n) != 1 ||
      EVP_PKEY_get_bn_param(pkey.get(), OSSL_PKEY_PARAM_RSA_E, &raw_e) != 1) {
    if (raw_n) BN_free(raw_n);
    if (raw_e) BN_free(raw_e);
    throw std::runtime_error(
        "failed to read RSA public numbers from JWT public key");
  }

  BnPtr n(raw_n, BN_free);
  BnPtr e(raw_e, BN_free);

  return {.modulus = Base64UrlEncode(ToBytes(*n)),
          .exponent = Base64UrlEncode(ToBytes(*e))};
}

std::string BuildPublicJwksJson(const JwtConfig& config) {
  userver::formats::json::ValueBuilder keys(
      userver::formats::json::Type::kArray);
  std::set<std::string> ids;
  std::set<std::string> moduli;
  const auto append = [&](const std::string& id, const std::string& pem,
                          const std::string* signing_key) {
    if (id.empty() || id.size() > 80 ||
        id.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVW"
                             "XYZ0123456789._-") != std::string::npos) {
      throw std::runtime_error("invalid JWT key id");
    }
    if (!ids.emplace(id).second) {
      throw std::runtime_error("duplicate JWT key id");
    }
    const auto numbers = ExtractRsaPublicNumbers(pem, signing_key);
    if (!moduli.emplace(numbers.modulus).second) {
      throw std::runtime_error("duplicate JWT public key");
    }
    userver::formats::json::ValueBuilder key;
    key["kty"] = "RSA";
    key["use"] = "sig";
    key["kid"] = id;
    key["alg"] = std::string{kAlgorithm};
    key["n"] = numbers.modulus;
    key["e"] = numbers.exponent;

    keys.PushBack(key.ExtractValue());
  };
  append(config.key_id, config.public_key_pem, &config.private_key_pem);
  for (const auto& key : config.verification_keys) {
    append(key.key_id, key.public_key_pem, nullptr);
  }

  userver::formats::json::ValueBuilder jwks;
  jwks["keys"] = keys.ExtractValue();
  return userver::formats::json::ToString(jwks.ExtractValue());
}

void ValidateConfig(const JwtConfig& config) {
  if (config.private_key_pem.empty()) {
    throw std::runtime_error(
        "jwt.private-key-path points to an empty private key");
  }
  if (config.public_key_pem.empty()) {
    throw std::runtime_error(
        "jwt.public-key-path points to an empty public key");
  }
  if (config.key_id.empty()) {
    throw std::runtime_error("jwt.key-id must not be empty");
  }
  if (config.issuer.empty()) {
    throw std::runtime_error("jwt.issuer must not be empty");
  }
  if (config.audience.empty()) {
    throw std::runtime_error("jwt.audience must not be empty");
  }
  if (config.access_ttl <= std::chrono::seconds{0}) {
    throw std::runtime_error("jwt.access-token-ttl-seconds must be positive");
  }
}
}  // namespace

JwtCppTokenProvider::JwtCppTokenProvider(JwtConfig config)
    : config_(std::move(config)) {
  ValidateConfig(config_);
  public_jwks_json_ = BuildPublicJwksJson(config_);
}

application::ports::security::IssuedAccessToken
JwtCppTokenProvider::GenerateAccessToken(
    const domain::UserId& user_id, const domain::SessionId& session_id,
    std::chrono::system_clock::time_point issued_at,
    std::chrono::seconds max_age) const {
  const auto ttl = std::min(config_.access_ttl, max_age);
  if (ttl <= std::chrono::seconds::zero()) {
    throw application::errors::AuthSessionExpired("session expired");
  }

  ::jwt::jwt_object obj{::jwt::params::algorithm(std::string{kAlgorithm}),
                        ::jwt::params::secret(config_.private_key_pem),
                        ::jwt::params::payload({
                            {"sub", user_id.Value()},
                            {"sid", session_id.Value()},
                            {"type", std::string{kAccessTokenType}},
                        })};
  obj.header().add_header(std::string{kKeyIdHeader}, config_.key_id);

  obj.add_claim("iss", config_.issuer)
      .add_claim("aud", config_.audience)
      .add_claim("iat", issued_at)
      .add_claim("exp", issued_at + ttl);

  std::error_code ec;
  auto token = obj.signature(ec);
  if (ec) {
    throw std::runtime_error("failed to sign JWT with RSA key: " +
                             ec.message());
  }

  return {.token = std::move(token), .ttl = ttl};
}

application::ports::security::AccessTokenClaims
JwtCppTokenProvider::ParseAccessToken(std::string_view access_token) const {
  try {
    // The untrusted header only selects a local key. Verify the complete
    // input and recheck kid before consulting any claims.
    const auto dot = access_token.find('.');
    if (dot == 0 || dot == std::string_view::npos || dot > 2048) {
      throw application::errors::InvalidAccessToken("invalid access token");
    }
    const ::jwt::jwt_header header{
        ::jwt::string_view{access_token.data(), dot}};
    const auto kid = header.create_json_obj().at("kid").get<std::string>();
    const auto* public_key = &config_.public_key_pem;
    if (kid != config_.key_id) {
      const auto& keys = config_.verification_keys;
      const auto it =
          std::find_if(keys.begin(), keys.end(),
                       [&](const auto& key) { return key.key_id == kid; });
      if (it == keys.end()) {
        throw application::errors::InvalidAccessToken("invalid access token");
      }
      public_key = &it->public_key_pem;
    }
    auto decoded = ::jwt::decode(
        std::string(access_token), ::jwt::params::algorithms({kAlgorithm}),
        ::jwt::params::secret(*public_key), ::jwt::params::verify(true),
        ::jwt::params::issuer(config_.issuer),
        ::jwt::params::aud(config_.audience));

    const auto header_json = decoded.header().create_json_obj();
    const auto key_id =
        header_json.at(std::string{kKeyIdHeader}).get<std::string>();
    if (key_id != kid) {
      throw application::errors::InvalidAccessToken("invalid access token");
    }

    const auto issuer = decoded.payload().get_claim_value<std::string>(
        std::string{kIssuerClaim});
    if (issuer != config_.issuer) {
      throw application::errors::InvalidAccessToken("invalid access token");
    }

    const auto audience = decoded.payload().get_claim_value<std::string>(
        std::string{kAudienceClaim});
    if (audience != config_.audience) {
      throw application::errors::InvalidAccessToken("invalid access token");
    }

    const auto token_type = decoded.payload().get_claim_value<std::string>(
        std::string{kTokenTypeClaim});
    if (token_type != kAccessTokenType) {
      throw application::errors::InvalidAccessToken("invalid access token");
    }

    std::chrono::sys_seconds expires_at{};
    if (decoded.has_claim(::jwt::registered_claims::expiration)) {
      expires_at = std::chrono::sys_seconds{
          std::chrono::seconds{decoded.payload().get_claim_value<std::int64_t>(
              ::jwt::registered_claims::expiration)}};
    }

    return {
        .user_id =
            ReadUuidClaim<domain::UserId>(decoded.payload(), kSubjectClaim),
        .session_id = ReadUuidClaim<domain::SessionId>(decoded.payload(),
                                                       kSessionIdClaim),
        .expires_at = expires_at,
    };
  } catch (const application::errors::InvalidAccessToken&) {
    throw;
  } catch (const std::exception&) {
    throw application::errors::InvalidAccessToken("invalid access token");
  }
}

const std::string& JwtCppTokenProvider::GetPublicJwksJson() const noexcept {
  return public_jwks_json_;
}

}  // namespace smirkly::auth::infrastructure::security::jwt
