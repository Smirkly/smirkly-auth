#include <auth/application/errors/access_token_errors.hpp>
#include <auth/infrastructure/security/jwt/jwt_cpp_token_provider.hpp>

#include <chrono>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <system_error>
#include <type_traits>

#include <jwt/jwt.hpp>
#include <userver/formats/json.hpp>
#include <userver/utest/utest.hpp>

namespace {
using smirkly::auth::application::ports::security::JwtTokenProvider;
using smirkly::auth::domain::SessionId;
using smirkly::auth::domain::TokenFamilyId;
using smirkly::auth::domain::UserId;

using GenerateAccessToken = decltype(&JwtTokenProvider::GenerateAccessToken);
static_assert(std::is_invocable_v<
              GenerateAccessToken, const JwtTokenProvider&, UserId, SessionId,
              std::chrono::system_clock::time_point, std::chrono::seconds>);
static_assert(!std::is_invocable_v<
              GenerateAccessToken, const JwtTokenProvider&, SessionId, UserId,
              std::chrono::system_clock::time_point, std::chrono::seconds>);
static_assert(
    !std::is_invocable_v<GenerateAccessToken, const JwtTokenProvider&, UserId,
                         TokenFamilyId, std::chrono::system_clock::time_point,
                         std::chrono::seconds>);

const UserId kUserId{"7c03fcb2-88a9-482c-a6f1-a95f86210aaa"};
const SessionId kSessionId{"8296d634-a545-4d34-a48b-557b246e8038"};
const TokenFamilyId kTokenFamilyId{"6ac66b0e-ddc0-4116-b098-8f54d8947f58"};

std::filesystem::path ProjectRoot() {
  const auto relative_key_path = std::filesystem::path{
      "third_party/cpp-jwt/examples/rsa_256/jwtRS256.key"};

  auto path = std::filesystem::current_path();
  for (int i = 0; i < 4; ++i) {
    if (std::filesystem::exists(path / relative_key_path)) {
      return path;
    }
    path = path.parent_path();
  }

  throw std::runtime_error(
      "failed to locate project root from test working directory");
}

std::string ReadTextFile(const std::filesystem::path& path) {
  std::ifstream input(path, std::ios::binary);
  if (!input) {
    throw std::runtime_error("failed to open test key: " + path.string());
  }

  std::ostringstream buffer;
  buffer << input.rdbuf();
  return buffer.str();
}

smirkly::auth::infrastructure::security::jwt::JwtCppTokenProvider
MakeProvider() {
  const auto root = ProjectRoot();
  return smirkly::auth::infrastructure::security::jwt::JwtCppTokenProvider({
      .private_key_pem = ReadTextFile(
          root / "third_party/cpp-jwt/examples/rsa_256/jwtRS256.key"),
      .public_key_pem = ReadTextFile(
          root / "third_party/cpp-jwt/examples/rsa_256/jwtRS256.key.pub"),
      .key_id = "test-rs256",
      .issuer = "smirkly-auth-test",
      .audience = "smirkly-api-test",
      .access_ttl = std::chrono::seconds{900},
  });
}

UTEST(JwtCppTokenProvider, GenerateAndParseAccessTokenRs256) {
  auto provider = MakeProvider();

  const auto issued = provider.GenerateAccessToken(
      kUserId, kSessionId, std::chrono::system_clock::now(),
      std::chrono::hours{1});
  EXPECT_EQ(issued.ttl, std::chrono::seconds{900});
  const auto& access_token = issued.token;

  EXPECT_FALSE(access_token.empty());

  const auto claims = provider.ParseAccessToken(access_token);
  EXPECT_EQ(claims.user_id, kUserId);
  EXPECT_EQ(claims.session_id, kSessionId);
}

UTEST(JwtCppTokenProvider, ParsesCompactUuidClaimsAsCanonical) {
  auto provider = MakeProvider();

  const auto access_token =
      provider
          .GenerateAccessToken(UserId{"7c03fcb288a9482ca6f1a95f86210aaa"},
                               SessionId{"8296d634a5454d34a48b557b246e8038"},
                               std::chrono::system_clock::now(),
                               std::chrono::seconds{90})
          .token;

  const auto claims = provider.ParseAccessToken(access_token);
  EXPECT_EQ(claims.user_id, kUserId);
  EXPECT_EQ(claims.session_id, kSessionId);
}

UTEST(JwtCppTokenProvider, BoundsAccessByRemainingSessionLifetime) {
  auto provider = MakeProvider();
  const auto now = std::chrono::system_clock::now();
  const auto issued = provider.GenerateAccessToken(kUserId, kSessionId, now,
                                                   std::chrono::seconds{42});
  EXPECT_EQ(issued.ttl, std::chrono::seconds{42});
  EXPECT_THROW(static_cast<void>(provider.GenerateAccessToken(
                   kUserId, kSessionId, now, std::chrono::seconds::zero())),
               smirkly::auth::application::errors::AuthSessionExpired);
}

UTEST(JwtCppTokenProvider, RejectsLegacyRefreshJwtAsAccessToken) {
  auto provider = MakeProvider();
  const auto key = ReadTextFile(
      ProjectRoot() / "third_party/cpp-jwt/examples/rsa_256/jwtRS256.key");
  ::jwt::jwt_object obj{::jwt::params::algorithm(std::string{"RS256"}),
                        ::jwt::params::secret(key),
                        ::jwt::params::payload({
                            {"sub", kUserId.Value()},
                            {"sid", kSessionId.Value()},
                            {"type", std::string{"refresh"}},
                        })};
  obj.header().add_header("kid", std::string{"test-rs256"});
  const auto now = std::chrono::system_clock::now();
  obj.add_claim("iss", std::string{"smirkly-auth-test"})
      .add_claim("aud", std::string{"smirkly-api-test"})
      .add_claim("fam", kTokenFamilyId.Value())
      .add_claim("iat", now)
      .add_claim("exp", now + std::chrono::hours{1});

  std::error_code ec;
  const auto refresh_token = obj.signature(ec);
  ASSERT_FALSE(ec);
  EXPECT_THROW(static_cast<void>(provider.ParseAccessToken(refresh_token)),
               smirkly::auth::application::errors::InvalidAccessToken);
}

UTEST(JwtCppTokenProvider, PublishesPublicJwks) {
  auto provider = MakeProvider();

  const auto jwks =
      userver::formats::json::FromString(provider.GetPublicJwksJson());
  ASSERT_TRUE(jwks.HasMember("keys"));
  ASSERT_FALSE(jwks["keys"].IsEmpty());

  const auto key = jwks["keys"][0];
  EXPECT_EQ(key["kty"].As<std::string>(), "RSA");
  EXPECT_EQ(key["use"].As<std::string>(), "sig");
  EXPECT_EQ(key["alg"].As<std::string>(), "RS256");
  EXPECT_EQ(key["kid"].As<std::string>(), "test-rs256");
  EXPECT_FALSE(key["n"].As<std::string>().empty());
  EXPECT_EQ(key["e"].As<std::string>(), "AQAB");
}
}  // namespace
