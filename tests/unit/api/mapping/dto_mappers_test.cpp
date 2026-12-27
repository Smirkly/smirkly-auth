#include <auth/api/v0/mapping/dto_mappers.hpp>

#include <chrono>
#include <cstdint>

#include <userver/utest/utest.hpp>

namespace {

UTEST(DtoMappers, MapsUserVerificationFlags) {
  smirkly::auth::domain::entities::User user;
  user.id = "7c03fcb2-88a9-482c-a6f1-a95f86210aaa";
  user.username = "verified_user";
  user.password = "password-hash";
  user.is_email_verified = true;
  user.is_phone_verified = true;

  const auto dto = smirkly::auth::api::v0::mapping::ToUserDto(user);

  EXPECT_TRUE(dto.is_email_verified);
  EXPECT_TRUE(dto.is_phone_verified);
}

UTEST(DtoMappers, SessionJsonUsesIssuedLifetimeAndRedactsSecrets) {
  using namespace std::chrono;
  using namespace smirkly::auth;
  const auto authenticated_at = system_clock::time_point{milliseconds{1234567}};
  const auto deadline = authenticated_at + days{30};
  application::contracts::SignInResult sign_in{
      .user = {},
      .tokens = {"access", "secret"},
      .session_id = domain::SessionId{"session"},
      .refresh_token_max_age = days{30},
      .access_token_ttl = seconds{900},
      .authenticated_at = authenticated_at,
      .absolute_expires_at = deadline,
  };
  sign_in.user.password = "sensitive";
  const auto initial = api::v0::mapping::ToSessionJson(sign_in);
  EXPECT_EQ(initial["authenticated_at"].As<std::int64_t>(), 1234);
  EXPECT_EQ(initial["tokens"]["expires_in"].As<int>(), 900);
  EXPECT_FALSE(initial["user"].HasMember("password"));
  EXPECT_FALSE(initial["tokens"].HasMember("refresh_token"));

  const auto rotated =
      api::v0::mapping::ToSessionJson(application::contracts::RefreshResult{
          .access_token = "replacement",
          .refresh_token = "rotated-secret",
          .session_id = domain::SessionId{"rotated"},
          .refresh_token_max_age = seconds{42},
          .access_token_ttl = seconds{42},
          .authenticated_at = authenticated_at,
          .absolute_expires_at = deadline,
      });
  EXPECT_EQ(rotated["authenticated_at"].As<std::int64_t>(), 1234);
  EXPECT_EQ(rotated["absolute_expires_at"].As<std::int64_t>(), 1234 + 2592000);
  EXPECT_EQ(rotated["tokens"]["expires_in"].As<int>(), 42);
  EXPECT_FALSE(rotated.HasMember("user"));
  EXPECT_FALSE(rotated.HasMember("refresh_token"));
  EXPECT_FALSE(rotated["tokens"].HasMember("refresh_token"));
}

}  // namespace
