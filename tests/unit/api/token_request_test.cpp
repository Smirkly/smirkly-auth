#include <auth/api/v0/dto/token_request.hpp>

#include <userver/formats/json/serialize.hpp>
#include <userver/utest/utest.hpp>

namespace {
namespace dto = smirkly::auth::api::v0::dto;
using userver::formats::json::FromString;

UTEST(TokenRequest, ParsesThreeScenarios) {
  for (const auto* body : {
           R"({"type":"password","username":"alice","password":"secret"})",
           R"({"type":"password","email":"a@example.com","password":"secret"})",
           R"({"type":"password","phone":"+12025550129","password":"secret"})",
       }) {
    const auto request = dto::ParseTokenRequest(FromString(body));
    ASSERT_TRUE(request);
    EXPECT_TRUE(std::holds_alternative<dto::SignInRequest>(*request));
  }

  const auto refresh =
      dto::ParseTokenRequest(FromString(R"({"type":"refresh_token"})"));
  ASSERT_TRUE(refresh);
  EXPECT_TRUE(std::holds_alternative<dto::RefreshTokenRequest>(*refresh));

  const auto reauth = dto::ParseTokenRequest(
      FromString(R"({"type":"reauthentication","password":"secret"})"));
  ASSERT_TRUE(reauth);
  EXPECT_EQ(std::get<dto::ReauthenticateRequest>(*reauth).password, "secret");
}

UTEST(TokenRequest, RejectsMixedScenarios) {
  for (
      const auto* body : {
          R"({})",
          R"({"type":null})",
          R"({"type":"PASSWORD","username":"alice","password":"secret"})",
          R"({"type":"password","username":"alice","email":null,"password":"secret"})",
          R"({"type":"refresh_token","password":"secret"})",
          R"({"type":"reauthentication","username":"alice","password":"secret"})",
      }) {
    EXPECT_FALSE(dto::ParseTokenRequest(FromString(body))) << body;
  }
}
}  // namespace
