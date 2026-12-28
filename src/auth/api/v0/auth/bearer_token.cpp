#include <auth/api/v0/auth/bearer_token.hpp>

#include <userver/utils/str_icase.hpp>

#include <auth/application/errors/access_token_errors.hpp>
#include <auth/application/services/authentication_service.hpp>

namespace smirkly::auth::api::v0::auth {

std::string_view ExtractBearerToken(
    const userver::server::http::HttpRequest& request) {
  constexpr std::string_view kPrefix = "Bearer ";
  const std::string_view authorization = request.GetHeader("Authorization");
  const auto token_start = authorization.find_first_not_of(' ', kPrefix.size());
  if (!userver::utils::StrIcaseEqual{}(authorization.substr(0, kPrefix.size()),
                                       kPrefix) ||
      token_start == std::string_view::npos) {
    return {};
  }
  return authorization.substr(token_start);
}

std::string_view RequireBearerToken(
    const userver::server::http::HttpRequest& request) {
  const auto token = ExtractBearerToken(request);
  if (token.empty()) {
    throw application::errors::MissingAccessToken("missing access token");
  }
  return token;
}

application::contracts::AuthContext RequireAccessContext(
    const userver::server::http::HttpRequest& request,
    application::services::AuthenticationService& authentication) {
  return authentication.AuthenticateAccessToken(RequireBearerToken(request));
}

}  // namespace smirkly::auth::api::v0::auth
