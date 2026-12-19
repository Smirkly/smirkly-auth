#include <auth/api/v0/auth/bearer_token.hpp>

#include <auth/application/errors/access_token_errors.hpp>
#include <auth/application/services/authentication_service.hpp>

namespace smirkly::auth::api::v0::auth {

std::string_view RequireBearerToken(
    const userver::server::http::HttpRequest& request) {
  constexpr std::string_view kPrefix = "Bearer ";
  const std::string_view authorization = request.GetHeader("Authorization");
  if (!authorization.starts_with(kPrefix) ||
      authorization.size() == kPrefix.size()) {
    throw application::errors::MissingAccessToken("missing access token");
  }
  return authorization.substr(kPrefix.size());
}

application::contracts::AuthContext RequireAccessContext(
    const userver::server::http::HttpRequest& request,
    application::services::AuthenticationService& authentication) {
  return authentication.AuthenticateAccessToken(RequireBearerToken(request));
}

}  // namespace smirkly::auth::api::v0::auth
