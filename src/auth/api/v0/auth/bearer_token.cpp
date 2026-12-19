#include <auth/api/v0/auth/bearer_token.hpp>

#include <auth/api/v0/utils/auth_error_mapper.hpp>
#include <auth/services/errors/access_token_errors.hpp>
#include <auth/services/usecases/authentication_service.hpp>

namespace smirkly::auth::api::v0::auth {

std::string_view RequireBearerToken(
    const userver::server::http::HttpRequest& request) {
  constexpr std::string_view kPrefix = "Bearer ";
  const std::string_view authorization = request.GetHeader("Authorization");
  if (!authorization.starts_with(kPrefix) ||
      authorization.size() == kPrefix.size()) {
    throw services::errors::MissingAccessToken("missing access token");
  }
  return authorization.substr(kPrefix.size());
}

userver::formats::json::Value WithAccessContext(
    const userver::server::http::HttpRequest& request,
    services::usecases::AuthenticationService& authentication,
    AuthenticatedHandler handle) {
  try {
    const auto context =
        authentication.AuthenticateAccessToken(RequireBearerToken(request));
    return handle(context);
  } catch (const services::errors::AuthError& e) {
    return utils::AuthErrorResponse(request, e);
  }
}

}  // namespace smirkly::auth::api::v0::auth
