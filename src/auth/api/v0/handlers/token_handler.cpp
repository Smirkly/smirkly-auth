#include <auth/api/v0/handlers/token_handler.hpp>

#include <userver/components/component_context.hpp>
#include <userver/server/http/http_status.hpp>

#include <auth/api/v0/auth/bearer_token.hpp>
#include <auth/api/v0/auth/refresh_cookie.hpp>
#include <auth/api/v0/dto/token_request.hpp>
#include <auth/api/v0/mapping/dto_mappers.hpp>
#include <auth/api/v0/utils/json_error.hpp>
#include <auth/application/errors/access_token_errors.hpp>
#include <auth/application/errors/refresh_errors.hpp>
#include <auth/application/services/authentication_service.hpp>
#include <auth/components/auth_application_component.hpp>
#include <auth/components/auth_http_component.hpp>
#include <auth/infrastructure/http/request_meta_extractor.hpp>

namespace smirkly::auth::api::v0::handlers {

TokenHandler::TokenHandler(const userver::components::ComponentConfig& config,
                           const userver::components::ComponentContext& context)
    : AuthJsonHandler(config, context),
      authentication_service_(
          context.FindComponent<components::AuthApplicationComponent>()
              .GetAuthenticationService()),
      request_meta_extractor_(
          context.FindComponent<components::AuthHttpComponent>()
              .GetRequestMetaExtractor()) {}

TokenHandler::Value TokenHandler::Handle(const HttpRequest& request,
                                         const Value& body) const {
  const auto input = dto::ParseTokenRequest(body);
  if (!input) {
    return utils::BadRequestResponse(request, "auth.token.validation_failed",
                                     "invalid token request body");
  }
  const auto meta = request_meta_extractor_.Extract(request);
  if (const auto* sign_in = std::get_if<dto::SignInRequest>(&*input)) {
    const auto result =
        authentication_service_.SignIn(mapping::ToCommand(*sign_in), meta);
    auth::SetRefreshCookie(request, result.tokens.refresh_token,
                           result.refresh_token_max_age);
    request.GetHttpResponse().SetHeader(std::string_view{"X-Service-Name"},
                                        std::string{"smirkly-auth"});
    return mapping::ToSessionJson(result);
  }

  const auto result = [&] {
    if (const auto* reauth = std::get_if<dto::ReauthenticateRequest>(&*input)) {
      const auto context =
          auth::RequireAccessContext(request, authentication_service_);
      return authentication_service_.Reauthenticate(context, reauth->password,
                                                    meta);
    }
    return authentication_service_.Refresh(
        {.refresh_token = auth::GetRefreshCookie(request)}, meta);
  };

  if (std::holds_alternative<dto::RefreshTokenRequest>(*input) &&
      request.HasHeader("Sec-Fetch-Site") &&
      request.GetHeader("Sec-Fetch-Site") != "same-origin") {
    request.GetHttpResponse().SetStatus(
        userver::server::http::HttpStatus::kForbidden);
    return utils::ErrorResponse("auth.cross_origin_request",
                                "refresh requires a same-origin request");
  }
  const auto rotated = result();
  auth::SetRefreshCookie(request, rotated.refresh_token,
                         rotated.refresh_token_max_age);
  return mapping::ToSessionJson(rotated);
}

}  // namespace smirkly::auth::api::v0::handlers
