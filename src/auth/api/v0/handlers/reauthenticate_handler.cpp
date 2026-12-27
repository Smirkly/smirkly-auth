#include <auth/api/v0/handlers/reauthenticate_handler.hpp>

#include <userver/components/component_context.hpp>
#include <userver/server/http/http_status.hpp>

#include <auth/api/v0/auth/bearer_token.hpp>
#include <auth/api/v0/auth/refresh_cookie.hpp>
#include <auth/api/v0/mapping/dto_mappers.hpp>
#include <auth/api/v0/utils/json_error.hpp>
#include <auth/api/v0/utils/json_request.hpp>
#include <auth/application/services/authentication_service.hpp>
#include <auth/components/auth_application_component.hpp>
#include <auth/components/auth_http_component.hpp>
#include <auth/infrastructure/http/request_meta_extractor.hpp>

namespace smirkly::auth::api::v0::handlers {
ReauthenticateHandler::ReauthenticateHandler(
    const userver::components::ComponentConfig& config,
    const userver::components::ComponentContext& context)
    : AuthJsonHandler(config, context,
                      utils::AuthErrorContext::kReauthenticate),
      authentication_service_(
          context.FindComponent<components::AuthApplicationComponent>()
              .GetAuthenticationService()),
      request_meta_extractor_(
          context.FindComponent<smirkly::auth::components::AuthHttpComponent>()
              .GetRequestMetaExtractor()) {}

ReauthenticateHandler::Value ReauthenticateHandler::Handle(
    const HttpRequest& request, const Value& body) const {
  const auto context =
      auth::RequireAccessContext(request, authentication_service_);
  const auto password = utils::GetString(body, "password");
  if (!password || body.GetSize() != 1) {
    return utils::BadRequestResponse(request, "auth.sign_in.validation_failed",
                                     "expected only a password string");
  }

  const auto result = authentication_service_.Reauthenticate(
      context, *password, request_meta_extractor_.Extract(request));
  auth::SetRefreshCookie(request, result.refresh_token,
                         result.refresh_token_max_age);
  request.GetHttpResponse().SetStatus(userver::server::http::HttpStatus::kOk);
  return mapping::ToSessionJson(result);
}
}  // namespace smirkly::auth::api::v0::handlers
