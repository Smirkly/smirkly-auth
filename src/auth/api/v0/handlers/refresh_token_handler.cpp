#include <auth/api/v0/handlers/refresh_token_handler.hpp>

#include <userver/components/component_context.hpp>
#include <userver/formats/json/value_builder.hpp>
#include <userver/server/http/http_status.hpp>

#include <auth/api/v0/auth/refresh_cookie.hpp>
#include <auth/api/v0/utils/auth_error_mapper.hpp>
#include <auth/application/services/authentication_service.hpp>
#include <auth/components/auth_application_component.hpp>
#include <auth/components/auth_http_component.hpp>
#include <auth/infrastructure/http/request_meta_extractor.hpp>

namespace smirkly::auth::api::v0::handlers {
RefreshHandler::RefreshHandler(
    const userver::components::ComponentConfig& config,
    const userver::components::ComponentContext& context)
    : HttpHandlerJsonBase(config, context),
      authentication_service_(
          context.FindComponent<components::AuthApplicationComponent>()
              .GetAuthenticationService()),
      request_meta_extractor_(
          context.FindComponent<smirkly::auth::components::AuthHttpComponent>()
              .GetRequestMetaExtractor()) {}

RefreshHandler::Value RefreshHandler::HandleRequestJsonThrow(
    const HttpRequest& request, const Value&, RequestContext&) const {
  try {
    const application::contracts::RefreshCommand cmd{
        .refresh_token = auth::GetRefreshCookie(request)};
    const auto result = authentication_service_.Refresh(
        cmd, request_meta_extractor_.Extract(request));

    auth::SetRefreshCookie(request, result.refresh_token,
                           result.refresh_token_max_age);

    userver::formats::json::ValueBuilder response;
    response["tokens"]["access_token"] = result.access_token;
    response["session_id"] = result.session_id.Value();

    request.GetHttpResponse().SetStatus(userver::server::http::HttpStatus::kOk);
    return response.ExtractValue();
  } catch (const application::errors::AuthError& e) {
    return utils::AuthErrorResponse(request, e);
  }
}
}  // namespace smirkly::auth::api::v0::handlers
