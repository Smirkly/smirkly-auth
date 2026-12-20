#include <auth/api/v0/handlers/refresh_token_handler.hpp>

#include <userver/components/component_context.hpp>
#include <userver/formats/json/value_builder.hpp>
#include <userver/server/http/http_status.hpp>

#include <auth/api/v0/auth/refresh_cookie.hpp>
#include <auth/api/v0/mapping/dto_mappers.hpp>
#include <auth/api/v0/utils/json_error.hpp>
#include <auth/application/services/authentication_service.hpp>
#include <auth/components/auth_application_component.hpp>
#include <auth/components/auth_http_component.hpp>
#include <auth/components/auth_security_component.hpp>
#include <auth/infrastructure/http/request_meta_extractor.hpp>

namespace smirkly::auth::api::v0::handlers {
RefreshHandler::RefreshHandler(
    const userver::components::ComponentConfig& config,
    const userver::components::ComponentContext& context)
    : AuthJsonHandler(config, context),
      authentication_service_(
          context.FindComponent<components::AuthApplicationComponent>()
              .GetAuthenticationService()),
      request_meta_extractor_(
          context.FindComponent<smirkly::auth::components::AuthHttpComponent>()
              .GetRequestMetaExtractor()),
      access_token_ttl_(
          context.FindComponent<components::AuthSecurityComponent>()
              .GetAccessTokenTtl()) {}

RefreshHandler::Value RefreshHandler::Handle(const HttpRequest& request,
                                             const Value&) const {
  if (request.HasHeader("Sec-Fetch-Site") &&
      request.GetHeader("Sec-Fetch-Site") != "same-origin") {
    request.GetHttpResponse().SetStatus(
        userver::server::http::HttpStatus::kForbidden);
    return utils::ErrorResponse("auth.cross_origin_request",
                                "refresh requires a same-origin request");
  }
  if (!request.RequestBody().empty()) {
    return utils::BadRequestResponse(request, "auth.refresh.unexpected_body",
                                     "refresh requires an empty body");
  }

  const application::contracts::RefreshCommand cmd{
      .refresh_token = auth::GetRefreshCookie(request)};
  const auto result = authentication_service_.Refresh(
      cmd, request_meta_extractor_.Extract(request));

  auth::SetRefreshCookie(request, result.refresh_token,
                         result.refresh_token_max_age);

  userver::formats::json::ValueBuilder response;
  response["tokens"] = mapping::ToTokensDto(result, access_token_ttl_).ToJson();
  response["session_id"] = result.session_id.Value();

  request.GetHttpResponse().SetStatus(userver::server::http::HttpStatus::kOk);
  return response.ExtractValue();
}
}  // namespace smirkly::auth::api::v0::handlers
