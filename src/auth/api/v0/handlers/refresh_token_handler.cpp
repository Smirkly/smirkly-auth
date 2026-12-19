#include <auth/api/v0/handlers/refresh_token_handler.hpp>

#include <userver/components/component_context.hpp>
#include <userver/http/common_headers.hpp>
#include <userver/server/handlers/exceptions.hpp>
#include <userver/server/http/http_response_cookie.hpp>

#include <auth/api/v0/utils/auth_error_mapper.hpp>
#include <auth/api/v0/utils/json_error.hpp>
#include <auth/components/auth_application_component.hpp>
#include <auth/components/auth_http_component.hpp>
#include <auth/infra/http/request_meta_extractor.hpp>
#include <auth/services/usecases/authentication_service.hpp>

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
    const auto refresh_token = request.GetCookie("refresh_token");
    if (refresh_token.empty()) {
      request.GetHttpResponse().SetStatus(
          userver::server::http::HttpStatus::kUnauthorized);
      return utils::ErrorResponse("auth.invalid_refresh_token",
                                  "invalid refresh token");
    }

    const auto meta = request_meta_extractor_.Extract(request);

    const services::contracts::RefreshCommand cmd = {
        .refresh_token = std::string{refresh_token}};

    const auto result = authentication_service_.Refresh(cmd, meta);

    request.GetHttpResponse().SetCookie(
        userver::server::http::Cookie("refresh_token", result.refresh_token)
            .SetHttpOnly()
            .SetSecure()
            .SetPath("/auth/v0/refresh")
            .SetSameSite("Strict")
            .SetMaxAge(result.refresh_token_max_age));

    userver::formats::json::ValueBuilder response;
    response["tokens"]["access_token"] = result.access_token;
    response["session_id"] = result.session_id;

    request.GetHttpResponse().SetStatus(userver::server::http::HttpStatus::kOk);
    return response.ExtractValue();
  } catch (const services::errors::AuthError& e) {
    return utils::AuthErrorResponse(request, e);
  }
}
}  // namespace smirkly::auth::api::v0::handlers
