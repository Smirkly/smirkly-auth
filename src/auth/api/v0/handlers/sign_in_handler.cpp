#include <auth/api/v0/handlers/sign_in_handler.hpp>

#include <userver/components/component_context.hpp>
#include <userver/server/http/http_status.hpp>

#include <auth/api/v0/auth/refresh_cookie.hpp>
#include <auth/api/v0/dto/sign_in_request.hpp>
#include <auth/api/v0/mapping/dto_mappers.hpp>
#include <auth/api/v0/utils/json_error.hpp>
#include <auth/api/v0/utils/json_request.hpp>
#include <auth/application/services/authentication_service.hpp>
#include <auth/components/auth_application_component.hpp>
#include <auth/components/auth_http_component.hpp>
#include <auth/infrastructure/http/request_meta_extractor.hpp>

namespace smirkly::auth::api::v0::handlers {
SignInHandler::SignInHandler(
    const userver::components::ComponentConfig& config,
    const userver::components::ComponentContext& context)
    : AuthJsonHandler(config, context),
      authentication_service_(
          context.FindComponent<components::AuthApplicationComponent>()
              .GetAuthenticationService()),
      request_meta_extractor_(
          context.FindComponent<smirkly::auth::components::AuthHttpComponent>()
              .GetRequestMetaExtractor()) {}

SignInHandler::Value SignInHandler::Handle(const HttpRequest& request,
                                           const Value& body) const {
  const auto input = utils::TryParseRequest<dto::SignInRequest>(body);
  if (!input) {
    return utils::BadRequestResponse(request, "auth.sign_in.validation_failed",
                                     "invalid request body");
  }

  const auto cmd = mapping::ToCommand(*input);
  const auto meta = request_meta_extractor_.Extract(request);

  const auto result = authentication_service_.SignIn(cmd, meta);

  auth::SetRefreshCookie(request, result.tokens.refresh_token,
                         result.refresh_token_max_age);

  request.GetHttpResponse().SetHeader(std::string_view{"X-Service-Name"},
                                      std::string{"smirkly-auth"});

  request.GetHttpResponse().SetStatus(userver::server::http::HttpStatus::kOk);
  return mapping::ToSessionJson(result);
}
}  // namespace smirkly::auth::api::v0::handlers
