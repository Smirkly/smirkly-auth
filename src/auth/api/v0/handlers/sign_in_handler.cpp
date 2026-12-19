#include <auth/api/v0/handlers/sign_in_handler.hpp>

#include <userver/components/component_context.hpp>
#include <userver/formats/json/value_builder.hpp>
#include <userver/server/http/http_status.hpp>

#include <auth/api/v0/auth/refresh_cookie.hpp>
#include <auth/api/v0/dto/sign_in_request.hpp>
#include <auth/api/v0/mapping/dto_mappers.hpp>
#include <auth/api/v0/utils/auth_error_mapper.hpp>
#include <auth/api/v0/utils/json_error.hpp>
#include <auth/application/services/authentication_service.hpp>
#include <auth/components/auth_application_component.hpp>
#include <auth/components/auth_http_component.hpp>
#include <auth/infrastructure/http/request_meta_extractor.hpp>

namespace smirkly::auth::api::v0::handlers {
SignInHandler::SignInHandler(
    const userver::components::ComponentConfig& config,
    const userver::components::ComponentContext& context)
    : HttpHandlerJsonBase(config, context),
      authentication_service_(
          context.FindComponent<components::AuthApplicationComponent>()
              .GetAuthenticationService()),
      request_meta_extractor_(
          context.FindComponent<smirkly::auth::components::AuthHttpComponent>()
              .GetRequestMetaExtractor()) {}

SignInHandler::Value SignInHandler::HandleRequestJsonThrow(
    const HttpRequest& request, const Value& body, RequestContext&) const {
  dto::SignInRequest dto;
  try {
    dto = body.As<dto::SignInRequest>();
  } catch (const std::exception&) {
    return utils::BadRequestResponse(request, "auth.sign_in.validation_failed",
                                     "invalid request body");
  }

  try {
    const auto cmd = mapping::ToCommand(dto);
    const auto meta = request_meta_extractor_.Extract(request);

    const auto result = authentication_service_.SignIn(cmd, meta);

    userver::formats::json::ValueBuilder response;

    response["user"]["id"] = result.user.id;
    response["user"]["username"] = result.user.username;

    if (result.user.email) {
      response["user"]["email"] = *result.user.email;
    } else {
      response["user"]["email"] = nullptr;
    }

    if (result.user.phone) {
      response["user"]["phone"] = *result.user.phone;
    } else {
      response["user"]["phone"] = nullptr;
    }

    response["user"]["is_email_verified"] = result.user.is_email_verified;
    response["user"]["is_phone_verified"] = result.user.is_phone_verified;

    response["session_id"] = result.session_id.Value();
    response["tokens"]["access_token"] = result.tokens.access_token;

    auth::SetRefreshCookie(request, result.tokens.refresh_token,
                           result.refresh_token_max_age);

    request.GetHttpResponse().SetHeader(std::string_view{"X-Service-Name"},
                                        std::string{"smirkly-auth"});

    request.GetHttpResponse().SetStatus(userver::server::http::HttpStatus::kOk);
    return response.ExtractValue();
  } catch (const application::errors::AuthError& e) {
    return utils::AuthErrorResponse(request, e);
  }
}
}  // namespace smirkly::auth::api::v0::handlers
