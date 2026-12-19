#include <auth/api/v0/handlers/password_reset_request_handler.hpp>

#include <userver/components/component_context.hpp>

#include <auth/api/v0/utils/json_error.hpp>
#include <auth/api/v0/utils/json_request.hpp>
#include <auth/application/contracts/password_reset.hpp>
#include <auth/application/services/password_service.hpp>
#include <auth/components/auth_application_component.hpp>
#include <auth/components/auth_http_component.hpp>
#include <auth/infrastructure/http/request_meta_extractor.hpp>

namespace smirkly::auth::api::v0::handlers {

PasswordResetRequestHandler::PasswordResetRequestHandler(
    const userver::components::ComponentConfig& config,
    const userver::components::ComponentContext& context)
    : AuthJsonHandler(config, context),
      password_service_(
          context.FindComponent<components::AuthApplicationComponent>()
              .GetPasswordService()),
      request_meta_extractor_(
          context.FindComponent<components::AuthHttpComponent>()
              .GetRequestMetaExtractor()) {}

PasswordResetRequestHandler::Value PasswordResetRequestHandler::Handle(
    const HttpRequest& request, const Value& body) const {
  const auto email = utils::GetString(body, "email");
  if (!email || !utils::IsValidEmailShape(*email)) {
    return utils::BadRequestResponse(request,
                                     "auth.password_reset.validation_failed",
                                     "invalid email format");
  }

  password_service_.RequestReset(
      application::contracts::RequestPasswordResetCommand{.email = *email},
      request_meta_extractor_.Extract(request));

  return NoContent(request);
}

}  // namespace smirkly::auth::api::v0::handlers
