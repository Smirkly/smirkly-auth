#include <auth/api/v0/handlers/change_password_handler.hpp>

#include <utility>

#include <userver/components/component_context.hpp>
#include <userver/server/http/http_status.hpp>

#include <auth/api/v0/auth/bearer_token.hpp>
#include <auth/api/v0/auth/refresh_cookie.hpp>
#include <auth/api/v0/utils/auth_error_mapper.hpp>
#include <auth/api/v0/utils/json_error.hpp>
#include <auth/api/v0/utils/json_request.hpp>
#include <auth/application/contracts/change_password.hpp>
#include <auth/application/services/authentication_service.hpp>
#include <auth/application/services/password_service.hpp>
#include <auth/components/auth_application_component.hpp>

namespace smirkly::auth::api::v0::handlers {
ChangePasswordHandler::ChangePasswordHandler(
    const userver::components::ComponentConfig& config,
    const userver::components::ComponentContext& context)
    : HttpHandlerJsonBase(config, context),
      authentication_service_(
          context.FindComponent<components::AuthApplicationComponent>()
              .GetAuthenticationService()),
      password_service_(
          context.FindComponent<components::AuthApplicationComponent>()
              .GetPasswordService()) {}

ChangePasswordHandler::Value ChangePasswordHandler::HandleRequestJsonThrow(
    const HttpRequest& request, const Value& body, RequestContext&) const {
  try {
    const auto access_token = auth::RequireBearerToken(request);
    auto current_password = utils::GetString(body, "current_password");
    auto new_password = utils::GetString(body, "new_password");
    if (!current_password || !new_password) {
      return utils::BadRequestResponse(
          request, "auth.change_password.validation_failed",
          "current_password and new_password are required");
    }

    const auto context =
        authentication_service_.AuthenticateAccessToken(access_token);
    password_service_.ChangePassword(
        context, application::contracts::ChangePasswordCommand{
                     .current_password = std::move(*current_password),
                     .new_password = std::move(*new_password),
                 });
    auth::ClearRefreshCookie(request);

    request.GetHttpResponse().SetStatus(
        userver::server::http::HttpStatus::kNoContent);
    return {};
  } catch (const application::errors::AuthError& e) {
    return utils::AuthErrorResponse(request, e);
  }
}
}  // namespace smirkly::auth::api::v0::handlers
