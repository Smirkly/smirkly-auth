#include <auth/api/v0/handlers/sessions_revoke_all_handler.hpp>

#include <userver/components/component_context.hpp>

#include <auth/api/v0/auth/bearer_token.hpp>
#include <auth/api/v0/auth/refresh_cookie.hpp>
#include <auth/application/services/session_service.hpp>
#include <auth/components/auth_application_component.hpp>

namespace smirkly::auth::api::v0::handlers {
SessionsRevokeAllHandler::SessionsRevokeAllHandler(
    const userver::components::ComponentConfig& config,
    const userver::components::ComponentContext& context)
    : AuthJsonHandler(config, context),
      authentication_service_(
          context.FindComponent<components::AuthApplicationComponent>()
              .GetAuthenticationService()),
      session_service_(
          context.FindComponent<components::AuthApplicationComponent>()
              .GetSessionService()) {}

SessionsRevokeAllHandler::Value SessionsRevokeAllHandler::Handle(
    const HttpRequest& request, const Value&) const {
  auth::ClearRefreshCookie(request);

  const auto context =
      auth::RequireAccessContext(request, authentication_service_);
  session_service_.RevokeAllSessions(context);

  return NoContent(request);
}
}  // namespace smirkly::auth::api::v0::handlers
