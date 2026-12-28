#include <auth/api/v0/handlers/sessions_revoke_others_handler.hpp>

#include <userver/components/component_context.hpp>

#include <auth/api/v0/auth/bearer_token.hpp>
#include <auth/api/v0/utils/json_error.hpp>
#include <auth/application/services/session_service.hpp>
#include <auth/components/auth_application_component.hpp>

namespace smirkly::auth::api::v0::handlers {
SessionsRevokeOthersHandler::SessionsRevokeOthersHandler(
    const userver::components::ComponentConfig& config,
    const userver::components::ComponentContext& context)
    : AuthJsonHandler(config, context),
      authentication_service_(
          context.FindComponent<components::AuthApplicationComponent>()
              .GetAuthenticationService()),
      session_service_(
          context.FindComponent<components::AuthApplicationComponent>()
              .GetSessionService()) {}

SessionsRevokeOthersHandler::Value SessionsRevokeOthersHandler::Handle(
    const HttpRequest& request, const Value&) const {
  if (!request.RequestBody().empty()) {
    return utils::BadRequestResponse(request, "auth.sessions.unexpected_body",
                                     "expected an empty request body");
  }
  const auto context =
      auth::RequireAccessContext(request, authentication_service_);
  session_service_.RevokeOtherSessions(context);

  return NoContent(request);
}
}  // namespace smirkly::auth::api::v0::handlers
