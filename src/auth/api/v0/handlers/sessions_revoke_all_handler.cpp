#include <auth/api/v0/handlers/sessions_revoke_all_handler.hpp>

#include <userver/components/component_context.hpp>
#include <userver/server/http/http_status.hpp>

#include <auth/api/v0/auth/bearer_token.hpp>
#include <auth/api/v0/auth/refresh_cookie.hpp>
#include <auth/application/services/session_service.hpp>
#include <auth/components/auth_application_component.hpp>

namespace smirkly::auth::api::v0::handlers {
SessionsRevokeAllHandler::SessionsRevokeAllHandler(
    const userver::components::ComponentConfig& config,
    const userver::components::ComponentContext& context)
    : HttpHandlerJsonBase(config, context),
      authentication_service_(
          context.FindComponent<components::AuthApplicationComponent>()
              .GetAuthenticationService()),
      session_service_(
          context.FindComponent<components::AuthApplicationComponent>()
              .GetSessionService()) {}

SessionsRevokeAllHandler::Value
SessionsRevokeAllHandler::HandleRequestJsonThrow(const HttpRequest& request,
                                                 const Value&,
                                                 RequestContext&) const {
  auth::ClearRefreshCookie(request);

  return auth::WithAccessContext(
      request, authentication_service_, [&](const auto& context) -> Value {
        session_service_.RevokeAllSessions(context);

        request.GetHttpResponse().SetStatus(
            userver::server::http::HttpStatus::kNoContent);
        return {};
      });
}
}  // namespace smirkly::auth::api::v0::handlers
