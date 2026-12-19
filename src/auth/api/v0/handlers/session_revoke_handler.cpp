#include <auth/api/v0/handlers/session_revoke_handler.hpp>

#include <userver/components/component_context.hpp>
#include <userver/server/http/http_status.hpp>

#include <auth/api/v0/auth/bearer_token.hpp>
#include <auth/components/auth_application_component.hpp>
#include <auth/services/usecases/session_service.hpp>

namespace smirkly::auth::api::v0::handlers {
SessionRevokeHandler::SessionRevokeHandler(
    const userver::components::ComponentConfig& config,
    const userver::components::ComponentContext& context)
    : HttpHandlerJsonBase(config, context),
      authentication_service_(
          context.FindComponent<components::AuthApplicationComponent>()
              .GetAuthenticationService()),
      session_service_(
          context.FindComponent<components::AuthApplicationComponent>()
              .GetSessionService()) {}

SessionRevokeHandler::Value SessionRevokeHandler::HandleRequestJsonThrow(
    const HttpRequest& request, const Value&, RequestContext&) const {
  return auth::WithAccessContext(
      request, authentication_service_, [&](const auto& context) -> Value {
        session_service_.RevokeSession(context,
                                       request.GetPathArg("session_id"));

        request.GetHttpResponse().SetStatus(
            userver::server::http::HttpStatus::kNoContent);
        return {};
      });
}
}  // namespace smirkly::auth::api::v0::handlers
