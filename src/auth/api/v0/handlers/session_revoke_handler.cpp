#include <auth/api/v0/handlers/session_revoke_handler.hpp>

#include <stdexcept>
#include <string_view>

#include <userver/components/component_context.hpp>
#include <userver/server/http/http_status.hpp>
#include <userver/utils/boost_uuid4.hpp>

#include <auth/api/v0/auth/bearer_token.hpp>
#include <auth/application/errors/access_token_errors.hpp>
#include <auth/application/services/session_service.hpp>
#include <auth/components/auth_application_component.hpp>

namespace smirkly::auth::api::v0::handlers {
namespace {

domain::SessionId ParseSessionId(std::string_view value) {
  try {
    return domain::SessionId{
        userver::utils::ToString(userver::utils::BoostUuidFromString(value))};
  } catch (const std::runtime_error&) {
    throw application::errors::SessionNotFound("session not found");
  }
}

}  // namespace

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
        session_service_.RevokeSession(
            context, ParseSessionId(request.GetPathArg("session_id")));

        request.GetHttpResponse().SetStatus(
            userver::server::http::HttpStatus::kNoContent);
        return {};
      });
}
}  // namespace smirkly::auth::api::v0::handlers
