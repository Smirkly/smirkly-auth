#include <auth/api/v0/handlers/sessions_handler.hpp>

#include <userver/components/component_context.hpp>
#include <userver/formats/json/value_builder.hpp>
#include <userver/server/http/http_status.hpp>
#include <userver/utils/datetime.hpp>

#include <auth/api/v0/auth/bearer_token.hpp>
#include <auth/application/services/session_service.hpp>
#include <auth/components/auth_application_component.hpp>

namespace {
std::string ToIsoUtc(std::chrono::system_clock::time_point value) {
  return userver::utils::datetime::UtcTimestring(
      value, userver::utils::datetime::kRfc3339Format);
}

userver::formats::json::Value ToSessionJson(
    const smirkly::auth::domain::entities::SessionSummary& session,
    const smirkly::auth::domain::SessionId& current_session_id) {
  userver::formats::json::ValueBuilder builder;
  builder["id"] = session.id.Value();
  if (session.device_id) {
    builder["device_id"] = *session.device_id;
  } else {
    builder["device_id"] = nullptr;
  }
  if (session.ip) {
    builder["ip"] = *session.ip;
  } else {
    builder["ip"] = nullptr;
  }
  if (session.user_agent) {
    builder["user_agent"] = *session.user_agent;
  } else {
    builder["user_agent"] = nullptr;
  }
  builder["created_at"] = ToIsoUtc(session.created_at);
  if (session.last_used_at) {
    builder["last_used_at"] = ToIsoUtc(*session.last_used_at);
  } else {
    builder["last_used_at"] = nullptr;
  }
  builder["expires_at"] = ToIsoUtc(session.expires_at);
  builder["current"] = session.id == current_session_id;
  return builder.ExtractValue();
}
}  // namespace

namespace smirkly::auth::api::v0::handlers {
SessionsHandler::SessionsHandler(
    const userver::components::ComponentConfig& config,
    const userver::components::ComponentContext& context)
    : AuthJsonHandler(config, context),
      authentication_service_(
          context.FindComponent<components::AuthApplicationComponent>()
              .GetAuthenticationService()),
      session_service_(
          context.FindComponent<components::AuthApplicationComponent>()
              .GetSessionService()) {}

SessionsHandler::Value SessionsHandler::Handle(const HttpRequest& request,
                                               const Value&) const {
  const auto context =
      auth::RequireAccessContext(request, authentication_service_);
  const auto result = session_service_.ListSessions(context);

  userver::formats::json::ValueBuilder sessions(
      userver::formats::json::Type::kArray);
  const auto now = std::chrono::system_clock::now();
  for (const auto& session : result.sessions) {
    if (now >= session.expires_at || now >= session.absolute_expires_at)
      continue;
    sessions.PushBack(ToSessionJson(session, context.session_id));
  }

  userver::formats::json::ValueBuilder response;
  response["sessions"] = sessions.ExtractValue();

  request.GetHttpResponse().SetStatus(userver::server::http::HttpStatus::kOk);
  return response.ExtractValue();
}
}  // namespace smirkly::auth::api::v0::handlers
