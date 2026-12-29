#include <auth/api/v0/auth/bearer_token.hpp>
#include <auth/api/v0/handlers/devices_handler.hpp>
#include <auth/api/v0/utils/json_error.hpp>
#include <auth/application/services/device_service.hpp>
#include <auth/components/auth_application_component.hpp>
#include <userver/components/component_context.hpp>
#include <userver/utils/datetime.hpp>

namespace smirkly::auth::api::v0::handlers {
namespace json = userver::formats::json;
DeviceHandlerBase::DeviceHandlerBase(
    const userver::components::ComponentConfig& config,
    const userver::components::ComponentContext& context)
    : AuthJsonHandler(config, context),
      authentication_(
          context.FindComponent<components::AuthApplicationComponent>()
              .GetAuthenticationService()),
      devices_(context.FindComponent<components::AuthApplicationComponent>()
                   .GetDeviceService()) {}

DevicesHandler::Value DevicesHandler::Handle(const HttpRequest& request,
                                             const Value&) const {
  if (!request.RequestBody().empty())
    return utils::BadRequestResponse(request, "auth.device.validation_failed",
                                     "expected an empty request body");
  const auto context = auth::RequireAccessContext(request, authentication_);
  json::ValueBuilder list(json::Type::kArray);
  for (const auto& item : devices_.List(context)) {
    json::ValueBuilder out;
    out["id"] = item.id;
    out["name"] = item.name.value_or("unknown");
    out["client_type"] = item.type;
    out["os_version"] = item.os.value_or("unknown");
    out["app_version"] = item.app.value_or("unknown");
    out["last_seen_at"] = userver::utils::datetime::UtcTimestring(
        item.activity, "%Y-%m-%dT%H:%E*SZ");
    out["bound"] = item.bound;
    out["trusted"] = false;
    json::ValueBuilder actions(json::Type::kArray);
    actions.PushBack("rename");
    if (item.bound) actions.PushBack("forget_binding");
    if (item.bound || !item.sessions.empty()) actions.PushBack("revoke");
    out["actions"] = actions.ExtractValue();
    json::ValueBuilder sessions(json::Type::kArray);
    bool current = false;
    for (const auto& session : item.sessions) {
      json::ValueBuilder row;
      row["id"] = session.id;
      row["family_id"] = session.family;
      row["current"] = session.id == context.session_id.Value();
      current |= session.id == context.session_id.Value();
      sessions.PushBack(row.ExtractValue());
    }
    out["current"] = current;
    out["sessions"] = sessions.ExtractValue();
    list.PushBack(out.ExtractValue());
  }
  json::ValueBuilder result;
  result["devices"] = list.ExtractValue();
  return result.ExtractValue();
}
}  // namespace smirkly::auth::api::v0::handlers
