#include <auth/api/v0/dto/token_request.hpp>
#include <auth/api/v0/handlers/qr_handler.hpp>
#include <auth/api/v0/utils/json_error.hpp>
#include <auth/api/v0/utils/json_request.hpp>
#include <auth/components/auth_application_component.hpp>
#include <userver/components/component_context.hpp>
#include <userver/utils/boost_uuid4.hpp>

namespace smirkly::auth::api::v0::handlers {
namespace {
bool ValidToken(const std::optional<std::string>& value) {
  return value && value->size() == 43 &&
         value->find_first_not_of(
             "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-"
             "_") == std::string::npos;
}
bool ValidId(const std::optional<std::string>& id) {
  if (!id || id->size() != 36) return false;
  try {
    return userver::utils::ToString(userver::utils::BoostUuidFromString(*id)) ==
           *id;
  } catch (const std::runtime_error&) {
    return false;
  }
}
}  // namespace

QrHandler::QrHandler(const userver::components::ComponentConfig& config,
                     const userver::components::ComponentContext& context)
    : FactorHandler(config, context),
      qr_(context.FindComponent<components::AuthApplicationComponent>()
              .GetQrService()) {}

QrHandler::Value QrHandler::Handle(const HttpRequest& request,
                                   const Value& body) const {
  const auto invalid = [&] {
    return utils::BadRequestResponse(request, "auth.qr.validation_failed",
                                     "invalid QR request");
  };
  const auto action = utils::GetString(body, "action");
  if (!action) return invalid();
  userver::formats::json::ValueBuilder response;
  if (*action == "create") {
    if (request.HasHeader("Authorization") || body.GetSize() != 2 ||
        !body.HasMember("device"))
      return invalid();
    const auto device = dto::ParseInstallation(body["device"]);
    if (!device || device->binding) return invalid();
    const auto created = qr_.Create(*device, meta_.Extract(request));
    response["id"] = created.id.Value();
    response["link"] =
        "smirkly://login#" + created.id.Value() + "." + created.scan;
    response["secret"] = created.secret;
    response["match"] = created.match;
    response["expires_in"] = 120;
    response["state"] = "waiting";
    return response.ExtractValue();
  }
  const auto id = utils::GetString(body, "id");
  if (!ValidId(id)) return invalid();
  const auto secret = utils::GetString(body, "secret");
  if (*action != "status" || request.HasHeader("Authorization") ||
      body.GetSize() != 3 || !ValidToken(secret))
    return invalid();
  response["state"] = qr_.Status(application::ports::QrId{*id}, *secret);
  return response.ExtractValue();
}
}  // namespace smirkly::auth::api::v0::handlers
