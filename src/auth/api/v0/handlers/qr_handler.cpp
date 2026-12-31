#include <auth/api/v0/auth/bearer_token.hpp>
#include <auth/api/v0/auth/refresh_cookie.hpp>
#include <auth/api/v0/dto/token_request.hpp>
#include <auth/api/v0/handlers/qr_handler.hpp>
#include <auth/api/v0/mapping/dto_mappers.hpp>
#include <auth/api/v0/utils/json_error.hpp>
#include <auth/api/v0/utils/json_request.hpp>
#include <auth/components/auth_application_component.hpp>
#include <userver/components/component_context.hpp>
#include <userver/utils/boost_uuid4.hpp>

namespace smirkly::auth::api::v0::handlers {
namespace {
std::string ClientType(domain::entities::DeviceType type) {
  using Type = domain::entities::DeviceType;
  switch (type) {
    case Type::kDesktop:
      return "desktop";
    case Type::kWeb:
      return "web";
    case Type::kIos:
      return "ios";
    case Type::kAndroid:
      return "android";
  }
  throw std::logic_error("unknown device type");
}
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
  if (*action == "scan" || *action == "reject" || *action == "approve" ||
      (*action == "status" && !secret)) {
    const auto scan = utils::GetString(body, "scan");
    const auto match = utils::GetString(body, "match");
    const auto proof = utils::GetString(body, "proof");
    if (*action == "scan") {
      if (!ValidToken(scan) || body.GetSize() != 3) return invalid();
    } else if (*action == "approve") {
      if (body.GetSize() != 4 || !ValidToken(proof) || !match ||
          match->size() != 8 ||
          match->find_first_not_of("0123456789abcdefABCDEF") !=
              std::string::npos)
        return invalid();
    } else if (body.GetSize() != 2)
      return invalid();
    const auto review =
        qr_.Phone(auth::RequireAccessContext(request, authentication_),
                  application::ports::QrId{*id}, *action, scan.value_or(""),
                  match.value_or(""), proof.value_or(""));
    response["state"] = review.state;
    if (review.preview) {
      response["username"] = review.username;
      response["match"] = review.preview->match;
      const auto& device = review.preview->device;
      response["device"]["client_type"] = ClientType(device.type);
      response["device"]["name"] = device.name;
      response["device"]["os_version"] = device.os_version;
      response["device"]["app_version"] = device.app_version;
    }
    return response.ExtractValue();
  }
  if ((*action != "status" && *action != "collect" && *action != "cancel") ||
      request.HasHeader("Authorization") || body.GetSize() != 3 ||
      !ValidToken(secret))
    return invalid();
  const auto result = qr_.Desktop(application::ports::QrId{*id}, *secret,
                                  *action, meta_.Extract(request));
  if (result.login) {
    auth::SetRefreshCookie(request, result.login->tokens.refresh_token,
                           result.login->refresh_token_max_age);
    return mapping::ToSessionJson(*result.login);
  }
  response["state"] = result.state;
  return response.ExtractValue();
}
}  // namespace smirkly::auth::api::v0::handlers
