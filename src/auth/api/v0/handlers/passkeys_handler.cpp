#include <algorithm>
#include <auth/api/v0/auth/bearer_token.hpp>
#include <auth/api/v0/auth/refresh_cookie.hpp>
#include <auth/api/v0/dto/token_request.hpp>
#include <auth/api/v0/handlers/passkeys_handler.hpp>
#include <auth/api/v0/mapping/dto_mappers.hpp>
#include <auth/api/v0/utils/json_error.hpp>
#include <auth/api/v0/utils/json_request.hpp>
#include <auth/components/auth_application_component.hpp>
#include <userver/components/component_context.hpp>
#include <userver/crypto/base64.hpp>

namespace smirkly::auth::api::v0::handlers {
namespace json = userver::formats::json;
PasskeyHandler::PasskeyHandler(
    const userver::components::ComponentConfig& config,
    const userver::components::ComponentContext& context)
    : FactorHandler(config, context),
      keys_(context.FindComponent<components::AuthApplicationComponent>()
                .GetPasskeyService()) {}

PasskeyOptionsHandler::Value PasskeyOptionsHandler::Handle(
    const HttpRequest& request, const Value& body) const {
  const auto purpose = utils::GetString(body, "purpose");
  const auto name = utils::GetString(body, "name");
  const auto invalid = [&] {
    return utils::BadRequestResponse(request, "auth.passkey.validation_failed",
                                     "invalid passkey options");
  };
  if (!purpose) return invalid();
  application::ports::PasskeyScope scope{*purpose, {}, {}, {}};
  if (*purpose == "register") {
    if (!name || name->empty() || name->size() > 320 ||
        name->find_first_not_of(" ") == std::string::npos ||
        std::any_of(name->begin(), name->end(),
                    [](unsigned char c) { return c < 32 || c == 127; }) ||
        std::count_if(name->begin(), name->end(),
                      [](unsigned char c) { return (c & 0xc0) != 0x80; }) >
            80 ||
        body.GetSize() != 2)
      return invalid();
    scope.target = *name;
    scope.action = "passkey_add";
    scope.context = auth::RequireAccessContext(request, authentication_);
  } else if (*purpose == "confirm") {
    const auto action = utils::GetString(body, "action");
    const auto target = utils::GetString(body, "target");
    if (!ValidScope(action, target) || !keys_.CanConfirm(*action) ||
        body.GetSize() != (target ? 3u : 2u))
      return invalid();
    scope.action = *action;
    scope.target = target.value_or("");
    scope.context = auth::RequireAccessContext(request, authentication_);
  } else if (*purpose != "sign_in" || body.GetSize() != 1 ||
             request.HasHeader("Authorization"))
    return invalid();
  const auto options = keys_.Begin(scope, meta_.Extract(request));
  json::ValueBuilder response;
  response["challenge"] = options.challenge;
  response["timeout"] = 120000;
  if (*purpose == "register") {
    response["rp"]["id"] = options.rp_id;
    response["rp"]["name"] = "Smirkly";
    response["user"]["name"] = options.username;
    response["user"]["displayName"] = options.username;
    response["user"]["id"] = userver::crypto::base64::Base64UrlEncode(
        scope.context->user_id.Value(), userver::crypto::base64::Pad::kWithout);
    response["authenticatorSelection"]["residentKey"] = "required";
    response["authenticatorSelection"]["userVerification"] = "required";
    response["attestation"] = "none";
    json::ValueBuilder parameter;
    parameter["type"] = "public-key";
    parameter["alg"] = -7;
    response["pubKeyCredParams"].PushBack(parameter.ExtractValue());
    json::ValueBuilder exclude(json::Type::kArray);
    for (const auto& key : options.keys) {
      json::ValueBuilder descriptor;
      descriptor["type"] = "public-key";
      descriptor["id"] = key.id;
      exclude.PushBack(descriptor.ExtractValue());
    }
    response["excludeCredentials"] = exclude.ExtractValue();
  } else {
    response["rpId"] = options.rp_id;
    response["userVerification"] = "required";
  }
  return response.ExtractValue();
}

namespace {
bool Encoded(const std::optional<std::string>& value, std::size_t limit) {
  return value && !value->empty() && value->size() <= limit &&
         value->find_first_not_of(
             "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-"
             "_") == std::string::npos;
}
}  // namespace
PasskeyListHandler::Value PasskeyListHandler::Handle(const HttpRequest& request,
                                                     const Value&) const {
  const auto ctx = auth::RequireAccessContext(request, authentication_);
  json::ValueBuilder response, list(json::Type::kArray);
  for (const auto& item : keys_.List(ctx)) {
    json::ValueBuilder key;
    key["id"] = item.id;
    key["name"] = item.name;
    key["backup_eligible"] = item.backup_eligible;
    key["backed_up"] = item.backed_up;
    if (item.last_used)
      key["last_used_at"] = *item.last_used;
    else
      key["last_used_at"] = nullptr;
    list.PushBack(key.ExtractValue());
  }
  response["passkeys"] = list.ExtractValue();
  return response.ExtractValue();
}
PasskeyFinishHandler::Value PasskeyFinishHandler::Handle(
    const HttpRequest& request, const Value& body) const {
  const auto purpose = utils::GetString(body, "purpose");
  const auto challenge = utils::GetString(body, "challenge");
  const auto id = utils::GetString(body, "id");
  const auto client = utils::GetString(body, "clientDataJSON");
  const auto data = utils::GetString(body, "authenticatorData");
  const auto proof = utils::GetString(body, "proof");
  const auto invalid = [&] {
    return utils::BadRequestResponse(request, "auth.passkey.validation_failed",
                                     "invalid passkey response");
  };
  if (!purpose || !Encoded(challenge, 43) || challenge->size() != 43 ||
      !Encoded(id, 1364) || !Encoded(client, 8192) || !Encoded(data, 8192))
    return invalid();
  const application::ports::security::PasskeyResponse response{*id, *challenge,
                                                               *client, *data};
  if (*purpose == "sign_in" || *purpose == "confirm") {
    const auto handle = utils::GetString(body, "userHandle");
    const auto signature = utils::GetString(body, "signature");
    std::optional<application::contracts::Installation> device;
    if (*purpose == "sign_in" && body.HasMember("device")) {
      device = dto::ParseInstallation(body["device"]);
      if (!device) return invalid();
    }
    if (!Encoded(handle, 86) || !Encoded(signature, 256) ||
        body.GetSize() != (device ? 8u : 7u))
      return invalid();
    if (*purpose == "confirm") {
      const auto ctx = auth::RequireAccessContext(request, authentication_);
      json::ValueBuilder result;
      result["proof"] = keys_.Confirm(ctx, {response, *handle, *signature});
      result["expires_in"] = 300;
      return result.ExtractValue();
    }
    if (request.HasHeader("Authorization") ||
        (request.HasHeader("Sec-Fetch-Site") &&
         request.GetHeader("Sec-Fetch-Site") != "same-origin"))
      return invalid();
    const auto result = keys_.SignIn({response, *handle, *signature},
                                     meta_.Extract(request), std::move(device));
    auth::SetRefreshCookie(request, result.tokens.refresh_token,
                           result.refresh_token_max_age);
    return mapping::ToSessionJson(result);
  }

  if (*purpose != "register" || !Encoded(proof, 43) || proof->size() != 43 ||
      body.GetSize() != 6)
    return invalid();
  keys_.Register(auth::RequireAccessContext(request, authentication_), response,
                 *proof);
  return NoContent(request);
}

PasskeyCancelHandler::Value PasskeyCancelHandler::Handle(
    const HttpRequest& request, const Value& body) const {
  const auto purpose = utils::GetString(body, "purpose");
  const auto challenge = utils::GetString(body, "challenge");
  if (!purpose ||
      (*purpose != "register" && *purpose != "sign_in" &&
       *purpose != "confirm") ||
      !Encoded(challenge, 43) || challenge->size() != 43 || body.GetSize() != 2)
    return utils::BadRequestResponse(request, "auth.passkey.validation_failed",
                                     "invalid cancellation");
  std::optional<application::contracts::AuthContext> ctx;
  if (*purpose != "sign_in")
    ctx = auth::RequireAccessContext(request, authentication_);
  keys_.Cancel(ctx, *purpose, *challenge);
  return NoContent(request);
}

PasskeyRemoveHandler::Value PasskeyRemoveHandler::Handle(
    const HttpRequest& request, const Value& body) const {
  const auto id = utils::GetString(body, "id");
  const auto proof = utils::GetString(body, "proof");
  if (!Encoded(id, 1364) || !Encoded(proof, 43) || proof->size() != 43 ||
      body.GetSize() != 2)
    return utils::BadRequestResponse(request, "auth.passkey.validation_failed",
                                     "invalid passkey removal");
  keys_.Remove(auth::RequireAccessContext(request, authentication_), *id,
               *proof);
  return NoContent(request);
}
}  // namespace smirkly::auth::api::v0::handlers
