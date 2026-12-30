#include <auth/api/v0/auth/bearer_token.hpp>
#include <auth/api/v0/handlers/passkeys_handler.hpp>
#include <auth/api/v0/utils/json_error.hpp>
#include <auth/api/v0/utils/json_request.hpp>
#include <auth/components/auth_application_component.hpp>
#include <userver/components/component_context.hpp>
#include <userver/crypto/base64.hpp>
#include <userver/utils/text_light.hpp>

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
}  // namespace smirkly::auth::api::v0::handlers
