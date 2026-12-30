#include <algorithm>
#include <auth/api/v0/auth/bearer_token.hpp>
#include <auth/api/v0/handlers/factors_handler.hpp>
#include <auth/api/v0/utils/json_error.hpp>
#include <auth/api/v0/utils/json_request.hpp>
#include <auth/application/validation/password_validator.hpp>
#include <auth/components/auth_application_component.hpp>
#include <auth/components/auth_http_component.hpp>
#include <userver/components/component_context.hpp>

namespace smirkly::auth::api::v0::handlers {
namespace json = userver::formats::json;

FactorHandler::FactorHandler(
    const userver::components::ComponentConfig& config,
    const userver::components::ComponentContext& context)
    : AuthJsonHandler(config, context),
      authentication_(
          context.FindComponent<components::AuthApplicationComponent>()
              .GetAuthenticationService()),
      meta_(context.FindComponent<components::AuthHttpComponent>()
                .GetRequestMetaExtractor()) {}

ActionProofHandler::Value ActionProofHandler::Handle(const HttpRequest& request,
                                                     const Value& body) const {
  static constexpr std::string_view actions[] = {
      "username_change", "email_change",       "email_cancel",   "phone_change",
      "phone_remove",    "account_deactivate", "account_delete", "qr_approve",
      "totp_enroll",     "totp_disable",       "recovery_codes", "device_trust",
      "passkey_add",     "passkey_remove"};
  const auto invalid = [&] {
    return utils::BadRequestResponse(request, "auth.action.validation_failed",
                                     "invalid action confirmation");
  };
  const auto action = utils::GetString(body, "action");
  const auto target = utils::GetString(body, "target");
  const auto password = utils::GetString(body, "password");
  if (!action ||
      std::find(std::begin(actions), std::end(actions), *action) ==
          std::end(actions) ||
      !password || password->empty() || body.GetSize() != (target ? 3u : 2u) ||
      (target &&
       (target->size() > 2048 || target->find('\0') != std::string::npos)))
    return invalid();
  try {
    application::validation::PasswordValidator::ValidateExisting(*password);
  } catch (const std::invalid_argument&) {
    return invalid();
  }
  auto ctx = auth::RequireAccessContext(request, authentication_);
  json::ValueBuilder response;
  response["proof"] = authentication_.ConfirmAction(
      ctx, *action, target.value_or(""), *password, meta_.Extract(request));
  response["expires_in"] = 300;
  return response.ExtractValue();
}

RecoveryCodesHandler::Value RecoveryCodesHandler::Handle(
    const HttpRequest& request, const Value& body) const {
  const auto proof = utils::GetString(body, "proof");
  if (!proof || proof->size() != 43 || body.GetSize() != 1)
    return utils::BadRequestResponse(request, "auth.action.validation_failed",
                                     "invalid proof");
  const auto ctx = auth::RequireAccessContext(request, authentication_);
  json::ValueBuilder codes(json::Type::kArray);
  for (const auto& code : authentication_.ReplaceRecoveryCodes(ctx, *proof))
    codes.PushBack(code);
  json::ValueBuilder result;
  result["codes"] = codes.ExtractValue();
  return result.ExtractValue();
}
}  // namespace smirkly::auth::api::v0::handlers
