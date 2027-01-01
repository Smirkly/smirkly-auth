#include <algorithm>
#include <auth/api/v0/auth/bearer_token.hpp>
#include <auth/api/v0/handlers/factors_handler.hpp>
#include <auth/api/v0/utils/json_error.hpp>
#include <auth/api/v0/utils/json_request.hpp>
#include <auth/application/errors/access_token_errors.hpp>
#include <auth/application/validation/password_validator.hpp>
#include <auth/components/auth_application_component.hpp>
#include <auth/components/auth_http_component.hpp>
#include <userver/components/component_context.hpp>
#include <userver/utils/boost_uuid4.hpp>

namespace smirkly::auth::api::v0::handlers {
namespace json = userver::formats::json;
namespace {
bool ValidTotp(const std::optional<std::string>& code) {
  return code && code->size() == 6 &&
         code->find_first_not_of("0123456789") == std::string::npos;
}
json::Value EnrollmentJson(
    const application::services::AuthenticationService::Enrollment&
        enrollment) {
  json::ValueBuilder response;
  response["enrollment"] = enrollment.token;
  response["secret"] = enrollment.secret;
  response["expires_in"] = 300;
  return response.ExtractValue();
}
json::Value CodesJson(const std::vector<std::string>& values) {
  json::ValueBuilder codes(json::Type::kArray);
  for (const auto& code : values) codes.PushBack(code);
  json::ValueBuilder result;
  result["codes"] = codes.ExtractValue();
  return result.ExtractValue();
}
}  // namespace

FactorHandler::FactorHandler(
    const userver::components::ComponentConfig& config,
    const userver::components::ComponentContext& context)
    : AuthJsonHandler(config, context),
      authentication_(
          context.FindComponent<components::AuthApplicationComponent>()
              .GetAuthenticationService()),
      meta_(context.FindComponent<components::AuthHttpComponent>()
                .GetRequestMetaExtractor()) {}

bool FactorHandler::ValidScope(const std::optional<std::string>& action,
                               const std::optional<std::string>& target) {
  static constexpr std::string_view actions[] = {
      "username_change", "email_change",       "email_cancel",   "phone_change",
      "phone_remove",    "account_deactivate", "account_delete", "qr_approve",
      "totp_enroll",     "totp_disable",       "recovery_codes", "device_trust",
      "passkey_add",     "passkey_remove"};
  return action &&
         std::find(std::begin(actions), std::end(actions), *action) !=
             std::end(actions) &&
         (!target ||
          (target->size() <= 2048 && target->find('\0') == std::string::npos));
}
ActionProofHandler::Value ActionProofHandler::Handle(const HttpRequest& request,
                                                     const Value& body) const {
  const auto invalid = [&] {
    return utils::BadRequestResponse(request, "auth.action.validation_failed",
                                     "invalid action confirmation");
  };
  const auto totp = utils::GetString(body, "totp");
  const auto action = utils::GetString(body, "action");
  const auto target = utils::GetString(body, "target");
  const auto password = utils::GetString(body, "password");
  if (!ValidScope(action, target) || !password || password->empty() ||
      (totp && !ValidTotp(totp)) ||
      body.GetSize() != (target ? 3u : 2u) + (totp ? 1u : 0u))
    return invalid();
  try {
    application::validation::PasswordValidator::ValidateExisting(*password);
  } catch (const std::invalid_argument&) {
    return invalid();
  }
  auto ctx = auth::RequireAccessContext(request, authentication_);
  json::ValueBuilder response;
  response["proof"] = authentication_.ConfirmAction(
      ctx, *action, target.value_or(""), *password, meta_.Extract(request),
      totp.value_or(""));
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
  return CodesJson(authentication_.ReplaceRecoveryCodes(ctx, *proof));
}
}  // namespace smirkly::auth::api::v0::handlers

namespace smirkly::auth::api::v0::handlers {
DeviceTrustHandler::Value DeviceTrustHandler::Handle(const HttpRequest& request,
                                                     const Value& body) const {
  const auto proof = utils::GetString(body, "proof");
  if (!proof || proof->size() != 43 || body.GetSize() != 1)
    return utils::BadRequestResponse(request, "auth.action.validation_failed",
                                     "invalid proof");
  std::string id;
  try {
    id = userver::utils::ToString(
        userver::utils::BoostUuidFromString(request.GetPathArg("device_id")));
  } catch (const std::runtime_error&) {
    throw application::errors::DeviceNotFound("device not found");
  }
  const auto ctx = auth::RequireAccessContext(request, authentication_);
  json::ValueBuilder response;
  response["trust_token"] = authentication_.TrustDevice(ctx, id, *proof);
  response["expires_in"] = 2592000;
  return response.ExtractValue();
}

TotpEnrollHandler::Value TotpEnrollHandler::Handle(const HttpRequest& request,
                                                   const Value& body) const {
  const auto proof = utils::GetString(body, "proof");
  if (!proof || proof->size() != 43 || body.GetSize() != 1)
    return utils::BadRequestResponse(request, "auth.action.validation_failed",
                                     "invalid proof");
  return EnrollmentJson(authentication_.BeginEnrollment(
      auth::RequireAccessContext(request, authentication_), *proof));
}

TotpDisableHandler::Value TotpDisableHandler::Handle(const HttpRequest& request,
                                                     const Value& body) const {
  const auto proof = utils::GetString(body, "proof");
  if (!proof || proof->size() != 43 || body.GetSize() != 1)
    return utils::BadRequestResponse(request, "auth.action.validation_failed",
                                     "invalid proof");
  authentication_.DisableTotp(
      auth::RequireAccessContext(request, authentication_), *proof);
  return NoContent(request);
}

TotpRecoverHandler::Value TotpRecoverHandler::Handle(const HttpRequest& request,
                                                     const Value& body) const {
  const auto username = utils::GetString(body, "username");
  const auto password = utils::GetString(body, "password");
  const auto code = utils::GetString(body, "code");
  if (!username || !password || !code || code->size() != 43 ||
      body.GetSize() != 3)
    return utils::BadRequestResponse(request, "auth.action.validation_failed",
                                     "invalid recovery request");
  application::contracts::SignInCommand cmd;
  cmd.username = username;
  cmd.password = *password;
  return EnrollmentJson(
      authentication_.BeginRecovery(cmd, *code, meta_.Extract(request)));
}

FactorHandler::Value FactorHandler::Confirm(const HttpRequest& request,
                                            const Value& body,
                                            bool recovery) const {
  const auto code = utils::GetString(body, "totp");
  const auto token = utils::GetString(body, "enrollment");
  if (!ValidTotp(code) || !token || token->size() != 43 || body.GetSize() != 2)
    return utils::BadRequestResponse(request, "auth.action.validation_failed",
                                     "invalid enrollment confirmation");
  std::optional<application::contracts::AuthContext> ctx;
  if (!recovery) ctx = auth::RequireAccessContext(request, authentication_);
  return CodesJson(authentication_.ConfirmEnrollment(ctx, *token, *code));
}
TotpConfirmHandler::Value TotpConfirmHandler::Handle(const HttpRequest& request,
                                                     const Value& body) const {
  return Confirm(request, body, false);
}
RecoveryConfirmHandler::Value RecoveryConfirmHandler::Handle(
    const HttpRequest& request, const Value& body) const {
  return Confirm(request, body, true);
}
}  // namespace smirkly::auth::api::v0::handlers
