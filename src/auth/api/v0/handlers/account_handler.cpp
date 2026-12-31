#include <auth/api/v0/handlers/account_handler.hpp>

#include <auth/api/v0/auth/bearer_token.hpp>
#include <auth/api/v0/auth/refresh_cookie.hpp>
#include <auth/api/v0/utils/json_error.hpp>
#include <auth/api/v0/utils/json_request.hpp>
#include <auth/components/auth_application_component.hpp>
#include <userver/components/component_context.hpp>
#include <userver/utils/boost_uuid4.hpp>

namespace {
bool CanonicalUuid(const std::string& id) {
  try {
    return id.size() == 36 &&
           userver::utils::ToString(userver::utils::BoostUuidFromString(id)) ==
               id;
  } catch (const std::runtime_error&) {
    return false;
  }
}
}  // namespace

namespace smirkly::auth::api::v0::handlers {
AccountHandler::AccountHandler(
    const userver::components::ComponentConfig& config,
    const userver::components::ComponentContext& context)
    : FactorHandler(config, context),
      accounts_(context.FindComponent<components::AuthApplicationComponent>()
                    .GetAccountService()) {}

AccountHandler::Value AccountHandler::Handle(const HttpRequest& request,
                                             const Value& body) const {
  const auto invalid = [&] {
    return utils::BadRequestResponse(request, "auth.account.validation_failed",
                                     "invalid account change");
  };
  const auto action = utils::GetString(body, "action");
  const auto target = utils::GetString(body, "target");
  const auto proof = utils::GetString(body, "proof");
  if (action == "email_confirm") {
    const auto id = utils::GetString(body, "request_id");
    const auto code = utils::GetString(body, "code");
    if (body.GetSize() != 3 || !id || !CanonicalUuid(*id) || !code ||
        code->size() != 6 ||
        code->find_first_not_of("0123456789") != std::string::npos)
      return invalid();
    accounts_.ConfirmEmail(auth::RequireAccessContext(request, authentication_),
                           *id, *code, meta_.Extract(request));
    return NoContent(request);
  }
  if (!proof || proof->size() != 43) return invalid();
  if (action == "account_deactivate" || action == "account_delete") {
    if (body.GetSize() != 2) return invalid();
    const auto deadline =
        accounts_.Suspend(auth::RequireAccessContext(request, authentication_),
                          action == "account_delete", *proof);
    auth::ClearRefreshCookie(request);
    if (!deadline) return NoContent(request);
    userver::formats::json::ValueBuilder response;
    response["cancel_before"] = *deadline;
    return response.ExtractValue();
  }
  if (!target || body.GetSize() != 3) return invalid();
  try {
    if (action == "email_cancel" && CanonicalUuid(*target)) {
      accounts_.CancelEmail(
          auth::RequireAccessContext(request, authentication_), *target,
          *proof);
      return NoContent(request);
    }
    if (action == "email_change") {
      const domain::value_objects::Email email{*target};
      userver::formats::json::ValueBuilder response;
      response["request_id"] = accounts_.RequestEmail(
          auth::RequireAccessContext(request, authentication_), email, *proof,
          meta_.Extract(request));
      return response.ExtractValue();
    }
    if (action == "phone_change" || action == "phone_remove") {
      const domain::value_objects::Phone number{*target};
      accounts_.ChangePhone(
          auth::RequireAccessContext(request, authentication_), number,
          action == "phone_remove", *proof);
      return NoContent(request);
    }
    if (action == "username_change") {
      const domain::value_objects::Username name{*target};
      accounts_.Rename(auth::RequireAccessContext(request, authentication_),
                       name, *proof);
      return NoContent(request);
    }
  } catch (const std::invalid_argument&) {
    return invalid();
  }
  return invalid();
}

RestoreAccountHandler::RestoreAccountHandler(
    const userver::components::ComponentConfig& config,
    const userver::components::ComponentContext& context)
    : FactorHandler(config, context),
      accounts_(context.FindComponent<components::AuthApplicationComponent>()
                    .GetAccountService()) {}

RestoreAccountHandler::Value RestoreAccountHandler::Handle(
    const HttpRequest& request, const Value& body) const {
  const auto action = utils::GetString(body, "action");
  const auto username = utils::GetString(body, "username");
  const auto password = utils::GetString(body, "password");
  const auto totp = utils::GetString(body, "totp");
  if ((action != "reactivate" && action != "cancel_deletion") || !username ||
      !password || body.GetSize() != (totp ? 4u : 3u) ||
      (totp && (totp->size() != 6 ||
                totp->find_first_not_of("0123456789") != std::string::npos)))
    return utils::BadRequestResponse(request, "auth.account.validation_failed",
                                     "invalid return request");
  application::contracts::SignInCommand cmd;
  cmd.username = *username;
  cmd.password = *password;
  cmd.totp = totp.value_or("");
  accounts_.Restore(cmd, action == "cancel_deletion", meta_.Extract(request));
  return NoContent(request);
}
}  // namespace smirkly::auth::api::v0::handlers
