#include <auth/application/errors/access_token_errors.hpp>
#include <auth/application/errors/sign_in_errors.hpp>
#include <auth/application/services/authentication_service.hpp>
#include <auth/application/services/passkey_service.hpp>
#include <regex>

namespace smirkly::auth::application::services {
PasskeyService::PasskeyService(AuthenticationService& auth,
                               ports::PasskeyRepository& keys,
                               std::string origin)
    : auth_(auth), keys_(keys), origin_(std::move(origin)) {
  if (origin_.empty()) return;
  std::smatch match;
  if (!std::regex_match(origin_, match,
                        std::regex{R"(^https://([a-z0-9.-]+)(:[0-9]{1,5})?$)"}))
    throw std::invalid_argument("invalid passkey HTTPS origin");
  rp_id_ = match[1].str();
}

std::string PasskeyService::Verifier(const std::string& challenge) const {
  return auth_.deps_.factor_security.Verifier("passkey:" + origin_ + ":" +
                                              challenge);
}

PasskeyService::Options PasskeyService::Begin(
    const ports::PasskeyScope& scope, const contracts::RequestMeta& meta) {
  if (origin_.empty()) throw errors::MfaUnavailable("passkeys disabled");
  auto& deps = auth_.deps_;
  auto tx = deps.transactions.Begin("auth.passkeys.begin");
  auto bucket = deps.factor_security.Verifier("ip:" + meta.ip.value_or(""));
  Options options{rp_id_, deps.refresh_tokens.Generate(), {}, {}};
  if (scope.context) {
    const auto& ctx = *scope.context;
    auth_.LockCurrent(*tx, ctx);
    const auto user = deps.users.LockById(*tx, ctx.user_id.Value());
    if (!user) throw errors::AuthUserNotFound("user not found");
    options.username = user->username;
    options.keys = keys_.List(*tx, ctx.user_id);
    bucket = ctx.user_id.Value();
  }
  if (!keys_.Issue(*tx, scope, Verifier(options.challenge), bucket))
    throw errors::TooManySignInAttempts("too many pending passkey requests");
  tx->Commit();
  return options;
}
}  // namespace smirkly::auth::application::services
