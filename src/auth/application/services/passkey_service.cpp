#include <auth/application/errors/access_token_errors.hpp>
#include <auth/application/errors/sign_in_errors.hpp>
#include <auth/application/services/authentication_service.hpp>
#include <auth/application/services/passkey_service.hpp>
#include <regex>

namespace smirkly::auth::application::services {
PasskeyService::PasskeyService(AuthenticationService& auth,
                               ports::PasskeyRepository& keys,
                               const ports::security::WebAuthn& webauthn,
                               std::string origin)
    : auth_(auth),
      keys_(keys),
      webauthn_(webauthn),
      origin_(std::move(origin)) {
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
  ports::security::RequestBucket bucket;
  Options options{rp_id_, deps.refresh_tokens.Generate(), {}, {}};
  if (scope.context) {
    const auto& ctx = *scope.context;
    auth_.LockCurrent(*tx, ctx);
    const auto user = deps.users.LockById(*tx, ctx.user_id.Value());
    if (!user) throw errors::AuthUserNotFound("user not found");
    options.username = user->username;
    options.keys = keys_.List(*tx, ctx.user_id);
    bucket.current = ctx.user_id.Value();
  } else {
    bucket = ports::security::RequestBucket::ForAddress(
        deps.refresh_token_hasher, "passkey-ip:" + meta.ip.value_or(""));
  }
  if (!keys_.Issue(*tx, scope, Verifier(options.challenge), bucket))
    throw errors::TooManySignInAttempts("too many pending passkey requests");
  tx->Commit();
  return options;
}

void PasskeyService::Register(const contracts::AuthContext& ctx,
                              const ports::security::PasskeyResponse& response,
                              const std::string& proof) {
  auto tx = auth_.deps_.transactions.Begin("auth.passkeys.register");
  auth_.LockCurrent(*tx, ctx);
  const auto scope =
      keys_.Consume(*tx, Verifier(response.challenge), "register", ctx);
  if (!scope) throw errors::MfaRejected("expired passkey request");
  auth_.ConsumeActionProof(*tx, ctx, "passkey_add", scope->target, proof);
  const auto key = webauthn_.Register(origin_, rp_id_, response);
  if (!keys_.Add(*tx, ctx.user_id, response.id, scope->target, key))
    throw errors::MfaRejected("passkey rejected");
  tx->Commit();
}

std::vector<ports::PasskeySummary> PasskeyService::List(
    const contracts::AuthContext& ctx) {
  auto tx = auth_.deps_.transactions.Begin("auth.passkeys.list");
  auth_.LockCurrent(*tx, ctx);
  auto list = keys_.List(*tx, ctx.user_id);
  tx->Commit();
  return list;
}

void PasskeyService::Cancel(const std::optional<contracts::AuthContext>& ctx,
                            const std::string& purpose,
                            const std::string& challenge) {
  auto tx = auth_.deps_.transactions.Begin("auth.passkeys.cancel");
  if (ctx) auth_.LockCurrent(*tx, *ctx);
  keys_.Consume(*tx, Verifier(challenge), purpose, ctx);
  tx->Commit();
}

ports::PasskeyScope PasskeyService::Verify(
    ports::DbTransaction& tx, const std::optional<contracts::AuthContext>& ctx,
    const ports::security::PasskeyAssertion& assertion,
    const ports::PasskeyRepository::Credential& credential) {
  auto scope =
      keys_.Consume(tx, Verifier(assertion.response.challenge),
                    ctx ? "confirm" : "sign_in", ctx, assertion.response.id);
  if (!scope || (ctx && credential.owner != ctx->user_id))
    throw errors::MfaRejected("invalid passkey challenge");
  const auto verified = webauthn_.Verify(
      origin_, rp_id_, credential.owner.Value(), assertion, credential.key);
  if (!keys_.Use(tx, credential.owner, assertion.response.id, verified))
    throw errors::MfaRejected("passkey rejected");
  return *scope;
}

contracts::SignInResult PasskeyService::SignIn(
    const ports::security::PasskeyAssertion& assertion,
    const contracts::RequestMeta& meta,
    std::optional<contracts::Installation> device) {
  auto& deps = auth_.deps_;
  auto tx = deps.transactions.Begin("auth.passkeys.sign_in");
  const auto credential = keys_.Find(*tx, assertion.response.id);
  if (!credential) throw errors::MfaRejected("passkey rejected");
  const auto user = deps.users.LockById(*tx, credential->owner.Value());
  if (!user) throw errors::MfaRejected("passkey rejected");
  Verify(*tx, std::nullopt, assertion, *credential);
  const auto runtime = deps.policies.Get();
  if (runtime.sign_in.require_verified_email && user->email &&
      !user->is_email_verified)
    throw errors::EmailNotVerified("email is not verified");
  contracts::SignInCommand input;
  input.device = std::move(device);
  return auth_.IssueSession(*tx, *user, input, meta, runtime.session);
}

bool PasskeyService::CanConfirm(const std::string& action) {
  return action != "account_deactivate" && action != "account_delete";
}

std::string PasskeyService::Confirm(
    const contracts::AuthContext& ctx,
    const ports::security::PasskeyAssertion& assertion) {
  auto tx = auth_.deps_.transactions.Begin("auth.passkeys.confirm");
  auth_.LockCurrent(*tx, ctx);
  const auto credential = keys_.Find(*tx, assertion.response.id);
  if (!credential) throw errors::MfaRejected("passkey rejected");
  const auto scope = Verify(*tx, ctx, assertion, *credential);
  if (!CanConfirm(scope.action))
    throw errors::MfaRejected("confirm using the account return method");
  if (scope.action == "passkey_remove" && scope.target == assertion.response.id)
    throw errors::MfaRejected("confirm using a surviving method");
  auto proof = auth_.IssueActionProof(*tx, ctx, scope.action, scope.target);
  tx->Commit();
  return proof;
}

void PasskeyService::Remove(const contracts::AuthContext& ctx,
                            const std::string& id, const std::string& proof) {
  auto tx = auth_.deps_.transactions.Begin("auth.passkeys.remove");
  auth_.ConsumeActionProof(*tx, ctx, "passkey_remove", id, proof);
  if (!keys_.Remove(*tx, ctx.user_id, id))
    throw errors::MfaRejected("passkey rejected");
  tx->Commit();
}
}  // namespace smirkly::auth::application::services
