#include <auth/application/errors/access_token_errors.hpp>
#include <auth/application/errors/sign_in_errors.hpp>
#include <auth/application/services/authentication_service.hpp>
#include <auth/application/services/passkey_service.hpp>
#include <regex>

namespace smirkly::auth::application::services {
PasskeyService::PasskeyService(Dependencies deps, std::string origin)
    : deps_(deps), origin_(std::move(origin)) {
  if (origin_.empty()) return;
  std::smatch match;
  if (!std::regex_match(origin_, match,
                        std::regex{R"(^https://([a-z0-9.-]+)(:[0-9]{1,5})?$)"}))
    throw std::invalid_argument("invalid passkey HTTPS origin");
  rp_id_ = match[1].str();
}

std::string PasskeyService::Verifier(const std::string& challenge) const {
  return deps_.factor_security.Verifier("passkey:" + origin_ + ":" + challenge);
}

PasskeyService::Options PasskeyService::Begin(
    const ports::PasskeyScope& scope, const contracts::RequestMeta& meta) {
  if (origin_.empty()) throw errors::MfaUnavailable("passkeys disabled");
  auto tx = deps_.transactions.Begin("auth.passkeys.begin");
  ports::security::RequestBucket bucket;
  Options options{rp_id_, deps_.tokens.Generate(), {}, {}};
  if (scope.context) {
    const auto& ctx = *scope.context;
    deps_.authentication.LockCurrent(*tx, ctx);
    const auto user = deps_.users.LockById(*tx, ctx.user_id.Value());
    if (!user) throw errors::AuthUserNotFound("user not found");
    options.username = user->username;
    options.keys = deps_.keys.List(*tx, ctx.user_id);
    bucket.current = ctx.user_id.Value();
  } else {
    bucket = ports::security::RequestBucket::ForAddress(
        deps_.budget_hasher, "passkey-ip:" + meta.ip.value_or(""));
  }
  if (!deps_.keys.Issue(*tx, scope, Verifier(options.challenge), bucket))
    throw errors::TooManySignInAttempts("too many pending passkey requests");
  tx->Commit();
  return options;
}

void PasskeyService::Register(const contracts::AuthContext& ctx,
                              const ports::security::PasskeyResponse& response,
                              const std::string& proof) {
  auto tx = deps_.transactions.Begin("auth.passkeys.register");
  deps_.authentication.LockCurrent(*tx, ctx);
  const auto scope =
      deps_.keys.Consume(*tx, Verifier(response.challenge), "register", ctx);
  if (!scope) throw errors::MfaRejected("expired passkey request");
  deps_.authentication.ConsumeActionProof(*tx, ctx, "passkey_add",
                                          scope->target, proof);
  const auto key = deps_.webauthn.Register(origin_, rp_id_, response);
  if (!deps_.keys.Add(*tx, ctx.user_id, response.id, scope->target, key))
    throw errors::MfaRejected("passkey rejected");
  tx->Commit();
}

std::vector<ports::PasskeySummary> PasskeyService::List(
    const contracts::AuthContext& ctx) {
  auto tx = deps_.transactions.Begin("auth.passkeys.list");
  deps_.authentication.LockCurrent(*tx, ctx);
  auto list = deps_.keys.List(*tx, ctx.user_id);
  tx->Commit();
  return list;
}

void PasskeyService::Cancel(const std::optional<contracts::AuthContext>& ctx,
                            const std::string& purpose,
                            const std::string& challenge) {
  auto tx = deps_.transactions.Begin("auth.passkeys.cancel");
  if (ctx) deps_.authentication.LockCurrent(*tx, *ctx);
  deps_.keys.Consume(*tx, Verifier(challenge), purpose, ctx);
  tx->Commit();
}

ports::PasskeyScope PasskeyService::Verify(
    ports::DbTransaction& tx, const std::optional<contracts::AuthContext>& ctx,
    const ports::security::PasskeyAssertion& assertion,
    const ports::PasskeyRepository::Credential& credential) {
  auto scope = deps_.keys.Consume(tx, Verifier(assertion.response.challenge),
                                  ctx ? "confirm" : "sign_in", ctx,
                                  assertion.response.id);
  if (!scope || (ctx && credential.owner != ctx->user_id))
    throw errors::MfaRejected("invalid passkey challenge");
  const auto verified = deps_.webauthn.Verify(
      origin_, rp_id_, credential.owner.Value(), assertion, credential.key);
  if (!deps_.keys.Use(tx, credential.owner, assertion.response.id, verified))
    throw errors::MfaRejected("passkey rejected");
  return *scope;
}

contracts::SignInResult PasskeyService::SignIn(
    const ports::security::PasskeyAssertion& assertion,
    const contracts::RequestMeta& meta,
    std::optional<contracts::Installation> device) {
  auto tx = deps_.transactions.Begin("auth.passkeys.sign_in");
  const auto credential = deps_.keys.Find(*tx, assertion.response.id);
  if (!credential) throw errors::MfaRejected("passkey rejected");
  const auto user = deps_.users.LockById(*tx, credential->owner.Value());
  if (!user) throw errors::MfaRejected("passkey rejected");
  Verify(*tx, std::nullopt, assertion, *credential);
  const auto runtime = deps_.policies.Get();
  if (runtime.sign_in.require_verified_email && user->email &&
      !user->is_email_verified)
    throw errors::EmailNotVerified("email is not verified");
  contracts::SignInCommand input;
  input.device = std::move(device);
  return deps_.authentication.IssueSession(*tx, *user, input, meta,
                                           runtime.session);
}

bool PasskeyService::CanConfirm(const std::string& action) {
  return action != "account_deactivate" && action != "account_delete";
}

std::string PasskeyService::Confirm(
    const contracts::AuthContext& ctx,
    const ports::security::PasskeyAssertion& assertion) {
  auto tx = deps_.transactions.Begin("auth.passkeys.confirm");
  deps_.authentication.LockCurrent(*tx, ctx);
  const auto credential = deps_.keys.Find(*tx, assertion.response.id);
  if (!credential) throw errors::MfaRejected("passkey rejected");
  const auto scope = Verify(*tx, ctx, assertion, *credential);
  if (!CanConfirm(scope.action))
    throw errors::MfaRejected("confirm using the account return method");
  if (scope.action == "passkey_remove" && scope.target == assertion.response.id)
    throw errors::MfaRejected("confirm using a surviving method");
  auto proof = deps_.authentication.IssueActionProof(*tx, ctx, scope.action,
                                                     scope.target);
  tx->Commit();
  return proof;
}

void PasskeyService::Remove(const contracts::AuthContext& ctx,
                            const std::string& id, const std::string& proof) {
  auto tx = deps_.transactions.Begin("auth.passkeys.remove");
  deps_.authentication.ConsumeActionProof(*tx, ctx, "passkey_remove", id,
                                          proof);
  if (!deps_.keys.Remove(*tx, ctx.user_id, id))
    throw errors::MfaRejected("passkey rejected");
  tx->Commit();
}
}  // namespace smirkly::auth::application::services
