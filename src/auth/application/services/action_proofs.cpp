#include <auth/application/errors/access_token_errors.hpp>
#include <auth/application/errors/sign_in_errors.hpp>
#include <auth/application/services/authentication_service.hpp>

namespace smirkly::auth::application::services {
namespace {
// The server supplies the action from a fixed alphabet and the proof is a
// fixed-length random string. A verifier never reveals the destination.
std::string Scope(const std::string& action, const std::string& target,
                  const std::string& proof) {
  // Invalidate pre-upgrade proofs that could have come from a passkey.
  const auto prefix =
      action == "account_deactivate" || action == "account_delete" ? "return:"
                                                                   : "action:";
  return prefix + action + ":" + proof + ":" + target;
}
}  // namespace

domain::entities::Session AuthenticationService::LockCurrent(
    ports::DbTransaction& tx, const contracts::AuthContext& ctx) {
  const auto current = deps_.sessions.LockById(tx, ctx.user_id, ctx.session_id);
  if (!current || current->revoked_at ||
      policies::IsExpired(*current, std::chrono::system_clock::now()))
    throw errors::AuthSessionRevoked("current session is no longer active");
  return *current;
}

std::string AuthenticationService::ConfirmAction(
    const contracts::AuthContext& ctx, const std::string& action,
    const std::string& target, const std::string& password,
    const contracts::RequestMeta& meta, const std::string& totp) {
  const auto owner = deps_.users.FindById(ctx.user_id.Value(),
                                          ports::ReadConsistency::kStrong);
  if (!owner) throw errors::AuthUserNotFound("user not found");
  VerifyCredentials(owner, password, "username:" + owner->username, meta,
                    deps_.policies.Get().sign_in);
  auto tx = deps_.transactions.Begin("auth.action.confirm");
  LockCurrent(*tx, ctx);
  const auto current = deps_.users.LockById(*tx, ctx.user_id.Value());
  if (!current || current->password != owner->password)
    throw errors::InvalidCredentials("invalid credentials");
  VerifyFactor(*tx, ctx.user_id, totp);
  auto proof = IssueActionProof(*tx, ctx, action, target);
  tx->Commit();
  return proof;
}

std::string AuthenticationService::IssueActionProof(
    ports::DbTransaction& tx, const contracts::AuthContext& ctx,
    const std::string& action, const std::string& target) {
  const auto proof = deps_.refresh_tokens.Generate();
  deps_.factors.Issue(
      tx, ctx, deps_.factor_security.Verifier(Scope(action, target, proof)));
  return proof;
}

void AuthenticationService::ConsumeActionProof(
    ports::DbTransaction& tx, const contracts::AuthContext& ctx,
    const std::string& action, const std::string& target,
    const std::string& proof) {
  LockCurrent(tx, ctx);
  if (proof.size() != 43 ||
      !deps_.factors.Consume(
          tx, ctx,
          deps_.factor_security.Verifier(Scope(action, target, proof))))
    throw errors::InvalidActionProof("confirm this action again");
}

std::vector<std::string> AuthenticationService::ReplaceRecoveryCodes(
    const contracts::AuthContext& ctx, const std::string& proof) {
  auto tx = deps_.transactions.Begin("auth.recovery_codes.replace");
  ConsumeActionProof(*tx, ctx, "recovery_codes", "", proof);
  if (!deps_.factors.Current(*tx, ctx.user_id))
    throw errors::MfaRejected("no active authenticator");
  auto codes = IssueRecoveryCodes(*tx, ctx.user_id);
  tx->Commit();
  return codes;
}

std::vector<std::string> AuthenticationService::IssueRecoveryCodes(
    ports::DbTransaction& tx, const domain::UserId& user_id) {
  std::vector<std::string> codes, verifiers;
  for (int i = 0; i < 8; ++i) {
    codes.push_back(deps_.refresh_tokens.Generate());
    verifiers.push_back(deps_.factor_security.Verifier(
        "recovery:" + user_id.Value() + ":" + codes.back()));
  }
  deps_.factors.ReplaceCodes(tx, user_id, verifiers);
  return codes;
}
}  // namespace smirkly::auth::application::services
