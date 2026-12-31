#include <auth/application/errors/sign_in_errors.hpp>
#include <auth/application/services/authentication_service.hpp>

namespace smirkly::auth::application::services {
namespace {
void CheckLimit(ports::FactorRepository& factors, ports::DbTransaction& tx,
                const domain::UserId& id) {
  if (!factors.Allowed(tx, id))
    throw errors::TooManySignInAttempts("too many attempts");
}

// Called before performing any mutation other than recording the failure.
[[noreturn]] void Reject(
    ports::FactorRepository& factors, ports::DbTransaction& tx,
    const domain::UserId& id,
    contracts::CredentialUse use = contracts::CredentialUse::kAction) {
  factors.Reject(tx, id, use);
  tx.Commit();
  throw errors::MfaRejected("invalid confirmation");
}
}  // namespace

void AuthenticationService::VerifyFactor(ports::DbTransaction& tx,
                                         const domain::UserId& id,
                                         const std::string& code,
                                         contracts::CredentialUse use) {
  const auto current = deps_.factors.Current(tx, id);
  if (!current) {
    if (!code.empty()) throw errors::MfaRejected("no registered authenticator");
    return;
  }
  if (code.empty()) throw errors::MfaRequired("additional factor required");
  CheckLimit(deps_.factors, tx, id);
  const auto step = deps_.factor_security.Match(id, current->sealed, code);
  if (!step || *step <= current->last_step ||
      !deps_.factors.Accept(tx, id, *step))
    Reject(deps_.factors, tx, id, use);
}

AuthenticationService::Enrollment AuthenticationService::BeginEnrollment(
    const contracts::AuthContext& ctx, const std::string& proof) {
  auto tx = deps_.transactions.Begin("auth.totp.enroll");
  ConsumeActionProof(*tx, ctx, "totp_enroll", "", proof);
  const auto token = deps_.refresh_tokens.Generate();
  auto seed = deps_.factor_security.Generate(ctx.user_id);
  if (!deps_.factors.Enroll(
          *tx, ctx.user_id,
          deps_.factor_security.Verifier("enrollment:" + token), seed.sealed,
          ctx.session_id.Value(), std::nullopt))
    throw errors::MfaRejected("recovery in progress");
  tx->Commit();
  return {token, std::move(seed.secret)};
}

AuthenticationService::Enrollment AuthenticationService::BeginRecovery(
    const contracts::SignInCommand& cmd, const std::string& code,
    const contracts::RequestMeta& meta) {
  const auto input = sign_in_validator_.ValidateAndNormalize(cmd);
  if (!input.username) throw errors::SignInValidation("username required");
  const auto owner = deps_.users.FindByUsername(
      *input.username, ports::ReadConsistency::kStrong);
  VerifyCredentials(owner, cmd.password, input.rate_limit_identifier, meta,
                    deps_.policies.Get().sign_in);
  auto tx = deps_.transactions.Begin("auth.totp.recover");
  const auto current = deps_.users.LockById(*tx, owner->id);
  if (!current || current->password != owner->password ||
      current->username != owner->username)
    throw errors::InvalidCredentials("invalid credentials");
  const domain::UserId id{owner->id};
  CheckLimit(deps_.factors, *tx, id);
  const auto token = deps_.refresh_tokens.Generate();
  auto seed = deps_.factor_security.Generate(id);
  if (!deps_.factors.Enroll(
          *tx, id, deps_.factor_security.Verifier("enrollment:" + token),
          seed.sealed, std::nullopt,
          deps_.factor_security.Verifier("recovery:" + owner->id + ":" + code)))
    Reject(deps_.factors, *tx, id);
  tx->Commit();
  return {token, std::move(seed.secret)};
}

std::vector<std::string> AuthenticationService::ConfirmEnrollment(
    const std::optional<contracts::AuthContext>& ctx, const std::string& token,
    const std::string& code) {
  auto tx = deps_.transactions.Begin("auth.totp.confirm");
  const auto verifier = deps_.factor_security.Verifier("enrollment:" + token);
  const auto owner = ctx ? std::optional{ctx->user_id}
                         : deps_.factors.RecoveryOwner(*tx, verifier);
  if (!owner || !deps_.users.LockById(*tx, owner->Value()))
    throw errors::MfaRejected("invalid enrollment");
  std::optional<std::string> sid;
  std::optional<domain::TokenFamilyId> keep;
  if (ctx) {
    keep = LockCurrent(*tx, *ctx).token_family_id;
    sid = ctx->session_id.Value();
  }
  // Recheck the claim after waiting for the owner, including reset, reissue
  // and a different request completing this same enrollment.
  const auto pending = deps_.factors.Pending(*tx, *owner, verifier, sid);
  if (!pending) throw errors::MfaRejected("invalid enrollment");
  CheckLimit(deps_.factors, *tx, *owner);
  const auto step = deps_.factor_security.Match(*owner, *pending, code);
  if (!step) Reject(deps_.factors, *tx, *owner);
  if (!deps_.factors.Activate(*tx, *owner, verifier, *step, !ctx))
    throw errors::MfaRejected("expired enrollment");
  auto codes = IssueRecoveryCodes(*tx, *owner);
  if (keep) {
    deps_.sessions.RevokeOtherFamilies(*tx, *owner, *keep);
  } else {
    deps_.sessions.RevokeAllByUserId(*tx, *owner);
  }
  tx->Commit();
  return codes;
}

std::string AuthenticationService::TrustDevice(
    const contracts::AuthContext& ctx, const std::string& device_id,
    const std::string& proof) {
  auto tx = deps_.transactions.Begin("auth.device.trust");
  ConsumeActionProof(*tx, ctx, "device_trust", device_id, proof);
  const auto token = deps_.refresh_tokens.Generate();
  if (!deps_.factors.GrantTrust(
          *tx, ctx, device_id,
          deps_.factor_security.Verifier("trust:" + ctx.user_id.Value() + ":" +
                                         device_id + ":" + token)))
    throw errors::MfaRejected(
        "trust requires the current bound device and TOTP");
  tx->Commit();
  return token;
}

void AuthenticationService::DisableTotp(const contracts::AuthContext& ctx,
                                        const std::string& proof) {
  auto tx = deps_.transactions.Begin("auth.totp.disable");
  ConsumeActionProof(*tx, ctx, "totp_disable", "", proof);
  if (!deps_.factors.Disable(*tx, ctx.user_id))
    throw errors::MfaRejected("no active authenticator");
  tx->Commit();
}
}  // namespace smirkly::auth::application::services
