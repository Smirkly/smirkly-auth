#include <algorithm>
#include <auth/application/errors/access_token_errors.hpp>
#include <auth/application/errors/sign_in_errors.hpp>
#include <auth/application/errors/verify_email_errors.hpp>
#include <auth/application/factories/email_outbox_factory.hpp>
#include <auth/application/services/account_service.hpp>

namespace smirkly::auth::application::services {
void AccountService::Rename(const contracts::AuthContext& ctx,
                            const domain::value_objects::Username& name,
                            const std::string& proof) {
  auto tx = deps_.transactions.Begin("auth.account.rename");
  deps_.authentication.ConsumeActionProof(*tx, ctx, "username_change",
                                          name.Value(), proof);
  deps_.accounts.Rename(*tx, ctx.user_id, name.Value());
  tx->Commit();
}

void AccountService::ChangePhone(const contracts::AuthContext& ctx,
                                 const domain::value_objects::Phone& number,
                                 bool remove, const std::string& proof) {
  auto tx = deps_.transactions.Begin("auth.account.phone");
  deps_.authentication.ConsumeActionProof(
      *tx, ctx, remove ? "phone_remove" : "phone_change", number.Value(),
      proof);
  deps_.accounts.ChangePhone(*tx, ctx.user_id, number.Value(), remove);
  tx->Commit();
}

void AccountService::LimitEmail(ports::DbTransaction& tx,
                                const contracts::AuthContext& ctx,
                                const std::string& email,
                                const contracts::RequestMeta& meta,
                                const policies::EmailVerificationPolicy& policy,
                                ports::EmailAttempt purpose) {
  // Take the same budget locks as resend before acquiring the owner lock.
  const auto now = std::chrono::system_clock::now();
  if (!deps_.verifications.TryRecordAttempt(
          tx, {
                  .purpose = purpose,
                  .email = email,
                  .user_id = ctx.user_id.Value(),
                  .ip = meta.ip,
                  .user_agent = meta.user_agent,
                  .now = now,
                  .since = now - policy.rate_limit_window,
                  .max_attempts_per_email = policy.max_attempts_per_email,
                  .max_attempts_per_user = policy.max_attempts_per_user,
                  .max_attempts_per_ip = policy.max_attempts_per_ip,
              }))
    throw errors::TooManyVerificationAttempts("too many attempts");
}

std::string AccountService::RequestEmail(
    const contracts::AuthContext& ctx,
    const domain::value_objects::Email& email, const std::string& proof,
    const contracts::RequestMeta& meta) {
  const auto policy = deps_.policies.Get().email_verification;
  auto tx = deps_.transactions.Begin("auth.account.email.request");
  LimitEmail(*tx, ctx, email.Value(), meta, policy,
             ports::EmailAttempt::kDelivery);
  deps_.authentication.ConsumeActionProof(*tx, ctx, "email_change",
                                          email.Value(), proof);
  const auto code = deps_.codes.Generate();
  const auto id = deps_.ids.Generate();
  const auto hash =
      deps_.code_hasher.Hash("change:" + ctx.user_id.Value() + ":" + id, code);
  const auto ttl = std::min(policy.code_ttl, std::chrono::seconds{300});
  deps_.accounts.RequestEmail(*tx, ctx, id, email.Value(), hash,
                              static_cast<std::int32_t>(ttl.count()));
  deps_.outbox.Insert(*tx, factories::EmailOutboxFactory::VerificationEmail(
                               email.Value(), code, id, meta.email_locale));
  tx->Commit();
  return id;
}

void AccountService::CancelRecovery(ports::DbTransaction& tx,
                                    const domain::UserId& owner) {
  const auto now = std::chrono::system_clock::now();
  deps_.resets.MarkActiveUsedByUserId(tx, owner.Value(), now);
  deps_.verifications.MarkActiveUsedByUserId(tx, owner.Value(), now);
}

void AccountService::ConfirmEmail(const contracts::AuthContext& ctx,
                                  const std::string& id,
                                  const std::string& code,
                                  const contracts::RequestMeta& meta) {
  const auto policy = deps_.policies.Get().email_verification;
  auto tx = deps_.transactions.Begin("auth.account.email.confirm");
  const auto email = deps_.accounts.PendingEmail(*tx, ctx, id);
  LimitEmail(*tx, ctx, email, meta, policy, ports::EmailAttempt::kConfirmation);
  const auto session =
      deps_.sessions.LockById(*tx, ctx.user_id, ctx.session_id);
  if (!session || session->revoked_at ||
      policies::IsExpired(*session, std::chrono::system_clock::now()))
    throw errors::AuthSessionRevoked("current session is no longer active");
  // Another request may have superseded the code during the rate-limit check.
  const auto hash = deps_.accounts.AttemptEmail(
      *tx, ctx, id, static_cast<std::int32_t>(policy.max_code_attempts));
  if (!deps_.code_hasher.Verify("change:" + ctx.user_id.Value() + ":" + id,
                                code, hash)) {
    tx->Commit();
    throw errors::InvalidCode("invalid verification code");
  }
  deps_.accounts.ConfirmEmail(*tx, ctx.user_id, id);
  CancelRecovery(*tx, ctx.user_id);
  tx->Commit();
}

void AccountService::CancelEmail(const contracts::AuthContext& ctx,
                                 const std::string& id,
                                 const std::string& proof) {
  auto tx = deps_.transactions.Begin("auth.account.email.cancel");
  deps_.authentication.ConsumeActionProof(*tx, ctx, "email_cancel", id, proof);
  deps_.accounts.CancelEmail(*tx, ctx.user_id, id);
  tx->Commit();
}

std::optional<std::int64_t> AccountService::Suspend(
    const contracts::AuthContext& ctx, bool deletion,
    const std::string& proof) {
  auto tx = deps_.transactions.Begin("auth.account.suspend");
  deps_.authentication.ConsumeActionProof(
      *tx, ctx, deletion ? "account_delete" : "account_deactivate", "", proof);
  CancelRecovery(*tx, ctx.user_id);
  deps_.sessions.RevokeAllByUserId(*tx, ctx.user_id);
  const auto deadline = deps_.accounts.Suspend(*tx, ctx.user_id, deletion);
  tx->Commit();
  return deadline;
}

void AccountService::Restore(const contracts::SignInCommand& cmd, bool deletion,
                             const contracts::RequestMeta& meta) {
  deps_.authentication.RestoreAccount(deps_.accounts, cmd, deletion, meta);
}

void AuthenticationService::RestoreAccount(ports::AccountRepository& accounts,
                                           const contracts::SignInCommand& cmd,
                                           bool deletion,
                                           const contracts::RequestMeta& meta) {
  const auto input = sign_in_validator_.ValidateAndNormalize(cmd);
  if (!input.username) throw errors::SignInValidation("username required");
  const auto snapshot = [&] {
    auto tx = deps_.transactions.Begin("auth.account.suspended");
    auto result = accounts.FindSuspended(*tx, *input.username, deletion);
    tx->Commit();
    return result;
  }();
  // Argon2 and sign-in budgets run outside the owner lock. Do not grant
  // trust, start a session, or permit the normal recovery paths here.
  auto policy = deps_.policies.Get().sign_in;
  policy.require_verified_email = false;  // Return grants no session.
  VerifyCredentials(snapshot.owner, cmd.password, input.rate_limit_identifier,
                    meta, policy);
  auto tx = deps_.transactions.Begin("auth.account.restore");
  if (!accounts.LockSuspended(*tx, snapshot))
    throw errors::InvalidCredentials("invalid credentials");
  VerifyFactor(*tx, domain::UserId{snapshot.owner->id}, cmd.totp);
  if (!accounts.Restore(*tx, snapshot, deletion))
    throw errors::InvalidCredentials("invalid credentials");
  tx->Commit();
}
}  // namespace smirkly::auth::application::services
