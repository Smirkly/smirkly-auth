#include <auth/application/services/password_service.hpp>

#include <chrono>
#include <optional>
#include <stdexcept>
#include <string>
#include <utility>

#include <auth/application/errors/access_token_errors.hpp>
#include <auth/application/errors/change_password_errors.hpp>
#include <auth/application/errors/password_reset_errors.hpp>
#include <auth/application/factories/email_outbox_factory.hpp>
#include <auth/application/policies/session_window.hpp>
#include <auth/application/validation/email_validator.hpp>

namespace smirkly::auth::application::services {

PasswordService::PasswordService(Dependencies deps,
                                 policies::PasswordPolicy password_policy)
    : deps_(deps), password_validator_(std::move(password_policy)) {}

PasswordService::PreparedChange PasswordService::PrepareChange(
    contracts::ChangePasswordCommand cmd) const {
  PreparedChange change;
  try {
    validation::PasswordValidator::ValidateExisting(cmd.current_password);
    change.normalized_password =
        password_validator_.ValidateAndNormalize(cmd.new_password);
  } catch (const std::invalid_argument& e) {
    throw errors::ChangePasswordValidation(e.what());
  }
  // Keep the original bytes for comparison against pre-NFC hashes.
  change.command = std::move(cmd);
  return change;
}

void PasswordService::ChangePassword(const contracts::AuthContext& context,
                                     const PreparedChange& change) {
  const auto& cmd = change.command;
  const auto& new_password = change.normalized_password;
  const auto user_opt = deps_.users.FindById(context.user_id.Value(),
                                             ports::ReadConsistency::kStrong);
  if (!user_opt) {
    throw errors::AuthUserNotFound("user not found");
  }

  if (!validation::VerifyExistingPassword(deps_.passwords, cmd.current_password,
                                          user_opt->password)) {
    throw errors::InvalidCurrentPassword("invalid current password");
  }
  if (validation::PasswordValidator::MatchesUsername(new_password,
                                                     user_opt->username)) {
    throw errors::ChangePasswordValidation(
        "password is based on username, choose a unique passphrase");
  }
  if (validation::VerifyExistingPassword(deps_.passwords, cmd.new_password,
                                         user_opt->password)) {
    throw errors::ChangePasswordValidation(
        "new password must differ from current password");
  }

  const auto new_password_hash = deps_.passwords.Hash(new_password);
  auto tx = deps_.transactions.Begin("auth.change_password");
  // Argon2 runs before the transaction. Recheck both the caller and the
  // credential snapshot under the same owner lock used by sign-in.
  const auto current = deps_.users.LockById(*tx, context.user_id.Value());
  if (!current) {
    throw errors::AuthUserNotFound("user not found");
  }
  const auto session =
      deps_.sessions.LockById(*tx, context.user_id, context.session_id);
  if (!session || session->revoked_at ||
      policies::IsExpired(*session, std::chrono::system_clock::now())) {
    throw errors::AuthSessionRevoked("current session is no longer active");
  }
  if (current->password != user_opt->password ||
      current->username != user_opt->username) {
    throw errors::InvalidCurrentPassword("invalid current password");
  }
  deps_.resets.MarkActiveUsedByUserId(*tx, current->id,
                                      std::chrono::system_clock::now());
  deps_.users.UpdatePasswordHash(*tx, context.user_id.Value(),
                                 new_password_hash);
  deps_.sessions.RevokeAllByUserId(*tx, context.user_id);
  tx->Commit();
}

void PasswordService::RequestReset(
    const contracts::RequestPasswordResetCommand& cmd,
    const contracts::RequestMeta& meta) {
  const auto policy = deps_.policies.Get().password_reset;
  const auto now = std::chrono::system_clock::now();
  const auto email =
      validation::ValidateEmail<errors::PasswordResetValidation>(cmd.email);
  const auto user_opt =
      deps_.users.FindByEmail(email, ports::ReadConsistency::kStrong);

  std::optional<std::string> user_id;
  if (user_opt) {
    user_id = user_opt->id;
  }

  const auto since = now - policy.rate_limit_window;
  auto tx = deps_.transactions.Begin("auth.password_reset.request");
  if (!deps_.resets.TryRecordAttempt(
          *tx, {
                   .purpose = ports::EmailAttempt::kDelivery,
                   .email = email,
                   .user_id = user_id,
                   .ip = meta.ip,
                   .user_agent = meta.user_agent,
                   .now = now,
                   .since = since,
                   .max_attempts_per_email = policy.max_attempts_per_email,
                   .max_attempts_per_user = policy.max_attempts_per_user,
                   .max_attempts_per_ip = policy.max_attempts_per_ip,
               })) {
    throw errors::TooManyPasswordResetAttempts(
        "too many password reset attempts");
  }

  if (user_opt && user_opt->email) {
    const auto current = deps_.users.LockById(*tx, user_opt->id);
    if (!current || current->email != user_opt->email ||
        current->password != user_opt->password) {
      // Keep the attempt and the same public response as for an unknown email.
      tx->Commit();
      return;
    }
    const auto issued_at = std::chrono::system_clock::now();
    deps_.resets.MarkActiveUsedByUserId(*tx, current->id, issued_at);

    const std::string raw_token = deps_.reset_tokens.Generate();
    const std::string token_hash = deps_.reset_token_hasher.Hash(raw_token);
    const auto reset =
        deps_.resets.Insert(*tx, ports::NewPasswordResetData{
                                     .user_id = user_opt->id,
                                     .token_hash = token_hash,
                                     .expires_at = issued_at + policy.token_ttl,
                                     .ip = meta.ip,
                                     .user_agent = meta.user_agent,
                                 });

    auto job = factories::EmailOutboxFactory::PasswordResetEmail(
        *user_opt->email, raw_token, reset.id, meta.email_locale);
    deps_.outbox.Insert(*tx, job);
  }

  tx->Commit();
}

void PasswordService::ConfirmReset(
    const contracts::ConfirmPasswordResetCommand& cmd,
    const contracts::RequestMeta& meta) {
  std::string new_password;
  try {
    new_password = password_validator_.ValidateAndNormalize(cmd.new_password);
  } catch (const std::invalid_argument& e) {
    throw errors::PasswordResetValidation(e.what());
  }

  const auto policy = deps_.policies.Get().password_reset;
  const auto now = std::chrono::system_clock::now();
  const auto email =
      validation::ValidateEmail<errors::PasswordResetValidation>(cmd.email);
  const auto user_opt =
      deps_.users.FindByEmail(email, ports::ReadConsistency::kStrong);

  std::optional<std::string> user_id;
  if (user_opt) {
    user_id = user_opt->id;
  }

  const auto since = now - policy.rate_limit_window;
  {
    auto tx =
        deps_.transactions.Begin("auth.password_reset.confirm.record_attempt");
    if (!deps_.resets.TryRecordAttempt(
            *tx, {
                     .purpose = ports::EmailAttempt::kConfirmation,
                     .email = email,
                     .user_id = user_id,
                     .ip = meta.ip,
                     .user_agent = meta.user_agent,
                     .now = now,
                     .since = since,
                     .max_attempts_per_email = policy.max_attempts_per_email,
                     .max_attempts_per_user = policy.max_attempts_per_user,
                     .max_attempts_per_ip = policy.max_attempts_per_ip,
                 })) {
      throw errors::TooManyPasswordResetAttempts(
          "too many password reset attempts");
    }
    tx->Commit();
  }

  if (!user_opt) {
    throw errors::InvalidPasswordResetToken("invalid password reset token");
  }

  const auto reset_opt = deps_.resets.FindActiveByUserId(
      user_opt->id, now, policy.max_token_attempts);
  if (!reset_opt) {
    throw errors::PasswordResetExpired(
        "password reset token expired or not found");
  }

  const auto& reset = *reset_opt;
  if (!deps_.reset_token_hasher.Verify(cmd.token, reset.token_hash)) {
    auto tx = deps_.transactions.Begin("auth.password_reset.invalid_token");
    deps_.resets.IncrementAttempts(*tx, reset.id, now,
                                   policy.max_token_attempts);
    tx->Commit();
    throw errors::InvalidPasswordResetToken("invalid password reset token");
  }

  if (validation::PasswordValidator::MatchesUsername(new_password,
                                                     user_opt->username)) {
    throw errors::PasswordResetValidation(
        "password is based on username, choose a unique passphrase");
  }
  if (validation::VerifyExistingPassword(deps_.passwords, cmd.new_password,
                                         user_opt->password)) {
    throw errors::PasswordResetValidation(
        "new password must differ from current password");
  }

  const auto new_password_hash = deps_.passwords.Hash(new_password);
  auto tx = deps_.transactions.Begin("auth.password_reset.confirm");
  // Take the owner before the reset row, just like change and issuance.
  // Time spent hashing or waiting for the lock counts against the token TTL.
  const auto current = deps_.users.LockById(*tx, user_opt->id);
  if (!current || current->email != user_opt->email ||
      current->password != user_opt->password ||
      current->username != user_opt->username ||
      !deps_.resets.MarkUsed(*tx, reset.id, std::chrono::system_clock::now(),
                             policy.max_token_attempts)) {
    throw errors::InvalidPasswordResetToken(
        "password reset token expired, exhausted, or already used");
  }
  deps_.users.UpdatePasswordHash(*tx, user_opt->id, new_password_hash);
  deps_.sessions.RevokeAllByUserId(*tx, domain::UserId{user_opt->id});
  tx->Commit();
}

}  // namespace smirkly::auth::application::services
