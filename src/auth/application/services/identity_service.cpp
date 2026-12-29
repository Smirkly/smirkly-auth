#include <auth/application/services/identity_service.hpp>

#include <chrono>
#include <optional>
#include <string>
#include <utility>

#include <auth/application/errors/access_token_errors.hpp>
#include <auth/application/errors/sign_up_errors.hpp>
#include <auth/application/errors/verify_email_errors.hpp>
#include <auth/application/factories/email_outbox_factory.hpp>
#include <auth/application/factories/email_verification_factory.hpp>
#include <auth/application/factories/user_factory.hpp>
#include <auth/application/validation/email_validator.hpp>

namespace smirkly::auth::application::services {

IdentityService::IdentityService(Dependencies deps,
                                 policies::SignUpPolicy sign_up_policy)
    : deps_(deps), sign_up_validator_(std::move(sign_up_policy)) {}

contracts::SignUpResult IdentityService::SignUp(
    const contracts::SignUpCommand& cmd, const contracts::RequestMeta& meta) {
  const auto runtime = deps_.policies.Get();
  const auto& sign_up_policy = runtime.sign_up;
  const auto input = sign_up_validator_.ValidateAndNormalize(cmd);
  const auto& normalized_username = input.username.Value();

  if (meta.ip && sign_up_policy.max_attempts_per_ip > 0) {
    const auto now = std::chrono::system_clock::now();
    auto tx = deps_.transactions.Begin("auth.sign_up.rate_limit");
    if (!deps_.attempts.TryRecordAttempt(*tx, *meta.ip, now,
                                         now - sign_up_policy.window,
                                         sign_up_policy.max_attempts_per_ip)) {
      throw errors::TooManySignUpAttempts("too many sign-up attempts");
    }
    tx->Commit();
  }

  if (deps_.users.ExistsByUsername(normalized_username)) {
    throw errors::UsernameTaken("username taken");
  }
  if (input.email && deps_.users.ExistsByEmail(input.email->Value())) {
    throw errors::EmailTaken("email taken");
  }
  if (input.phone && deps_.users.ExistsByPhone(input.phone->Value())) {
    throw errors::PhoneTaken("phone taken");
  }

  const std::string password_hash = deps_.passwords.Hash(input.password);

  std::optional<std::string> email;
  if (input.email) {
    email = input.email->Value();
  }

  std::optional<std::string> phone;
  if (input.phone) {
    phone = input.phone->Value();
  }

  auto new_user_data = factories::UserFactory::CreateFromSignUp(
      normalized_username, password_hash, std::move(email), std::move(phone));

  auto tx = deps_.transactions.Begin("auth.sign_up");
  domain::entities::User user = deps_.users.Insert(*tx, new_user_data);

  if (user.email) {
    const std::string raw_code = deps_.codes.Generate();
    const std::string code_hash = deps_.code_hasher.Hash(user.id, raw_code);
    const auto now = std::chrono::system_clock::now();

    auto verification_data = factories::EmailVerificationFactory::Create(
        user.id, code_hash, meta, now, runtime.email_verification.code_ttl);
    const auto verification =
        deps_.verifications.Insert(*tx, verification_data);

    auto job = factories::EmailOutboxFactory::VerificationEmail(
        *user.email, raw_code, verification.id, meta.email_locale);
    deps_.outbox.Insert(*tx, job);
  }

  tx->Commit();
  return {std::move(user)};
}

void IdentityService::VerifyEmail(const contracts::VerifyEmailCommand& cmd,
                                  const contracts::RequestMeta& meta) {
  const auto policy = deps_.policies.Get().email_verification;
  const auto now = std::chrono::system_clock::now();
  const auto email =
      validation::ValidateEmail<errors::VerificationValidation>(cmd.email);
  const auto user_opt =
      deps_.users.FindByEmail(email, ports::ReadConsistency::kStrong);

  if (user_opt && user_opt->is_email_verified) {
    throw errors::AlreadyVerified("User already verified");
  }

  std::optional<std::string> user_id;
  if (user_opt) {
    user_id = user_opt->id;
  }

  const auto since = now - policy.rate_limit_window;
  {
    auto tx = deps_.transactions.Begin("auth.verify_email.record_attempt");
    if (!deps_.verifications.TryRecordAttempt(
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
      throw errors::TooManyVerificationAttempts(
          "too many verification attempts");
    }
    tx->Commit();
  }

  if (!user_opt) {
    throw errors::UserNotFound("User not found");
  }

  const auto verification_opt = deps_.verifications.FindActiveByUserId(
      user_opt->id, now, policy.max_code_attempts);
  if (!verification_opt) {
    throw errors::CodeExpired("Verification code expired or not found");
  }

  const auto& verification = *verification_opt;
  if (!deps_.code_hasher.Verify(user_opt->id, cmd.code,
                                verification.code_hash)) {
    auto tx = deps_.transactions.Begin("auth.verify_email.invalid_code");
    deps_.verifications.IncrementAttempts(*tx, verification.id, now,
                                          policy.max_code_attempts);
    tx->Commit();
    throw errors::InvalidCode("Invalid verification code");
  }

  auto tx = deps_.transactions.Begin("auth.verify_email");
  const auto current = deps_.users.LockById(*tx, user_opt->id);
  if (!current || current->email != user_opt->email) {
    throw errors::CodeExpired("Email address changed");
  }
  if (current->is_email_verified) {
    throw errors::AlreadyVerified("User already verified");
  }
  if (!deps_.verifications.MarkUsed(*tx, verification.id,
                                    std::chrono::system_clock::now(),
                                    policy.max_code_attempts)) {
    throw errors::CodeExpired(
        "Verification code expired, exhausted, or already used");
  }
  deps_.users.SetEmailVerified(*tx, user_opt->id, true);
  tx->Commit();
}

void IdentityService::ResendEmailVerification(
    const contracts::ResendEmailVerificationCommand& cmd,
    const contracts::RequestMeta& meta) {
  const auto policy = deps_.policies.Get().email_verification;
  const auto now = std::chrono::system_clock::now();
  const auto email =
      validation::ValidateEmail<errors::VerificationValidation>(cmd.email);
  const auto user_opt =
      deps_.users.FindByEmail(email, ports::ReadConsistency::kStrong);

  std::optional<std::string> user_id;
  if (user_opt) {
    user_id = user_opt->id;
  }

  const auto since = now - policy.rate_limit_window;
  auto tx = deps_.transactions.Begin("auth.resend_email_verification");
  if (!deps_.verifications.TryRecordAttempt(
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
    throw errors::TooManyVerificationAttempts("too many verification attempts");
  }

  if (user_opt && !user_opt->is_email_verified && user_opt->email) {
    const auto current = deps_.users.LockById(*tx, user_opt->id);
    if (!current || current->email != user_opt->email ||
        current->is_email_verified) {
      tx->Commit();
      return;
    }
    const auto issued_at = std::chrono::system_clock::now();
    deps_.verifications.MarkActiveUsedByUserId(*tx, current->id, issued_at);

    const std::string raw_code = deps_.codes.Generate();
    const std::string code_hash = deps_.code_hasher.Hash(current->id, raw_code);
    auto verification_data = factories::EmailVerificationFactory::Create(
        current->id, code_hash, meta, issued_at, policy.code_ttl);
    const auto verification =
        deps_.verifications.Insert(*tx, verification_data);

    auto job = factories::EmailOutboxFactory::VerificationEmail(
        *current->email, raw_code, verification.id, meta.email_locale);
    deps_.outbox.Insert(*tx, job);
  }

  tx->Commit();
}

contracts::MeResult IdentityService::GetCurrentUser(
    const contracts::AuthContext& context) const {
  const auto user_opt = deps_.users.FindById(context.user_id.Value(),
                                             ports::ReadConsistency::kStrong);
  if (!user_opt) {
    throw errors::AuthUserNotFound("user not found");
  }

  return {
      .user = *user_opt,
      .session_id = context.session_id,
  };
}

}  // namespace smirkly::auth::application::services
