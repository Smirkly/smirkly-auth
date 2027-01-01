#include <auth/application/services/authentication_service.hpp>

#include <chrono>
#include <optional>
#include <stdexcept>
#include <string>
#include <utility>

#include <auth/application/errors/access_token_errors.hpp>
#include <auth/application/errors/refresh_errors.hpp>
#include <auth/application/errors/sign_in_errors.hpp>
#include <auth/application/factories/device_factory.hpp>
#include <auth/application/factories/session_factory.hpp>
#include <auth/application/policies/rate_limit_policy.hpp>
#include <auth/application/policies/session_activity_policy.hpp>
#include <auth/application/validation/password_validator.hpp>

namespace smirkly::auth::application::services {

AuthenticationService::AuthenticationService(Dependencies deps) : deps_(deps) {}

void AuthenticationService::VerifyCredentials(
    const std::optional<domain::entities::User>& user_opt,
    std::string_view password, std::string_view login_identifier,
    const contracts::RequestMeta& meta,
    const policies::SignInPolicy& sign_in_policy,
    contracts::CredentialUse use) {
  const auto now = std::chrono::system_clock::now();
  std::optional<std::string> user_id;
  if (user_opt) {
    user_id = user_opt->id;
  }

  const auto since = now - sign_in_policy.rate_limit_window;
  const auto counters = deps_.attempts.CountRecentAttempts(
      login_identifier, user_id, meta.ip, since);

  if (policies::IsRateLimitExceeded(
          counters.identifier, sign_in_policy.max_attempts_per_identifier) ||
      policies::IsRateLimitExceeded(counters.user,
                                    sign_in_policy.max_attempts_per_user) ||
      policies::IsRateLimitExceeded(counters.ip,
                                    sign_in_policy.max_attempts_per_ip)) {
    throw errors::TooManySignInAttempts("too many sign-in attempts");
  }

  const auto record_failed_attempt = [&] {
    auto tx = deps_.transactions.Begin("auth.sign_in.record_attempt");
    if (!deps_.attempts.TryRecordAttempt(
            *tx, login_identifier, user_id, meta.ip, meta.user_agent, now,
            since, sign_in_policy.max_attempts_per_identifier,
            sign_in_policy.max_attempts_per_user,
            sign_in_policy.max_attempts_per_ip, use)) {
      throw errors::TooManySignInAttempts("too many sign-in attempts");
    }
    tx->Commit();
  };

  if (!user_opt) {
    record_failed_attempt();
    throw errors::InvalidCredentials("invalid credentials");
  }
  const auto& user = *user_opt;

  if (!validation::VerifyExistingPassword(deps_.passwords, password,
                                          user.password)) {
    record_failed_attempt();
    throw errors::InvalidCredentials("invalid credentials");
  }

  if (sign_in_policy.require_verified_email && user.email.has_value() &&
      !user.is_email_verified) {
    record_failed_attempt();
    throw errors::EmailNotVerified("email is not verified");
  }
}

contracts::SignInResult AuthenticationService::SignIn(
    const contracts::SignInCommand& cmd, const contracts::RequestMeta& meta) {
  const auto runtime = deps_.policies.Get();
  const auto& sign_in_policy = runtime.sign_in;
  const auto& session_policy = runtime.session;
  const auto input = sign_in_validator_.ValidateAndNormalize(cmd);
  const auto& login_identifier = input.rate_limit_identifier;

  std::optional<domain::entities::User> user_opt;
  if (input.username) {
    user_opt = deps_.users.FindByUsername(*input.username,
                                          ports::ReadConsistency::kStrong);
  } else if (input.email) {
    user_opt =
        deps_.users.FindByEmail(*input.email, ports::ReadConsistency::kStrong);
  } else if (input.phone) {
    user_opt =
        deps_.users.FindByPhone(*input.phone, ports::ReadConsistency::kStrong);
  }

  VerifyCredentials(user_opt, cmd.password, login_identifier, meta,
                    sign_in_policy, contracts::CredentialUse::kSignIn);
  const auto& user = *user_opt;
  auto tx = deps_.transactions.Begin("auth.sign_in");
  const auto current = deps_.users.LockById(*tx, user.id);
  if (!current || current->password != user.password ||
      (input.username && current->username != user.username) ||
      (input.phone && current->phone != user.phone) ||
      (input.email && current->email != user.email)) {
    throw errors::InvalidCredentials("invalid credentials");
  }
  if (sign_in_policy.require_verified_email && current->email &&
      !current->is_email_verified) {
    throw errors::EmailNotVerified("email is not verified");
  }
  if (cmd.trust_token) {
    if (!cmd.device || !cmd.device->binding || !cmd.totp.empty())
      throw errors::MfaRejected("invalid device trust");
  } else {
    VerifyFactor(*tx, domain::UserId{user.id}, cmd.totp,
                 contracts::CredentialUse::kSignIn);
  }
  return IssueSession(*tx, *current, cmd, meta, session_policy);
}
contracts::SignInResult AuthenticationService::IssueSession(
    ports::DbTransaction& tx, const domain::entities::User& user,
    const contracts::SignInCommand& cmd, const contracts::RequestMeta& meta,
    const policies::SessionPolicy& session_policy) {
  const auto window = policies::SessionWindow::AfterAuthentication(
      std::chrono::system_clock::now(), session_policy.refresh_token_ttl);
  const domain::UserId subject{user.id};
  const domain::SessionId session_id{deps_.ids.Generate()};
  const domain::TokenFamilyId token_family_id{deps_.ids.Generate()};
  auto access = deps_.access_tokens.GenerateAccessToken(
      subject, session_id, window.issued_at, window.MaxAge());
  contracts::AuthTokens tokens{
      .access_token = std::move(access.token),
      .refresh_token = deps_.refresh_tokens.Generate()};
  auto refresh_token_hash =
      deps_.refresh_token_hasher.Hash(tokens.refresh_token);

  auto new_device_data = factories::DeviceFactory::WebDevice(user.id, meta);
  std::optional<std::string> device_id;
  std::optional<std::string> binding;
  if (cmd.device) {
    const auto& input_device = *cmd.device;
    new_device_data.device_type = input_device.type;
    new_device_data.device_name = input_device.name;
    new_device_data.os_version = input_device.os_version;
    new_device_data.app_version = input_device.app_version;
    const auto scope = "installation:" + user.id + ":";
    if (input_device.binding) {
      const auto input = scope + *input_device.binding;
      new_device_data.binding_hash = deps_.binding_hasher.Hash(input);
      new_device_data.previous_binding_hash =
          deps_.binding_hasher.PreviousHash(input);
      device_id = deps_.devices.Recognize(tx, new_device_data);
    }
    if (cmd.trust_token &&
        (!device_id ||
         !deps_.factors.Trusted(tx, subject, *device_id,
                                deps_.factor_security.Verifier(
                                    "trust:" + user.id + ":" + *device_id +
                                    ":" + *cmd.trust_token))))
      throw errors::MfaRejected("invalid device trust");
    if (!device_id) {
      binding = deps_.refresh_tokens.Generate();
      new_device_data.binding_hash =
          deps_.binding_hasher.Hash(scope + *binding);
    }
  }
  if (!device_id) device_id = deps_.devices.Insert(tx, new_device_data).id;
  auto new_session_data = factories::SessionFactory::CreateForSignIn(
      session_id, subject, *device_id, std::move(refresh_token_hash),
      token_family_id, meta, window);
  domain::entities::Session session =
      deps_.sessions.Insert(tx, new_session_data);
  tx.Commit();

  return {
      .user = user,
      .tokens = std::move(tokens),
      .session_id = session.id,
      .refresh_token_max_age = window.MaxAge(),
      .access_token_ttl = access.ttl,
      .authenticated_at = session.authenticated_at,
      .absolute_expires_at = session.absolute_expires_at,
      .device_binding = std::move(binding),
  };
}

contracts::RefreshResult AuthenticationService::Refresh(
    const contracts::RefreshCommand& cmd, const contracts::RequestMeta& meta) {
  const auto session_policy = deps_.policies.Get().session;
  if (cmd.refresh_token.empty()) {
    throw errors::InvalidRefreshToken("refresh token is empty");
  }

  const auto hash = deps_.refresh_token_hasher.Hash(cmd.refresh_token);
  auto tx = deps_.transactions.Begin("auth.refresh");
  auto session_opt = deps_.sessions.LockByRefreshTokenHash(*tx, hash);
  if (!session_opt) {
    if (auto previous =
            deps_.refresh_token_hasher.PreviousHash(cmd.refresh_token)) {
      session_opt = deps_.sessions.LockByRefreshTokenHash(*tx, *previous);
    }
  }
  if (!session_opt) {
    throw errors::InvalidRefreshToken("invalid refresh token");
  }

  const auto& session = *session_opt;
  const auto now = std::chrono::system_clock::now();
  if (policies::IsExpired(session, now)) {
    throw errors::RefreshSessionExpired("session expired");
  }

  if (session.revoked_at) {
    deps_.sessions.RevokeByTokenFamily(*tx, session.user_id,
                                       session.token_family_id);
    tx->Commit();
    throw errors::RefreshTokenReuseDetected("refresh token reuse detected");
  }

  const auto window = policies::SessionWindow::AfterRefresh(
      now, session_policy.refresh_token_ttl, session);
  if (window.MaxAge() <= std::chrono::seconds::zero()) {
    throw errors::RefreshSessionExpired("session expired");
  }
  return Rotate(*tx, session, meta, window);
}

contracts::RefreshResult AuthenticationService::Reauthenticate(
    std::string_view access_token, std::string_view password,
    const contracts::RequestMeta& meta, const std::string& totp) {
  try {
    validation::PasswordValidator::ValidateExisting(password);
  } catch (const std::invalid_argument& error) {
    throw errors::SignInValidation(error.what());
  }

  const auto context = AuthenticateAccessToken(access_token);
  const auto policy = deps_.policies.Get();
  const auto user = deps_.users.FindById(context.user_id.Value(),
                                         ports::ReadConsistency::kStrong);
  if (!user) {
    throw errors::AuthUserNotFound("user not found");
  }
  VerifyCredentials(user, password, "username:" + user->username, meta,
                    policy.sign_in);

  // Argon2 runs without holding database locks. Recheck the session under
  // the same owner lock as refresh, password reset and revocation.
  auto tx = deps_.transactions.Begin("auth.reauthenticate");
  const auto current =
      deps_.sessions.LockById(*tx, context.user_id, context.session_id);
  if (!current) {
    throw errors::AuthSessionNotFound("session not found");
  }
  if (current->revoked_at) {
    throw errors::AuthSessionRevoked("session revoked");
  }
  const auto now = std::chrono::system_clock::now();
  if (policies::IsExpired(*current, now)) {
    throw errors::AuthSessionExpired("session expired");
  }
  VerifyFactor(*tx, context.user_id, totp);
  try {
    return Rotate(*tx, *current, meta,
                  policies::SessionWindow::AfterAuthentication(
                      now, policy.session.refresh_token_ttl));
  } catch (const errors::RefreshSessionRevoked&) {
    throw errors::AuthSessionRevoked("current session is no longer active");
  }
}

contracts::RefreshResult AuthenticationService::Rotate(
    ports::DbTransaction& tx, const domain::entities::Session& session,
    const contracts::RequestMeta& meta, const policies::SessionWindow& window) {
  const domain::SessionId new_session_id{deps_.ids.Generate()};
  auto access = deps_.access_tokens.GenerateAccessToken(
      session.user_id, new_session_id, window.issued_at, window.MaxAge());
  auto refresh = deps_.refresh_tokens.Generate();
  auto data = factories::SessionFactory::CreateForRotation(
      new_session_id, session, deps_.refresh_token_hasher.Hash(refresh), meta,
      window);
  const auto replacement = deps_.sessions.Insert(tx, data);
  if (!deps_.sessions.RevokeAndReplace(tx, session.id, replacement.id)) {
    throw errors::RefreshSessionRevoked("session already rotated");
  }
  tx.Commit();

  return {
      .access_token = std::move(access.token),
      .refresh_token = std::move(refresh),
      .session_id = replacement.id,
      .refresh_token_max_age = window.MaxAge(),
      .access_token_ttl = access.ttl,
      .authenticated_at = replacement.authenticated_at,
      .absolute_expires_at = replacement.absolute_expires_at,
  };
}

bool AuthenticationService::HasChatAccess(std::string_view access_token) const {
  if (access_token.empty()) return false;
  try {
    const auto claims = deps_.access_tokens.ParseAccessToken(access_token);
    // cpp-jwt accepts a missing exp and the whole second matching exp.
    // Recheck the exclusive deadline after the database round trip.
    const auto unexpired = [&claims] {
      return std::chrono::floor<std::chrono::seconds>(
                 std::chrono::system_clock::now()) < claims.expires_at;
    };
    return unexpired() &&
           deps_.sessions.HasActiveFamily(claims.user_id, claims.session_id) &&
           unexpired();
  } catch (const errors::InvalidAccessToken&) {
    return false;
  }
}

contracts::AuthContext AuthenticationService::AuthenticateAccessToken(
    std::string_view access_token) {
  const auto result = AuthenticateCurrentUser(access_token);
  return {.user_id = domain::UserId{result.user.id},
          .session_id = result.session_id};
}

contracts::MeResult AuthenticationService::AuthenticateCurrentUser(
    std::string_view access_token) {
  const auto session_policy = deps_.policies.Get().session;
  if (access_token.empty()) {
    throw errors::MissingAccessToken("access token is required");
  }

  const auto claims = deps_.access_tokens.ParseAccessToken(access_token);
  const auto session_opt = deps_.sessions.FindById(
      claims.session_id, ports::ReadConsistency::kStrong);
  if (!session_opt) {
    throw errors::AuthSessionNotFound("session not found");
  }

  const auto& session = *session_opt;
  if (session.user_id != claims.user_id) {
    throw errors::InvalidAccessToken("access token subject mismatch");
  }
  if (session.revoked_at) {
    throw errors::AuthSessionRevoked("session revoked");
  }

  const auto now = std::chrono::system_clock::now();
  if (policies::IsExpired(session, now) ||
      std::chrono::floor<std::chrono::seconds>(now) >= claims.expires_at) {
    throw errors::AuthSessionExpired("session expired");
  }

  auto user_opt = deps_.users.FindById(claims.user_id.Value(),
                                       ports::ReadConsistency::kStrong);
  if (!user_opt) {
    throw errors::AuthUserNotFound("user not found");
  }

  if (policies::ShouldUpdateLastUsed(
          session, now, session_policy.activity_update_threshold)) {
    auto tx = deps_.transactions.Begin("auth.session_activity");
    if (!deps_.sessions.UpdateLastUsed(*tx, session.id, now)) {
      throw errors::AuthSessionRevoked("current session is no longer active");
    }
    tx->Commit();
  }

  const auto checked_at = std::chrono::system_clock::now();
  if (policies::IsExpired(session, checked_at) ||
      std::chrono::floor<std::chrono::seconds>(checked_at) >=
          claims.expires_at) {
    throw errors::AuthSessionExpired("session expired");
  }
  return {.user = std::move(*user_opt), .session_id = claims.session_id};
}

}  // namespace smirkly::auth::application::services
