#include <auth/application/services/authentication_service.hpp>

#include <chrono>
#include <optional>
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

contracts::SignInResult AuthenticationService::SignIn(
    const contracts::SignInCommand& cmd, const contracts::RequestMeta& meta) {
  const auto runtime = deps_.policies.Get();
  const auto& sign_in_policy = runtime.sign_in;
  const auto& session_policy = runtime.session;
  const auto input = sign_in_validator_.ValidateAndNormalize(cmd);
  const auto now = std::chrono::system_clock::now();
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
            sign_in_policy.max_attempts_per_ip)) {
      throw errors::TooManySignInAttempts("too many sign-in attempts");
    }
    tx->Commit();
  };

  if (!user_opt) {
    record_failed_attempt();
    throw errors::InvalidCredentials("invalid credentials");
  }
  const auto& user = *user_opt;

  if (!validation::VerifyExistingPassword(deps_.passwords, cmd.password,
                                          user.password)) {
    record_failed_attempt();
    throw errors::InvalidCredentials("invalid credentials");
  }

  if (sign_in_policy.require_verified_email && user.email.has_value() &&
      !user.is_email_verified) {
    record_failed_attempt();
    throw errors::EmailNotVerified("email is not verified");
  }

  const domain::UserId subject{user.id};
  const domain::SessionId session_id{deps_.ids.Generate()};
  const domain::TokenFamilyId token_family_id{deps_.ids.Generate()};
  auto tokens =
      deps_.tokens.GenerateTokens(subject, session_id, token_family_id);
  auto refresh_token_hash =
      deps_.refresh_token_hasher.Hash(tokens.refresh_token);

  auto tx = deps_.transactions.Begin("auth.sign_in");
  auto new_device_data = factories::DeviceFactory::WebDevice(user.id, meta);
  auto device = deps_.devices.Insert(*tx, new_device_data);
  auto new_session_data = factories::SessionFactory::CreateForSignIn(
      session_id, subject, device.id, std::move(refresh_token_hash),
      token_family_id, meta, session_policy.refresh_token_ttl);
  domain::entities::Session session =
      deps_.sessions.Insert(*tx, new_session_data);
  tx->Commit();

  return {
      .user = user,
      .tokens = std::move(tokens),
      .session_id = session.id,
      .refresh_token_max_age = session_policy.refresh_token_ttl,
  };
}

contracts::RefreshResult AuthenticationService::Refresh(
    const contracts::RefreshCommand& cmd, const contracts::RequestMeta& meta) {
  const auto session_policy = deps_.policies.Get().session;
  if (cmd.refresh_token.empty()) {
    throw errors::InvalidRefreshToken("refresh token is empty");
  }

  const auto claims = deps_.tokens.ParseRefreshToken(cmd.refresh_token);
  const auto session_opt = deps_.sessions.FindById(
      claims.session_id, ports::ReadConsistency::kStrong);
  if (!session_opt) {
    throw errors::RefreshSessionNotFound("session not found");
  }

  const auto session = *session_opt;
  const auto now = std::chrono::system_clock::now();
  if (session.user_id != claims.user_id) {
    throw errors::InvalidRefreshToken("refresh token subject mismatch");
  }
  if (!claims.token_family_id ||
      *claims.token_family_id != session.token_family_id) {
    throw errors::InvalidRefreshToken("refresh token family mismatch");
  }

  if (session.revoked_at.has_value()) {
    const bool reused_refresh_token = deps_.refresh_token_hasher.Verify(
        cmd.refresh_token, session.refresh_token_hash);
    if (reused_refresh_token) {
      auto tx = deps_.transactions.Begin("auth.refresh.reuse_detected");
      deps_.sessions.RevokeByTokenFamily(*tx, session.user_id,
                                         session.token_family_id);
      tx->Commit();
      throw errors::RefreshTokenReuseDetected("refresh token reuse detected");
    }
    throw errors::RefreshSessionRevoked("session revoked");
  }

  if (session.expires_at <= now) {
    throw errors::RefreshSessionExpired("session expired");
  }
  if (!deps_.refresh_token_hasher.Verify(cmd.refresh_token,
                                         session.refresh_token_hash)) {
    throw errors::InvalidRefreshToken("refresh token hash mismatch");
  }

  const domain::SessionId new_session_id{deps_.ids.Generate()};
  auto tokens = deps_.tokens.GenerateTokens(session.user_id, new_session_id,
                                            session.token_family_id);
  auto new_refresh_token_hash =
      deps_.refresh_token_hasher.Hash(tokens.refresh_token);
  auto replacement_session_data =
      factories::SessionFactory::CreateForRefreshRotation(
          new_session_id, session, std::move(new_refresh_token_hash), meta,
          session_policy.refresh_token_ttl);

  auto tx = deps_.transactions.Begin("auth.refresh");
  const auto replacement_session =
      deps_.sessions.Insert(*tx, replacement_session_data);
  if (!deps_.sessions.RevokeAndReplace(*tx, session.id,
                                       replacement_session.id)) {
    throw errors::RefreshSessionRevoked("session already rotated");
  }
  tx->Commit();

  return {
      .access_token = std::move(tokens.access_token),
      .refresh_token = std::move(tokens.refresh_token),
      .session_id = replacement_session.id,
      .refresh_token_max_age = session_policy.refresh_token_ttl,
  };
}

contracts::AuthContext AuthenticationService::AuthenticateAccessToken(
    std::string_view access_token) {
  const auto session_policy = deps_.policies.Get().session;
  if (access_token.empty()) {
    throw errors::MissingAccessToken("access token is required");
  }

  const auto claims = deps_.tokens.ParseAccessToken(access_token);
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
  if (session.expires_at <= now) {
    throw errors::AuthSessionExpired("session expired");
  }

  const auto user_opt = deps_.users.FindById(claims.user_id.Value(),
                                             ports::ReadConsistency::kStrong);
  if (!user_opt) {
    throw errors::AuthUserNotFound("user not found");
  }

  if (policies::ShouldUpdateLastUsed(
          session, now, session_policy.activity_update_threshold)) {
    auto tx = deps_.transactions.Begin("auth.session_activity");
    deps_.sessions.UpdateLastUsed(*tx, session.id, now);
    tx->Commit();
  }

  return {
      .user_id = claims.user_id,
      .session_id = claims.session_id,
  };
}

}  // namespace smirkly::auth::application::services
