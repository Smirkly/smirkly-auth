#include <auth/application/errors/access_token_errors.hpp>
#include <auth/application/errors/refresh_errors.hpp>
#include <auth/application/errors/sign_in_errors.hpp>
#include <auth/application/services/authentication_service.hpp>
#include <auth/application/services/session_service.hpp>

#include <userver/utest/utest.hpp>

#include "auth_test_fakes.hpp"
#include "fake_runtime_policy_provider.hpp"

namespace {
namespace auth = smirkly::auth;
namespace contracts = auth::application::contracts;
namespace errors = auth::application::errors;
namespace ports = auth::application::ports;
namespace services = auth::application::services;

using auth::tests::FakeDeviceRepository;
using auth::tests::FakeIdGenerator;
using auth::tests::FakeJwtTokenProvider;
using auth::tests::FakePasswordHasher;
using auth::tests::FakeSessionRepository;
using auth::tests::FakeSignInAttemptRepository;
using auth::tests::FakeTokenGenerator;
using auth::tests::FakeTokenHasher;
using auth::tests::FakeTransactionManager;
using auth::tests::FakeUserRepository;
using auth::tests::MakeSession;
using auth::tests::MakeUser;

struct Unenrolled final : ports::FactorRepository,
                          ports::security::FactorSecurity {
  ports::security::TotpSeed Generate(
      const auth::domain::UserId&) const override {
    return {};
  }
  std::optional<std::int64_t> Match(const auth::domain::UserId&,
                                    const std::string&,
                                    const std::string&) const override {
    return std::nullopt;
  }
  std::optional<ActiveTotp> Current(Tx&, const UserId&) override {
    return std::nullopt;
  }
  bool Accept(Tx&, const UserId&, std::int64_t) override {
    throw std::logic_error("unexpected factor access");
  }
  bool Allowed(Tx&, const UserId&) override {
    throw std::logic_error("unexpected factor access");
  }
  void Reject(Tx&, const UserId&,
              smirkly::auth::application::contracts::CredentialUse) override {
    throw std::logic_error("unexpected factor access");
  }
  bool Enroll(Tx&, const UserId&, const std::string&, const std::string&,
              const std::optional<std::string>&,
              const std::optional<std::string>&) override {
    throw std::logic_error("unexpected factor access");
  }
  std::optional<UserId> RecoveryOwner(Tx&, const std::string&) override {
    throw std::logic_error("unexpected factor access");
  }
  std::optional<std::string> Pending(
      Tx&, const UserId&, const std::string&,
      const std::optional<std::string>&) override {
    throw std::logic_error("unexpected factor access");
  }
  bool Activate(Tx&, const UserId&, const std::string&, std::int64_t,
                bool) override {
    throw std::logic_error("unexpected factor access");
  }
  bool GrantTrust(Tx&, const contracts::AuthContext&, const std::string&,
                  const std::string&) override {
    return false;
  }
  bool Trusted(Tx&, const UserId&, const std::string&,
               const std::string&) override {
    return false;
  }
  bool Disable(Tx&, const UserId&) override {
    throw std::logic_error("unexpected factor access");
  }
  std::string Verifier(std::string_view) const override { return {}; }
  void Issue(ports::DbTransaction&, const contracts::AuthContext&,
             const std::string&) override {
    FAIL();
  }
  bool Consume(ports::DbTransaction&, const contracts::AuthContext&,
               const std::string&) override {
    return false;
  }
  void ReplaceCodes(ports::DbTransaction&, const auth::domain::UserId&,
                    const std::vector<std::string>&) override {
    FAIL();
  }
};

struct AuthenticationServiceFixture final {
  Unenrolled factors;
  FakeTransactionManager tx_manager;
  FakeUserRepository user_repo;
  FakeSignInAttemptRepository sign_in_attempt_repo;
  FakePasswordHasher password_hasher;
  FakeTokenHasher refresh_token_hasher;
  FakeJwtTokenProvider token_provider;
  FakeTokenGenerator refresh_tokens;
  FakeDeviceRepository device_repo;
  FakeSessionRepository session_repo;
  FakeIdGenerator id_generator;
  auth::tests::FakeRuntimePolicyProvider policies;
  services::AuthenticationService authentication_service{
      services::AuthenticationService::Dependencies{
          .transactions = tx_manager,
          .users = user_repo,
          .attempts = sign_in_attempt_repo,
          .passwords = password_hasher,
          .refresh_token_hasher = refresh_token_hasher,
          .binding_hasher = refresh_token_hasher,
          .access_tokens = token_provider,
          .refresh_tokens = refresh_tokens,
          .factor_security = factors,
          .factors = factors,
          .devices = device_repo,
          .sessions = session_repo,
          .ids = id_generator,
          .policies = policies,
      }};
  services::SessionService session_service{tx_manager, session_repo};
};

UTEST(AuthenticationServiceConsistency,
      SignInUsesStrongUserReadAfterPasswordChange) {
  AuthenticationServiceFixture fixture;

  auto primary_user = MakeUser("user-id", "hash:NewStrongPass123!");
  primary_user.username = "unit_user";
  fixture.user_repo.users.emplace("user-id", primary_user);

  auto stale_user = primary_user;
  stale_user.password = "hash:OldStrongPass123!";
  fixture.user_repo.replica_users.emplace("user-id", stale_user);

  fixture.id_generator.ids.push_back("session-id");
  fixture.id_generator.ids.push_back("family-id");

  EXPECT_THROW(static_cast<void>(fixture.authentication_service.SignIn(
                   contracts::SignInCommand{
                       .username = "unit_user",
                       .email = std::nullopt,
                       .phone = std::nullopt,
                       .password = "OldStrongPass123!",
                   })),
               errors::InvalidCredentials);
  EXPECT_EQ(fixture.user_repo.last_find_consistency,
            ports::ReadConsistency::kStrong);
}

UTEST(AuthenticationServiceSignIn, RejectsPasswordChangedBeforeSessionInsert) {
  AuthenticationServiceFixture fixture;
  auto user = MakeUser("user-id", "hash:OldStrongPass123!");
  fixture.user_repo.users.emplace(user.id, user);
  user.password = "hash:NewStrongPass123!";
  fixture.user_repo.locked_user_override = user;
  fixture.id_generator.ids.push_back("session-id");
  fixture.id_generator.ids.push_back("family-id");

  EXPECT_THROW(fixture.authentication_service.SignIn(
                   contracts::SignInCommand{.username = user.username,
                                            .password = "OldStrongPass123!"},
                   contracts::RequestMeta{}),
               errors::InvalidCredentials);
  EXPECT_EQ(fixture.password_hasher.verify_count, 1);
  EXPECT_TRUE(fixture.session_repo.sessions.empty());
}

UTEST(AuthenticationServiceSignIn,
      UsesSessionPolicyForSessionExpiryAndCookieMaxAge) {
  AuthenticationServiceFixture fixture;

  auto user = MakeUser("user-id", "hash:CurrentPass123!");
  user.username = "unit_user";
  fixture.user_repo.users.emplace("user-id", user);

  fixture.id_generator.ids.push_back("session-id");
  fixture.id_generator.ids.push_back("family-id");

  const auto before = std::chrono::system_clock::now();
  const auto result =
      fixture.authentication_service.SignIn(contracts::SignInCommand{
          .username = "unit_user",
          .email = std::nullopt,
          .phone = std::nullopt,
          .password = "CurrentPass123!",
      });
  const auto after = std::chrono::system_clock::now();

  EXPECT_EQ(result.session_id.Value(), "session-id");
  EXPECT_EQ(result.tokens.access_token, "access:session-id");
  EXPECT_EQ(result.tokens.refresh_token, "opaque-1");
  EXPECT_EQ(result.refresh_token_max_age,
            fixture.policies.current.session.refresh_token_ttl);

  const auto& session = fixture.session_repo.sessions.at("session-id");
  EXPECT_EQ(session.refresh_token_hash, "token-hash:opaque-1");
  EXPECT_GE(session.expires_at,
            before + fixture.policies.current.session.refresh_token_ttl);
  EXPECT_LE(session.expires_at,
            after + fixture.policies.current.session.refresh_token_ttl);
}

UTEST(AuthenticationServiceSignIn, ReadsOneFreshPolicySnapshotPerSignIn) {
  AuthenticationServiceFixture fixture;

  auto user = MakeUser("user-id", "hash:CurrentPass123!");
  user.username = "unit_user";
  user.is_email_verified = false;
  fixture.user_repo.users.emplace("user-id", user);

  fixture.id_generator.ids.push_back("session-id");
  fixture.id_generator.ids.push_back("family-id");

  const contracts::SignInCommand command{
      .username = "unit_user",
      .email = std::nullopt,
      .phone = std::nullopt,
      .password = "CurrentPass123!",
  };

  EXPECT_THROW(fixture.authentication_service.SignIn(command),
               errors::EmailNotVerified);
  EXPECT_EQ(fixture.policies.read_count, 1);

  fixture.policies.current.sign_in.require_verified_email = false;
  const auto result = fixture.authentication_service.SignIn(command);

  EXPECT_EQ(fixture.policies.read_count, 2);
  EXPECT_EQ(result.session_id.Value(), "session-id");
  EXPECT_TRUE(fixture.session_repo.sessions.contains("session-id"));
}

UTEST(AuthenticationServiceSignIn,
      RejectsTooLongPasswordBeforeRateLimitAndPasswordHashing) {
  AuthenticationServiceFixture fixture;

  EXPECT_THROW(static_cast<void>(fixture.authentication_service.SignIn(
                   contracts::SignInCommand{
                       .username = "unit_user",
                       .email = std::nullopt,
                       .phone = std::nullopt,
                       .password = std::string(257, 'a'),
                   })),
               errors::SignInValidation);

  EXPECT_EQ(fixture.sign_in_attempt_repo.count_recent_attempts_count, 0);
  EXPECT_EQ(fixture.sign_in_attempt_repo.record_attempt_count, 0);
  EXPECT_EQ(fixture.password_hasher.verify_count, 0);
  EXPECT_EQ(fixture.tx_manager.begin_count, 0);
}

UTEST(AuthenticationServiceSignIn, RateLimitStopsAttemptBeforePasswordCheck) {
  const auto expect_limited = [](ports::SignInAttemptCounters counters) {
    AuthenticationServiceFixture fixture;

    auto user = MakeUser("user-id", "hash:CurrentPass123!");
    user.username = "unit_user";
    fixture.user_repo.users.emplace("user-id", user);
    fixture.sign_in_attempt_repo.counters = counters;

    EXPECT_THROW(static_cast<void>(fixture.authentication_service.SignIn(
                     contracts::SignInCommand{
                         .username = "unit_user",
                         .email = std::nullopt,
                         .phone = std::nullopt,
                         .password = "CurrentPass123!",
                     },
                     contracts::RequestMeta{
                         .ip = "198.51.100.10",
                         .user_agent = "unit-test",
                     })),
                 errors::TooManySignInAttempts);

    EXPECT_EQ(fixture.sign_in_attempt_repo.count_recent_attempts_count, 1);
    EXPECT_EQ(fixture.sign_in_attempt_repo.record_attempt_count, 0);
    EXPECT_EQ(fixture.password_hasher.verify_count, 0);
    EXPECT_EQ(fixture.tx_manager.begin_count, 0);
    EXPECT_EQ(fixture.sign_in_attempt_repo.last_login_identifier,
              "username:unit_user");
    EXPECT_EQ(fixture.sign_in_attempt_repo.last_user_id,
              std::make_optional<std::string>("user-id"));
    EXPECT_EQ(fixture.sign_in_attempt_repo.last_ip,
              std::make_optional<std::string>("198.51.100.10"));
  };

  expect_limited(ports::SignInAttemptCounters{.identifier = 10});
  expect_limited(ports::SignInAttemptCounters{.user = 10});
  expect_limited(ports::SignInAttemptCounters{.ip = 50});
}

UTEST(AuthenticationServiceSignIn, InvalidPasswordRecordsRateLimitAttempt) {
  AuthenticationServiceFixture fixture;

  auto user = MakeUser("user-id", "hash:CurrentPass123!");
  user.username = "unit_user";
  fixture.user_repo.users.emplace("user-id", user);

  EXPECT_THROW(static_cast<void>(fixture.authentication_service.SignIn(
                   contracts::SignInCommand{
                       .username = "unit_user",
                       .email = std::nullopt,
                       .phone = std::nullopt,
                       .password = "WrongPass123!",
                   },
                   contracts::RequestMeta{
                       .ip = "198.51.100.11",
                       .user_agent = "unit-test",
                   })),
               errors::InvalidCredentials);

  EXPECT_EQ(fixture.sign_in_attempt_repo.count_recent_attempts_count, 1);
  EXPECT_EQ(fixture.sign_in_attempt_repo.record_attempt_count, 1);
  EXPECT_EQ(fixture.password_hasher.verify_count, 1);
  EXPECT_EQ(fixture.tx_manager.begin_count, 1);
  EXPECT_EQ(fixture.sign_in_attempt_repo.last_login_identifier,
            "username:unit_user");
  EXPECT_EQ(fixture.sign_in_attempt_repo.last_user_id,
            std::make_optional<std::string>("user-id"));
  EXPECT_EQ(fixture.sign_in_attempt_repo.last_ip,
            std::make_optional<std::string>("198.51.100.11"));
  EXPECT_EQ(fixture.sign_in_attempt_repo.last_user_agent,
            std::make_optional<std::string>("unit-test"));
}

UTEST(AuthenticationServiceSignIn, UnknownUserRecordsIdentifierAndIpAttempt) {
  AuthenticationServiceFixture fixture;

  EXPECT_THROW(static_cast<void>(fixture.authentication_service.SignIn(
                   contracts::SignInCommand{
                       .username = std::nullopt,
                       .email = "Missing@Example.COM",
                       .phone = std::nullopt,
                       .password = "WrongPass123!",
                   },
                   contracts::RequestMeta{
                       .ip = "198.51.100.12",
                       .user_agent = "unit-test",
                   })),
               errors::InvalidCredentials);

  EXPECT_EQ(fixture.sign_in_attempt_repo.count_recent_attempts_count, 1);
  EXPECT_EQ(fixture.sign_in_attempt_repo.record_attempt_count, 1);
  EXPECT_EQ(fixture.password_hasher.verify_count, 0);
  EXPECT_EQ(fixture.tx_manager.begin_count, 1);
  EXPECT_EQ(fixture.sign_in_attempt_repo.last_login_identifier,
            "email:missing@example.com");
  EXPECT_FALSE(fixture.sign_in_attempt_repo.last_user_id.has_value());
  EXPECT_EQ(fixture.sign_in_attempt_repo.last_ip,
            std::make_optional<std::string>("198.51.100.12"));
}

UTEST(AuthenticationServiceSignIn, RejectsUnverifiedEmailByDefault) {
  AuthenticationServiceFixture fixture;

  auto user = MakeUser("user-id", "hash:CurrentPass123!");
  user.username = "unit_user";
  user.is_email_verified = false;
  fixture.user_repo.users.emplace("user-id", user);

  EXPECT_THROW(static_cast<void>(fixture.authentication_service.SignIn(
                   contracts::SignInCommand{
                       .username = "unit_user",
                       .email = std::nullopt,
                       .phone = std::nullopt,
                       .password = "CurrentPass123!",
                   })),
               errors::EmailNotVerified);
  EXPECT_TRUE(fixture.session_repo.sessions.empty());
  EXPECT_EQ(fixture.sign_in_attempt_repo.record_attempt_count, 1);
  EXPECT_EQ(fixture.tx_manager.begin_count, 1);
}

UTEST(AuthenticationServiceConsistency,
      AccessTokenUsesStrongSessionReadAfterLogout) {
  AuthenticationServiceFixture fixture;
  fixture.user_repo.users.emplace("user-id",
                                  MakeUser("user-id", "hash:CurrentPass123!"));

  const auto active_session =
      MakeSession("current-session-id", "user-id", "family-id",
                  "hash:refresh-current-session-id");
  fixture.session_repo.sessions.emplace("current-session-id", active_session);
  fixture.session_repo.replica_sessions.emplace("current-session-id",
                                                active_session);
  fixture.token_provider.access_claims.emplace(
      "access-current",
      ports::security::AccessTokenClaims{
          .user_id = auth::domain::UserId{"user-id"},
          .session_id = auth::domain::SessionId{"current-session-id"},
          .expires_at = std::chrono::sys_seconds::max(),
      });

  fixture.session_service.RevokeCurrentSession(contracts::AuthContext{
      .user_id = auth::domain::UserId{"user-id"},
      .session_id = auth::domain::SessionId{"current-session-id"},
  });

  ASSERT_TRUE(fixture.session_repo.sessions.at("current-session-id")
                  .revoked_at.has_value());
  ASSERT_FALSE(fixture.session_repo.replica_sessions.at("current-session-id")
                   .revoked_at.has_value());

  EXPECT_THROW(
      static_cast<void>(fixture.authentication_service.AuthenticateAccessToken(
          "access-current")),
      errors::AuthSessionRevoked);
  EXPECT_EQ(fixture.session_repo.last_find_by_id_consistency,
            ports::ReadConsistency::kStrong);
}

UTEST(AuthenticationServiceSessionActivity,
      UpdatesLastUsedWhenActivityIsStale) {
  AuthenticationServiceFixture fixture;
  fixture.user_repo.users.emplace("user-id",
                                  MakeUser("user-id", "hash:CurrentPass123!"));

  auto session = MakeSession("current-session-id", "user-id", "family-id",
                             "hash:refresh-current-session-id");
  const auto stale_last_used =
      std::chrono::system_clock::now() - std::chrono::minutes{10};
  session.last_used_at = stale_last_used;
  fixture.session_repo.sessions.emplace("current-session-id", session);
  fixture.token_provider.access_claims.emplace(
      "access-current",
      ports::security::AccessTokenClaims{
          .user_id = auth::domain::UserId{"user-id"},
          .session_id = auth::domain::SessionId{"current-session-id"},
          .expires_at = std::chrono::sys_seconds::max(),
      });

  const auto before = std::chrono::system_clock::now();
  const auto context =
      fixture.authentication_service.AuthenticateAccessToken("access-current");
  const auto after = std::chrono::system_clock::now();

  EXPECT_EQ(context.user_id.Value(), "user-id");
  EXPECT_EQ(context.session_id.Value(), "current-session-id");
  EXPECT_EQ(fixture.session_repo.update_last_used_count, 1);
  EXPECT_EQ(fixture.tx_manager.begin_count, 1);

  const auto updated_last_used =
      fixture.session_repo.sessions.at("current-session-id").last_used_at;
  ASSERT_TRUE(updated_last_used.has_value());
  EXPECT_GE(*updated_last_used, before);
  EXPECT_LE(*updated_last_used, after);
  EXPECT_GT(*updated_last_used, stale_last_used);
}

UTEST(AuthenticationServiceSessionActivity,
      SkipsLastUsedUpdateWhenActivityIsFresh) {
  AuthenticationServiceFixture fixture;
  fixture.user_repo.users.emplace("user-id",
                                  MakeUser("user-id", "hash:CurrentPass123!"));

  auto session = MakeSession("current-session-id", "user-id", "family-id",
                             "hash:refresh-current-session-id");
  const auto fresh_last_used = std::chrono::system_clock::now();
  session.last_used_at = fresh_last_used;
  fixture.session_repo.sessions.emplace("current-session-id", session);
  fixture.token_provider.access_claims.emplace(
      "access-current",
      ports::security::AccessTokenClaims{
          .user_id = auth::domain::UserId{"user-id"},
          .session_id = auth::domain::SessionId{"current-session-id"},
          .expires_at = std::chrono::sys_seconds::max(),
      });

  const auto context =
      fixture.authentication_service.AuthenticateAccessToken("access-current");

  EXPECT_EQ(context.user_id.Value(), "user-id");
  EXPECT_EQ(context.session_id.Value(), "current-session-id");
  EXPECT_EQ(fixture.session_repo.update_last_used_count, 0);
  EXPECT_EQ(fixture.tx_manager.begin_count, 0);
  EXPECT_EQ(fixture.session_repo.sessions.at("current-session-id").last_used_at,
            fresh_last_used);
}

UTEST(AuthenticationServiceConsistency,
      RefreshReuseDetectionUsesStrongSessionRead) {
  AuthenticationServiceFixture fixture;
  fixture.id_generator.ids.push_back("replacement-session-id");
  fixture.session_repo.sessions.emplace(
      "old-session-id", MakeSession("old-session-id", "user-id", "family-id",
                                    "token-hash:refresh-old", true));
  fixture.session_repo.sessions.emplace(
      "active-session-id",
      MakeSession("active-session-id", "user-id", "family-id",
                  "token-hash:refresh-active"));
  fixture.session_repo.replica_sessions.emplace(
      "old-session-id", MakeSession("old-session-id", "user-id", "family-id",
                                    "token-hash:refresh-old"));

  EXPECT_THROW(static_cast<void>(fixture.authentication_service.Refresh(
                   contracts::RefreshCommand{.refresh_token = "refresh-old"})),
               errors::RefreshTokenReuseDetected);
  EXPECT_EQ(fixture.tx_manager.begin_count, 1);
  EXPECT_EQ(fixture.refresh_token_hasher.hash_count, 1);
  EXPECT_EQ(fixture.refresh_tokens.count, 0);
  EXPECT_EQ(fixture.password_hasher.verify_count, 0);
  EXPECT_TRUE(fixture.session_repo.sessions.at("active-session-id")
                  .revoked_at.has_value());
}

UTEST(AuthenticationServiceRefresh, RotatesRefreshTokenIntoReplacementSession) {
  AuthenticationServiceFixture fixture;
  fixture.id_generator.ids.push_back("new-session-id");
  fixture.session_repo.sessions.emplace(
      "old-session-id", MakeSession("old-session-id", "user-id", "family-id",
                                    "token-hash:refresh-old"));

  const auto before = std::chrono::system_clock::now();
  const auto result = fixture.authentication_service.Refresh(
      contracts::RefreshCommand{.refresh_token = "refresh-old"},
      contracts::RequestMeta{.ip = "10.0.0.1", .user_agent = "new-agent"});
  const auto after = std::chrono::system_clock::now();

  EXPECT_EQ(result.access_token, "access:new-session-id");
  EXPECT_EQ(result.refresh_token, "opaque-1");
  EXPECT_EQ(result.session_id.Value(), "new-session-id");
  EXPECT_EQ(result.refresh_token_max_age,
            fixture.policies.current.session.refresh_token_ttl);

  const auto& old_session = fixture.session_repo.sessions.at("old-session-id");
  ASSERT_TRUE(old_session.revoked_at.has_value());
  ASSERT_TRUE(old_session.replaced_by_session_id.has_value());
  EXPECT_EQ(old_session.replaced_by_session_id->Value(), "new-session-id");

  const auto& replacement = fixture.session_repo.sessions.at("new-session-id");
  EXPECT_EQ(replacement.user_id.Value(), "user-id");
  EXPECT_EQ(replacement.token_family_id.Value(), "family-id");
  EXPECT_EQ(replacement.refresh_token_hash, "token-hash:opaque-1");
  EXPECT_EQ(fixture.tx_manager.begin_count, 1);
  EXPECT_EQ(fixture.refresh_token_hasher.hash_count, 2);
  EXPECT_EQ(fixture.password_hasher.verify_count, 0);
  ASSERT_TRUE(replacement.device_id.has_value());
  EXPECT_EQ(*replacement.device_id, "device-id");
  ASSERT_TRUE(replacement.ip.has_value());
  EXPECT_EQ(*replacement.ip, "10.0.0.1");
  ASSERT_TRUE(replacement.user_agent.has_value());
  EXPECT_EQ(*replacement.user_agent, "new-agent");
  EXPECT_GE(replacement.expires_at,
            before + fixture.policies.current.session.refresh_token_ttl);
  EXPECT_LE(replacement.expires_at,
            after + fixture.policies.current.session.refresh_token_ttl);
}

UTEST(AuthenticationServiceRefresh,
      RejectsUnknownAndExpiredTokensWithoutIssuing) {
  AuthenticationServiceFixture fixture;
  auto expired =
      MakeSession("expired-id", "user-id", "family-id", "token-hash:expired");
  expired.expires_at =
      std::chrono::system_clock::now() - std::chrono::minutes{1};
  fixture.session_repo.sessions.emplace("expired-id", expired);

  EXPECT_THROW(static_cast<void>(fixture.authentication_service.Refresh(
                   contracts::RefreshCommand{.refresh_token = ""})),
               errors::InvalidRefreshToken);
  EXPECT_EQ(fixture.tx_manager.begin_count, 0);
  EXPECT_THROW(static_cast<void>(fixture.authentication_service.Refresh(
                   contracts::RefreshCommand{.refresh_token = "unknown"})),
               errors::InvalidRefreshToken);
  EXPECT_THROW(static_cast<void>(fixture.authentication_service.Refresh(
                   contracts::RefreshCommand{.refresh_token = "expired"})),
               errors::RefreshSessionExpired);

  EXPECT_EQ(fixture.refresh_tokens.count, 0);
  EXPECT_EQ(fixture.session_repo.sessions.size(), 1);
  EXPECT_FALSE(fixture.session_repo.sessions.at("expired-id").revoked_at);
}

UTEST(AuthenticationServiceRefresh, ExpiredAncestorCannotRevokeActiveSession) {
  AuthenticationServiceFixture fixture;
  auto old =
      MakeSession("old-id", "user-id", "family-id", "token-hash:old", true);
  old.expires_at = std::chrono::system_clock::now() - std::chrono::minutes{1};
  fixture.session_repo.sessions.emplace("old-id", old);
  fixture.session_repo.sessions.emplace(
      "active-id",
      MakeSession("active-id", "user-id", "family-id", "token-hash:active"));

  EXPECT_THROW(static_cast<void>(fixture.authentication_service.Refresh(
                   contracts::RefreshCommand{.refresh_token = "old"})),
               errors::RefreshSessionExpired);
  EXPECT_FALSE(fixture.session_repo.sessions.at("active-id").revoked_at);
}

UTEST(AuthenticationServiceRefresh, RevokesTokenFamilyOnRefreshTokenReuse) {
  AuthenticationServiceFixture fixture;
  fixture.session_repo.sessions.emplace(
      "old-session-id", MakeSession("old-session-id", "user-id", "family-id",
                                    "token-hash:refresh-old", true));
  fixture.session_repo.sessions.emplace(
      "active-session-id",
      MakeSession("active-session-id", "user-id", "family-id",
                  "token-hash:refresh:active-session-id"));
  fixture.session_repo.sessions.emplace(
      "other-session-id", MakeSession("other-session-id", "user-id",
                                      "other-family", "token-hash:other"));

  EXPECT_THROW(static_cast<void>(fixture.authentication_service.Refresh(
                   contracts::RefreshCommand{.refresh_token = "refresh-old"})),
               errors::RefreshTokenReuseDetected);

  EXPECT_FALSE(fixture.session_repo.sessions.at("other-session-id").revoked_at);
  EXPECT_EQ(fixture.password_hasher.verify_count, 0);
  EXPECT_TRUE(fixture.session_repo.sessions.at("active-session-id")
                  .revoked_at.has_value());
}

UTEST(SessionWindow, RefreshNeverAdvancesTheAuthenticationDeadline) {
  using auth::application::policies::SessionWindow;
  using namespace std::chrono;
  const auto start = system_clock::time_point{seconds{1000}};
  const auto initial = SessionWindow::AfterAuthentication(start, days{90});
  EXPECT_EQ(initial.MaxAge(), days{30});
  auto old = MakeSession("old", "owner", "family", "hash");
  old.authenticated_at = initial.authenticated_at;
  old.absolute_expires_at = initial.absolute_expires_at;
  old.expires_at = initial.expires_at;
  const auto last = SessionWindow::AfterRefresh(
      old.absolute_expires_at - milliseconds{1500}, days{90}, old);
  EXPECT_EQ(last.MaxAge(), seconds{1});
  EXPECT_EQ(last.absolute_expires_at, initial.absolute_expires_at);
  EXPECT_EQ(last.authenticated_at, start);
  EXPECT_TRUE(
      auth::application::policies::IsExpired(old, old.absolute_expires_at));
}

}  // namespace
