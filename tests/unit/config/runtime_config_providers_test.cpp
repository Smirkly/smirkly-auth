#include <auth/config/auth_dynamic_config.hpp>
#include <auth/config/runtime_config_providers.hpp>

#include <chrono>
#include <stdexcept>

#include <userver/dynamic_config/storage_mock.hpp>
#include <userver/formats/json/serialize.hpp>
#include <userver/utest/utest.hpp>

namespace {
namespace config = smirkly::auth::config;
using namespace std::chrono_literals;

UTEST(AuthRuntimePolicyProvider, UsesLatestPoliciesWithStaticRefreshTtl) {
  userver::dynamic_config::StorageMock storage{
      {config::kAuthRuntimeConfig, config::AuthRuntimeConfig{}}};
  const config::DynamicConfigAuthRuntimePolicyProvider provider{
      storage.GetSource(), 2h};

  const auto initial = provider.Get();
  EXPECT_EQ(initial.session.refresh_token_ttl, 2h);
  EXPECT_TRUE(initial.sign_in.require_verified_email);

  const auto update = userver::formats::json::FromString(R"({
    "session_activity": {"update_threshold_seconds": 30},
    "sign_in": {"require_verified_email": false},
    "sign_up": {"rate_limit": {"max_attempts_per_ip": 11}},
    "email_verification": {"code_ttl_seconds": 120},
    "password_reset": {"max_token_attempts": 3}
  })");
  storage.Extend({{config::kAuthRuntimeConfig, update}});

  const auto updated = provider.Get();
  EXPECT_EQ(updated.session.refresh_token_ttl, 2h);
  EXPECT_EQ(updated.session.activity_update_threshold, 30s);
  EXPECT_FALSE(updated.sign_in.require_verified_email);
  EXPECT_EQ(updated.sign_up.max_attempts_per_ip, 11);
  EXPECT_EQ(updated.email_verification.code_ttl, 120s);
  EXPECT_EQ(updated.password_reset.max_token_attempts, 3);
}

UTEST(AuthRuntimePolicyProvider, RejectsInvalidSessionSettings) {
  userver::dynamic_config::StorageMock storage;
  EXPECT_THROW(
      config::DynamicConfigAuthRuntimePolicyProvider(storage.GetSource(), 0s),
      std::runtime_error);

  const auto update = userver::formats::json::FromString(
      R"({"session_activity": {"update_threshold_seconds": -1}})");
  EXPECT_THROW(static_cast<void>(update.As<config::AuthRuntimeConfig>()),
               std::runtime_error);
}

}  // namespace
