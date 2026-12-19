#pragma once

#include <chrono>

#include <userver/dynamic_config/source.hpp>

#include <auth/application/ports/config/auth_runtime_policy_provider.hpp>
#include <auth/infrastructure/workers/email_outbox_runtime_config_provider.hpp>

namespace smirkly::auth::config {

class DynamicConfigAuthRuntimePolicyProvider final
    : public application::ports::config::AuthRuntimePolicyProvider {
 public:
  DynamicConfigAuthRuntimePolicyProvider(
      userver::dynamic_config::Source source,
      std::chrono::seconds refresh_token_ttl);

  [[nodiscard]] application::policies::AuthRuntimePolicies Get() const override;

 private:
  userver::dynamic_config::Source source_;
  std::chrono::seconds refresh_token_ttl_;
};

class DynamicConfigEmailOutboxRuntimeConfigProvider final
    : public infrastructure::workers::EmailOutboxRuntimeConfigProvider {
 public:
  explicit DynamicConfigEmailOutboxRuntimeConfigProvider(
      userver::dynamic_config::Source source);

  [[nodiscard]] infrastructure::workers::EmailOutboxRuntimeConfig Get()
      const override;

 private:
  userver::dynamic_config::Source source_;
};

}  // namespace smirkly::auth::config
