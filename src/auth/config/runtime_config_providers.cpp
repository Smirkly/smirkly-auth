#include <auth/config/runtime_config_providers.hpp>

#include <stdexcept>
#include <utility>

#include <auth/config/auth_dynamic_config.hpp>

namespace smirkly::auth::config {

DynamicConfigAuthRuntimePolicyProvider::DynamicConfigAuthRuntimePolicyProvider(
    userver::dynamic_config::Source source,
    std::chrono::seconds refresh_token_ttl)
    : source_(std::move(source)), refresh_token_ttl_(refresh_token_ttl) {
  if (refresh_token_ttl_ <= std::chrono::seconds::zero()) {
    throw std::runtime_error("session refresh token TTL must be positive");
  }
}

application::policies::AuthRuntimePolicies
DynamicConfigAuthRuntimePolicyProvider::Get() const {
  const auto snapshot = source_.GetSnapshot();
  auto policies = snapshot[kAuthRuntimeConfig];
  // Session expiry and cookie lifetime must match the JWT issuer's static TTL.
  policies.session.refresh_token_ttl = refresh_token_ttl_;
  return policies;
}

DynamicConfigEmailOutboxRuntimeConfigProvider::
    DynamicConfigEmailOutboxRuntimeConfigProvider(
        userver::dynamic_config::Source source)
    : source_(std::move(source)) {}

infrastructure::workers::EmailOutboxRuntimeConfig
DynamicConfigEmailOutboxRuntimeConfigProvider::Get() const {
  const auto snapshot = source_.GetSnapshot();
  return snapshot[kEmailOutboxRuntimeConfig];
}

}  // namespace smirkly::auth::config
