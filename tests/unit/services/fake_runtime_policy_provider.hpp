#pragma once

#include <chrono>
#include <cstddef>

#include <auth/services/ports/config/auth_runtime_policy_provider.hpp>

namespace smirkly::auth::tests {

class FakeRuntimePolicyProvider final
    : public services::ports::config::AuthRuntimePolicyProvider {
 public:
  FakeRuntimePolicyProvider() {
    current.session.refresh_token_ttl = std::chrono::hours{2};
  }

  services::policies::AuthRuntimePolicies Get() const override {
    ++read_count;
    return current;
  }

  services::policies::AuthRuntimePolicies current;
  mutable std::size_t read_count{0};
};

}  // namespace smirkly::auth::tests
