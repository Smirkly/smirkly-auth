#pragma once

#include <chrono>
#include <cstddef>

#include <auth/application/ports/config/auth_runtime_policy_provider.hpp>

namespace smirkly::auth::tests {

class FakeRuntimePolicyProvider final
    : public application::ports::config::AuthRuntimePolicyProvider {
 public:
  FakeRuntimePolicyProvider() {
    current.session.refresh_token_ttl = std::chrono::hours{2};
  }

  application::policies::AuthRuntimePolicies Get() const override {
    ++read_count;
    return current;
  }

  application::policies::AuthRuntimePolicies current;
  mutable std::size_t read_count{0};
};

}  // namespace smirkly::auth::tests
