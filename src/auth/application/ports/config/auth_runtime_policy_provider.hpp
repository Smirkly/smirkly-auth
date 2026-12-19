#pragma once

#include <auth/application/policies/auth_runtime_policies.hpp>

namespace smirkly::auth::application::ports::config {

class AuthRuntimePolicyProvider {
 public:
  virtual ~AuthRuntimePolicyProvider() = default;

  [[nodiscard]] virtual policies::AuthRuntimePolicies Get() const = 0;
};

}  // namespace smirkly::auth::application::ports::config
