#pragma once

#include <string_view>

#include <auth/application/policies/password_policy.hpp>

namespace smirkly::auth::application::validation {

class PasswordValidator final {
 public:
  explicit PasswordValidator(policies::PasswordPolicy policy = {});

  void Validate(std::string_view password) const;

 private:
  policies::PasswordPolicy policy_;
};

}  // namespace smirkly::auth::application::validation
