#pragma once

#include <auth/application/policies/password_policy.hpp>

namespace smirkly::auth::application::policies {

struct SignUpPolicy final {
  PasswordPolicy password;

  bool require_email{false};
  bool require_phone{false};
  bool require_contact{true};
};

}  // namespace smirkly::auth::application::policies
