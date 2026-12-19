#pragma once

#include <auth/application/policies/email_verification_policy.hpp>
#include <auth/application/policies/password_reset_policy.hpp>
#include <auth/application/policies/session_policy.hpp>
#include <auth/application/policies/sign_in_policy.hpp>
#include <auth/application/policies/sign_up_rate_limit_policy.hpp>

namespace smirkly::auth::application::policies {

struct AuthRuntimePolicies final {
  SessionPolicy session;
  SignUpRateLimitPolicy sign_up;
  SignInPolicy sign_in;
  EmailVerificationPolicy email_verification;
  PasswordResetPolicy password_reset;
};

}  // namespace smirkly::auth::application::policies
