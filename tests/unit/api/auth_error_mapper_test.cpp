#include <auth/api/v0/utils/auth_error_mapper.hpp>

#include <stdexcept>
#include <type_traits>

#include <userver/server/http/http_status.hpp>
#include <userver/utest/utest.hpp>

#include <auth/application/errors/access_token_errors.hpp>
#include <auth/application/errors/change_password_errors.hpp>
#include <auth/application/errors/refresh_errors.hpp>
#include <auth/application/errors/sign_in_errors.hpp>
#include <auth/application/errors/sign_up_errors.hpp>
#include <auth/application/errors/verify_email_errors.hpp>

namespace {
namespace errors = smirkly::auth::application::errors;
namespace utils = smirkly::auth::api::v0::utils;
using userver::server::http::HttpStatus;

UTEST(AuthErrorMapper, MapsSignInRateLimit) {
  const auto mapped = utils::MapAuthError(
      errors::TooManySignInAttempts{"too many sign-in attempts"});

  EXPECT_EQ(mapped.status, HttpStatus::kTooManyRequests);
  EXPECT_EQ(mapped.code, "auth.sign_in.too_many_attempts");
  EXPECT_EQ(mapped.message, "too many sign-in attempts");
}

UTEST(AuthErrorMapper, MapsSignUpRateLimit) {
  const auto mapped = utils::MapAuthError(
      errors::TooManySignUpAttempts{"too many sign-up attempts"});

  EXPECT_EQ(mapped.status, HttpStatus::kTooManyRequests);
  EXPECT_EQ(mapped.code, "auth.sign_up.too_many_attempts");
  EXPECT_EQ(mapped.message, "too many sign-up attempts");
}

UTEST(AuthErrorMapper, MapsVerificationRateLimitByContext) {
  const errors::TooManyVerificationAttempts error{
      "too many verification attempts"};

  const auto verify_mapped =
      utils::MapAuthError(error, utils::AuthErrorContext::kVerifyEmail);
  const auto resend_mapped = utils::MapAuthError(
      error, utils::AuthErrorContext::kResendEmailVerification);

  EXPECT_EQ(verify_mapped.status, HttpStatus::kTooManyRequests);
  EXPECT_EQ(verify_mapped.code, "auth.verify_email.too_many_attempts");

  EXPECT_EQ(resend_mapped.status, HttpStatus::kTooManyRequests);
  EXPECT_EQ(resend_mapped.code,
            "auth.resend_email_verification.too_many_attempts");
}

UTEST(AuthErrorMapper, PreservesValidationMessages) {
  const auto mapped = utils::MapAuthError(errors::ChangePasswordValidation{
      "new password must differ from current password"});

  EXPECT_EQ(mapped.status, HttpStatus::kBadRequest);
  EXPECT_EQ(mapped.code, "auth.change_password.validation_failed");
  EXPECT_EQ(mapped.message, "new password must differ from current password");
}

static_assert(
    !std::is_invocable_v<decltype(utils::MapAuthError),
                         const std::runtime_error&, utils::AuthErrorContext>);

UTEST(AuthErrorMapper, HidesInternalSessionDetails) {
  const auto revoked =
      utils::MapAuthError(errors::AuthSessionRevoked{"revoked"});
  EXPECT_EQ(revoked.status, HttpStatus::kUnauthorized);
  EXPECT_EQ(revoked.code, "auth.invalid_access_token");
  EXPECT_EQ(revoked.message, "invalid access token");
  EXPECT_EQ(revoked.challenge, R"(Bearer error="invalid_token")");

  const auto expired_during_confirmation = utils::MapAuthError(
      errors::RefreshSessionRevoked{"expired during rotation"},
      utils::AuthErrorContext::kReauthenticate);
  EXPECT_EQ(expired_during_confirmation.code, "auth.invalid_access_token");
  EXPECT_EQ(expired_during_confirmation.challenge,
            R"(Bearer error="invalid_token")");

  const auto reuse =
      utils::MapAuthError(errors::RefreshTokenReuseDetected{"reuse"});
  EXPECT_EQ(reuse.status, HttpStatus::kUnauthorized);
  EXPECT_EQ(reuse.code, "auth.invalid_refresh_token");
  EXPECT_EQ(reuse.message, "invalid refresh token");
  EXPECT_TRUE(reuse.challenge.empty());

  const auto missing =
      utils::MapAuthError(errors::MissingAccessToken{"absent"});
  EXPECT_EQ(missing.status, HttpStatus::kUnauthorized);
  EXPECT_EQ(missing.code, "auth.missing_access_token");
  EXPECT_EQ(missing.challenge, "Bearer");
}

UTEST(AuthErrorMapper, DoesNotReportInvalidTokensForWrongPasswords) {
  const auto sign_in =
      utils::MapAuthError(errors::InvalidCredentials{"incorrect password"});
  EXPECT_TRUE(sign_in.challenge.empty());

  const auto reauth =
      utils::MapAuthError(errors::InvalidCredentials{"incorrect password"},
                          utils::AuthErrorContext::kReauthenticate);
  EXPECT_EQ(reauth.code, "auth.invalid_credentials");
  EXPECT_EQ(reauth.challenge, "Bearer");

  const auto change = utils::MapAuthError(
      errors::InvalidCurrentPassword{"incorrect current password"});
  EXPECT_EQ(change.challenge, "Bearer");
}

}  // namespace
