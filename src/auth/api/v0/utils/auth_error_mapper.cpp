#include <auth/api/v0/utils/auth_error_mapper.hpp>

#include <stdexcept>

namespace smirkly::auth::api::v0::utils {

HttpError MapAuthError(const application::errors::AuthError& error,
                       AuthErrorContext context) {
  using userver::server::http::HttpStatus;
  using Code = application::errors::AuthErrorCode;

  switch (error.Code()) {
    case Code::kSignUpValidation:
      return {HttpStatus::kBadRequest, "sign_up.validation_failed",
              error.what()};
    case Code::kTooManySignUpAttempts:
      return {HttpStatus::kTooManyRequests, "auth.sign_up.too_many_attempts",
              "too many sign-up attempts"};
    case Code::kUsernameTaken:
      return {HttpStatus::kConflict, "sign_up.username_taken",
              "username taken"};
    case Code::kEmailTaken:
      return {HttpStatus::kConflict, "sign_up.email_taken", "email taken"};
    case Code::kPhoneTaken:
      return {HttpStatus::kConflict, "sign_up.phone_taken", "phone taken"};
    case Code::kSignInValidation:
      return {HttpStatus::kBadRequest, "auth.sign_in.validation_failed",
              error.what()};
    case Code::kQrDenied:
      return {HttpStatus::kForbidden, "auth.qr.denied", "invalid QR request"};
    case Code::kMfaRequired:
      return {HttpStatus::kForbidden, "auth.mfa_required",
              "additional factor required"};
    case Code::kMfaUnavailable:
      return {HttpStatus::kServiceUnavailable, "auth.mfa_unavailable",
              "authenticator unavailable"};
    case Code::kMfaRejected:
      return {HttpStatus::kForbidden, "auth.mfa_rejected",
              "invalid or expired confirmation"};
    case Code::kInvalidActionProof:
      return {HttpStatus::kForbidden, "auth.invalid_action_proof",
              "confirm this action again"};
    case Code::kInvalidCredentials:
      return {HttpStatus::kBadRequest, "auth.invalid_credentials",
              "invalid credentials"};
    case Code::kEmailNotVerified:
      return {HttpStatus::kForbidden, "auth.email_not_verified",
              "email is not verified"};
    case Code::kTooManySignInAttempts:
      return {HttpStatus::kTooManyRequests, "auth.sign_in.too_many_attempts",
              "too many sign-in attempts"};
    case Code::kUserNotFound:
      return {HttpStatus::kNotFound, "auth.verify_email.user_not_found",
              "user not found"};
    case Code::kVerificationValidation:
      return {HttpStatus::kBadRequest,
              context == AuthErrorContext::kResendEmailVerification
                  ? "auth.resend_email_verification.validation_failed"
                  : "auth.verify_email.validation_failed",
              error.what()};
    case Code::kInvalidCode:
      return {HttpStatus::kBadRequest, "auth.verify_email.invalid_code",
              "invalid verification code"};
    case Code::kTooManyVerificationAttempts:
      if (context == AuthErrorContext::kResendEmailVerification) {
        return {HttpStatus::kTooManyRequests,
                "auth.resend_email_verification.too_many_attempts",
                "too many verification attempts"};
      }

      return {HttpStatus::kTooManyRequests,
              "auth.verify_email.too_many_attempts",
              "too many verification attempts"};
    case Code::kCodeExpired:
      return {HttpStatus::kGone, "auth.verify_email.code_expired",
              "verification code expired or not found"};
    case Code::kAlreadyVerified:
      return {HttpStatus::kBadRequest, "auth.verify_email.failed",
              "email verification failed"};
    case Code::kPasswordResetValidation:
      return {HttpStatus::kBadRequest, "auth.password_reset.validation_failed",
              error.what()};
    case Code::kTooManyPasswordResetAttempts:
      return {HttpStatus::kTooManyRequests,
              "auth.password_reset.too_many_attempts",
              "too many password reset attempts"};
    case Code::kPasswordResetExpired:
      return {HttpStatus::kGone, "auth.password_reset.expired",
              "password reset token expired or not found"};
    case Code::kInvalidPasswordResetToken:
      return {HttpStatus::kBadRequest, "auth.password_reset.invalid_token",
              "invalid password reset token"};
    case Code::kMissingAccessToken:
      return {HttpStatus::kUnauthorized, "auth.missing_access_token",
              "missing access token", "Bearer"};
    case Code::kInvalidCurrentPassword:
      return {HttpStatus::kBadRequest, "auth.invalid_current_password",
              "invalid current password"};
    case Code::kChangePasswordValidation:
      return {HttpStatus::kBadRequest, "auth.change_password.validation_failed",
              error.what()};
    case Code::kInvalidAccessToken:
    case Code::kAuthSessionNotFound:
    case Code::kAuthSessionRevoked:
    case Code::kAuthSessionExpired:
    case Code::kAuthUserNotFound:
      return {HttpStatus::kUnauthorized, "auth.invalid_access_token",
              "invalid access token", R"(Bearer error="invalid_token")"};
    case Code::kSessionForbidden:
      return {HttpStatus::kForbidden, "auth.session_forbidden",
              "session belongs to another user"};
    case Code::kDeviceNotFound:
      return {HttpStatus::kNotFound, "auth.device_not_found",
              "device not found"};
    case Code::kSessionNotFound:
      return {HttpStatus::kNotFound, "auth.session_not_found",
              "session not found"};
    case Code::kRefreshSessionRevoked:
    case Code::kInvalidRefreshToken:
    case Code::kRefreshSessionNotFound:
    case Code::kRefreshTokenReuseDetected:
    case Code::kRefreshSessionExpired:
      return {HttpStatus::kBadRequest, "auth.invalid_refresh_token",
              "invalid refresh token"};
  }
  throw std::logic_error("unmapped auth error code");
}

}  // namespace smirkly::auth::api::v0::utils
