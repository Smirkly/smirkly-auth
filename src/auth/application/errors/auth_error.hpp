#pragma once

#include <stdexcept>

namespace smirkly::auth::application::errors {

enum class AuthErrorCode {
  kSignUpValidation,
  kTooManySignUpAttempts,
  kUsernameTaken,
  kEmailTaken,
  kPhoneTaken,

  kSignInValidation,
  kQrDenied,
  kMfaRequired,
  kMfaUnavailable,
  kMfaRejected,
  kInvalidActionProof,
  kInvalidCredentials,
  kEmailNotVerified,
  kTooManySignInAttempts,

  kUserNotFound,
  kVerificationValidation,
  kInvalidCode,
  kTooManyVerificationAttempts,
  kCodeExpired,
  kAlreadyVerified,

  kPasswordResetValidation,
  kTooManyPasswordResetAttempts,
  kPasswordResetExpired,
  kInvalidPasswordResetToken,

  kInvalidCurrentPassword,
  kChangePasswordValidation,

  kMissingAccessToken,
  kInvalidAccessToken,
  kAuthSessionNotFound,
  kAuthSessionRevoked,
  kAuthSessionExpired,
  kAuthUserNotFound,
  kSessionForbidden,
  kSessionNotFound,
  kDeviceNotFound,

  kInvalidRefreshToken,
  kRefreshSessionNotFound,
  kRefreshSessionRevoked,
  kRefreshTokenReuseDetected,
  kRefreshSessionExpired,
};

class AuthError : public std::runtime_error {
 public:
  using std::runtime_error::runtime_error;

  [[nodiscard]] virtual AuthErrorCode Code() const noexcept = 0;
};

// Keep distinct exception types for callers that handle a specific failure.
template <AuthErrorCode kCode>
class TypedAuthError final : public AuthError {
 public:
  using AuthError::AuthError;

  [[nodiscard]] AuthErrorCode Code() const noexcept override { return kCode; }
};

}  // namespace smirkly::auth::application::errors
