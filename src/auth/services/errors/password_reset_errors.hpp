#pragma once

#include <auth/services/errors/auth_error.hpp>

namespace smirkly::auth::services::errors {

using PasswordResetValidation =
    TypedAuthError<AuthErrorCode::kPasswordResetValidation>;
using TooManyPasswordResetAttempts =
    TypedAuthError<AuthErrorCode::kTooManyPasswordResetAttempts>;
using PasswordResetExpired =
    TypedAuthError<AuthErrorCode::kPasswordResetExpired>;
using InvalidPasswordResetToken =
    TypedAuthError<AuthErrorCode::kInvalidPasswordResetToken>;

}  // namespace smirkly::auth::services::errors
