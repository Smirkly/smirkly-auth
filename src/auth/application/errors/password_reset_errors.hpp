#pragma once

#include <auth/application/errors/auth_error.hpp>

namespace smirkly::auth::application::errors {

using PasswordResetValidation =
    TypedAuthError<AuthErrorCode::kPasswordResetValidation>;
using TooManyPasswordResetAttempts =
    TypedAuthError<AuthErrorCode::kTooManyPasswordResetAttempts>;
using PasswordResetExpired =
    TypedAuthError<AuthErrorCode::kPasswordResetExpired>;
using InvalidPasswordResetToken =
    TypedAuthError<AuthErrorCode::kInvalidPasswordResetToken>;

}  // namespace smirkly::auth::application::errors
