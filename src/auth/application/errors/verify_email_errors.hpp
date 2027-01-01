#pragma once

#include <auth/application/errors/auth_error.hpp>

namespace smirkly::auth::application::errors {

using UserNotFound = TypedAuthError<AuthErrorCode::kUserNotFound>;
using VerificationValidation =
    TypedAuthError<AuthErrorCode::kVerificationValidation>;
using InvalidCode = TypedAuthError<AuthErrorCode::kInvalidCode>;
using TooManyVerificationAttempts =
    TypedAuthError<AuthErrorCode::kTooManyVerificationAttempts>;
using CodeExpired = TypedAuthError<AuthErrorCode::kCodeExpired>;
using AlreadyVerified = TypedAuthError<AuthErrorCode::kAlreadyVerified>;

}  // namespace smirkly::auth::application::errors
