#pragma once

#include <auth/services/errors/auth_error.hpp>

namespace smirkly::auth::services::errors {

using UserNotFound = TypedAuthError<AuthErrorCode::kUserNotFound>;
using InvalidCode = TypedAuthError<AuthErrorCode::kInvalidCode>;
using TooManyVerificationAttempts =
    TypedAuthError<AuthErrorCode::kTooManyVerificationAttempts>;
using CodeExpired = TypedAuthError<AuthErrorCode::kCodeExpired>;
using AlreadyVerified = TypedAuthError<AuthErrorCode::kAlreadyVerified>;

}  // namespace smirkly::auth::services::errors
