#pragma once

#include <auth/services/errors/auth_error.hpp>

namespace smirkly::auth::services::errors {

using SignInValidation = TypedAuthError<AuthErrorCode::kSignInValidation>;
using InvalidCredentials = TypedAuthError<AuthErrorCode::kInvalidCredentials>;
using EmailNotVerified = TypedAuthError<AuthErrorCode::kEmailNotVerified>;
using TooManySignInAttempts =
    TypedAuthError<AuthErrorCode::kTooManySignInAttempts>;

}  // namespace smirkly::auth::services::errors
