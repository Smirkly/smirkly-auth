#pragma once

#include <auth/application/errors/auth_error.hpp>

namespace smirkly::auth::application::errors {

using SignInValidation = TypedAuthError<AuthErrorCode::kSignInValidation>;
using InvalidActionProof = TypedAuthError<AuthErrorCode::kInvalidActionProof>;
using InvalidCredentials = TypedAuthError<AuthErrorCode::kInvalidCredentials>;
using EmailNotVerified = TypedAuthError<AuthErrorCode::kEmailNotVerified>;
using TooManySignInAttempts =
    TypedAuthError<AuthErrorCode::kTooManySignInAttempts>;

}  // namespace smirkly::auth::application::errors
