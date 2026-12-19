#pragma once

#include <auth/application/errors/auth_error.hpp>

namespace smirkly::auth::application::errors {

using SignUpValidation = TypedAuthError<AuthErrorCode::kSignUpValidation>;
using TooManySignUpAttempts =
    TypedAuthError<AuthErrorCode::kTooManySignUpAttempts>;
using UsernameTaken = TypedAuthError<AuthErrorCode::kUsernameTaken>;
using EmailTaken = TypedAuthError<AuthErrorCode::kEmailTaken>;
using PhoneTaken = TypedAuthError<AuthErrorCode::kPhoneTaken>;

}  // namespace smirkly::auth::application::errors
