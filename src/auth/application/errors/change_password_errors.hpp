#pragma once

#include <auth/application/errors/auth_error.hpp>

namespace smirkly::auth::application::errors {

using InvalidCurrentPassword =
    TypedAuthError<AuthErrorCode::kInvalidCurrentPassword>;
using ChangePasswordValidation =
    TypedAuthError<AuthErrorCode::kChangePasswordValidation>;

}  // namespace smirkly::auth::application::errors
