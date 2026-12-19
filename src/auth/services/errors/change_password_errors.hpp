#pragma once

#include <auth/services/errors/auth_error.hpp>

namespace smirkly::auth::services::errors {

using InvalidCurrentPassword =
    TypedAuthError<AuthErrorCode::kInvalidCurrentPassword>;
using ChangePasswordValidation =
    TypedAuthError<AuthErrorCode::kChangePasswordValidation>;

}  // namespace smirkly::auth::services::errors
