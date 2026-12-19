#pragma once

#include <auth/services/errors/auth_error.hpp>

namespace smirkly::auth::services::errors {

using InvalidRefreshToken = TypedAuthError<AuthErrorCode::kInvalidRefreshToken>;
using RefreshSessionNotFound =
    TypedAuthError<AuthErrorCode::kRefreshSessionNotFound>;
using RefreshSessionRevoked =
    TypedAuthError<AuthErrorCode::kRefreshSessionRevoked>;
using RefreshTokenReuseDetected =
    TypedAuthError<AuthErrorCode::kRefreshTokenReuseDetected>;
using RefreshSessionExpired =
    TypedAuthError<AuthErrorCode::kRefreshSessionExpired>;

}  // namespace smirkly::auth::services::errors
