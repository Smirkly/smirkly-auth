#pragma once

#include <auth/application/errors/auth_error.hpp>

namespace smirkly::auth::application::errors {

using InvalidRefreshToken = TypedAuthError<AuthErrorCode::kInvalidRefreshToken>;
using RefreshSessionNotFound =
    TypedAuthError<AuthErrorCode::kRefreshSessionNotFound>;
using RefreshSessionRevoked =
    TypedAuthError<AuthErrorCode::kRefreshSessionRevoked>;
using RefreshTokenReuseDetected =
    TypedAuthError<AuthErrorCode::kRefreshTokenReuseDetected>;
using RefreshSessionExpired =
    TypedAuthError<AuthErrorCode::kRefreshSessionExpired>;

}  // namespace smirkly::auth::application::errors
