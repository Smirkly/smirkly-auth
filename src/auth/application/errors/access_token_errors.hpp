#pragma once

#include <auth/application/errors/auth_error.hpp>

namespace smirkly::auth::application::errors {

using MissingAccessToken = TypedAuthError<AuthErrorCode::kMissingAccessToken>;
using InvalidAccessToken = TypedAuthError<AuthErrorCode::kInvalidAccessToken>;
using AuthSessionNotFound = TypedAuthError<AuthErrorCode::kAuthSessionNotFound>;
using AuthSessionRevoked = TypedAuthError<AuthErrorCode::kAuthSessionRevoked>;
using AuthSessionExpired = TypedAuthError<AuthErrorCode::kAuthSessionExpired>;
using AuthUserNotFound = TypedAuthError<AuthErrorCode::kAuthUserNotFound>;
using SessionForbidden = TypedAuthError<AuthErrorCode::kSessionForbidden>;
using DeviceNotFound = TypedAuthError<AuthErrorCode::kDeviceNotFound>;
using SessionNotFound = TypedAuthError<AuthErrorCode::kSessionNotFound>;

}  // namespace smirkly::auth::application::errors
