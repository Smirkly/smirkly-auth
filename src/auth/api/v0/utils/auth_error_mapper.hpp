#pragma once

#include <string>

#include <userver/server/http/http_status.hpp>

#include <auth/application/errors/auth_error.hpp>

namespace smirkly::auth::api::v0::utils {

enum class AuthErrorContext {
  kGeneric,
  kVerifyEmail,
  kResendEmailVerification,
};

struct HttpError final {
  userver::server::http::HttpStatus status;
  std::string code;
  std::string message;
};

[[nodiscard]] HttpError MapAuthError(
    const application::errors::AuthError& error,
    AuthErrorContext context = AuthErrorContext::kGeneric);

}  // namespace smirkly::auth::api::v0::utils
