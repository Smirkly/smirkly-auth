#pragma once

#include <string>

#include <userver/formats/json/value.hpp>
#include <userver/server/http/http_status.hpp>

#include <auth/api/v0/utils/json_error.hpp>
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

template <typename HttpRequest>
[[nodiscard]] userver::formats::json::Value AuthErrorResponse(
    const HttpRequest& request, const application::errors::AuthError& error,
    AuthErrorContext context = AuthErrorContext::kGeneric) {
  const auto mapped = MapAuthError(error, context);
  request.GetHttpResponse().SetStatus(mapped.status);
  return ErrorResponse(mapped.code, mapped.message);
}

}  // namespace smirkly::auth::api::v0::utils
