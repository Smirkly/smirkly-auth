#pragma once

#include <string_view>

#include <userver/server/http/http_request.hpp>

#include <auth/application/contracts/auth_context.hpp>

namespace smirkly::auth::application::services {
class AuthenticationService;
}  // namespace smirkly::auth::application::services

namespace smirkly::auth::api::v0::auth {

[[nodiscard]] std::string_view ExtractBearerToken(
    const userver::server::http::HttpRequest& request);

[[nodiscard]] std::string_view RequireBearerToken(
    const userver::server::http::HttpRequest& request);

[[nodiscard]] application::contracts::AuthContext RequireAccessContext(
    const userver::server::http::HttpRequest& request,
    application::services::AuthenticationService& authentication);

}  // namespace smirkly::auth::api::v0::auth
