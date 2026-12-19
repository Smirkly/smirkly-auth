#pragma once

#include <string_view>

#include <userver/formats/json/value.hpp>
#include <userver/server/http/http_request.hpp>
#include <userver/utils/function_ref.hpp>

#include <auth/application/contracts/auth_context.hpp>

namespace smirkly::auth::application::services {
class AuthenticationService;
}  // namespace smirkly::auth::application::services

namespace smirkly::auth::api::v0::auth {

[[nodiscard]] std::string_view RequireBearerToken(
    const userver::server::http::HttpRequest& request);

using AuthenticatedHandler =
    userver::utils::function_ref<userver::formats::json::Value(
        const application::contracts::AuthContext&)>;

[[nodiscard]] userver::formats::json::Value WithAccessContext(
    const userver::server::http::HttpRequest& request,
    application::services::AuthenticationService& authentication,
    AuthenticatedHandler handle);

}  // namespace smirkly::auth::api::v0::auth
