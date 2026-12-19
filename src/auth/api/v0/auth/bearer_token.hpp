#pragma once

#include <string_view>

#include <userver/formats/json/value.hpp>
#include <userver/server/http/http_request.hpp>
#include <userver/utils/function_ref.hpp>

#include <auth/services/contracts/auth_context.hpp>

namespace smirkly::auth::services::usecases {
class AuthenticationService;
}  // namespace smirkly::auth::services::usecases

namespace smirkly::auth::api::v0::auth {

[[nodiscard]] std::string_view RequireBearerToken(
    const userver::server::http::HttpRequest& request);

using AuthenticatedHandler =
    userver::utils::function_ref<userver::formats::json::Value(
        const services::contracts::AuthContext&)>;

[[nodiscard]] userver::formats::json::Value WithAccessContext(
    const userver::server::http::HttpRequest& request,
    services::usecases::AuthenticationService& authentication,
    AuthenticatedHandler handle);

}  // namespace smirkly::auth::api::v0::auth
