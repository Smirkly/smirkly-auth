#pragma once

#include <chrono>
#include <string>

#include <userver/server/http/http_request.hpp>

namespace smirkly::auth::api::v0::auth {

[[nodiscard]] std::string GetRefreshCookie(
    const userver::server::http::HttpRequest& request);

void SetRefreshCookie(const userver::server::http::HttpRequest& request,
                      std::string token, std::chrono::seconds max_age);

void ClearRefreshCookie(const userver::server::http::HttpRequest& request);

}  // namespace smirkly::auth::api::v0::auth
