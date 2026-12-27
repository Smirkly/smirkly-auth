#include <auth/api/v0/auth/refresh_cookie.hpp>

#include <utility>

#include <userver/server/http/http_response.hpp>
#include <userver/server/http/http_response_cookie.hpp>

namespace smirkly::auth::api::v0::auth {
namespace {
constexpr char kRefreshCookieName[] = "refresh_token";
}  // namespace

std::string GetRefreshCookie(
    const userver::server::http::HttpRequest& request) {
  return request.GetCookie(kRefreshCookieName);
}

void SetRefreshCookie(const userver::server::http::HttpRequest& request,
                      std::string token, std::chrono::seconds max_age) {
  userver::server::http::Cookie cookie(kRefreshCookieName, std::move(token));
  cookie.SetHttpOnly()
      .SetSecure()
      .SetPath("/api/v0/auth/token")
      .SetSameSite("Strict")
      .SetMaxAge(max_age);
  request.GetHttpResponse().SetCookie(std::move(cookie));
}

void ClearRefreshCookie(const userver::server::http::HttpRequest& request) {
  SetRefreshCookie(request, "", std::chrono::seconds::zero());
}

}  // namespace smirkly::auth::api::v0::auth
