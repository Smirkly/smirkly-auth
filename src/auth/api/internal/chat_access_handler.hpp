#pragma once

#include <string>
#include <string_view>

#include <userver/server/handlers/http_handler_base.hpp>

namespace smirkly::auth::application::services {
class AuthenticationService;
}

namespace smirkly::auth::api::internal {

class ChatAccessHandler final
    : public userver::server::handlers::HttpHandlerBase {
 public:
  static constexpr std::string_view kName = "handler-chat-access";

  ChatAccessHandler(const userver::components::ComponentConfig& config,
                    const userver::components::ComponentContext& context);

 private:
  using HttpRequest = userver::server::http::HttpRequest;
  using RequestContext = userver::server::request::RequestContext;

  std::string HandleRequestThrow(const HttpRequest& request,
                                 RequestContext& context) const override;
  std::string GetUrlForLogging(const HttpRequest& request,
                               RequestContext& context) const override;

  const application::services::AuthenticationService& authentication_;
};

}  // namespace smirkly::auth::api::internal
