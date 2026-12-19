#pragma once

#include <userver/server/handlers/http_handler_json_base.hpp>

namespace smirkly::auth::infrastructure::http {
class RequestMetaExtractor;
}

namespace smirkly::auth::application::services {
class AuthenticationService;
}

namespace smirkly::auth::api::v0::handlers {
class RefreshHandler final
    : public userver::server::handlers::HttpHandlerJsonBase {
 public:
  static constexpr std::string_view kName = "handler-auth-refresh";

  // using HttpHandlerJsonBase::HttpHandlerJsonBase;

  RefreshHandler(const userver::components::ComponentConfig& config,
                 const userver::components::ComponentContext& context);

  Value HandleRequestJsonThrow(const HttpRequest& request, const Value& body,
                               RequestContext& context) const override;

 private:
  application::services::AuthenticationService& authentication_service_;
  smirkly::auth::infrastructure::http::RequestMetaExtractor&
      request_meta_extractor_;
};
}  // namespace smirkly::auth::api::v0::handlers
