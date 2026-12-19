#pragma once

#include <userver/server/handlers/http_handler_json_base.hpp>

namespace smirkly::auth::infrastructure::http {
class RequestMetaExtractor;
}

namespace smirkly::auth::application::services {
class IdentityService;
}

namespace smirkly::auth::api::v0::handlers {
class SignUpHandler final
    : public userver::server::handlers::HttpHandlerJsonBase {
 public:
  static constexpr std::string_view kName = "handler-auth-sign-up";

  // using HttpHandlerJsonBase::HttpHandlerJsonBase;

  SignUpHandler(const userver::components::ComponentConfig& config,
                const userver::components::ComponentContext& context);

  Value HandleRequestJsonThrow(const HttpRequest& request, const Value& body,
                               RequestContext& context) const override;

 private:
  application::services::IdentityService& identity_service_;
  smirkly::auth::infrastructure::http::RequestMetaExtractor&
      request_meta_extractor_;
};
}  // namespace smirkly::auth::api::v0::handlers
