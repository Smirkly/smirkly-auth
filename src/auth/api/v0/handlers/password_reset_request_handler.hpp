#pragma once

#include <userver/server/handlers/http_handler_json_base.hpp>

namespace smirkly::auth::infrastructure::http {
class RequestMetaExtractor;
}

namespace smirkly::auth::application::services {
class PasswordService;
}

namespace smirkly::auth::api::v0::handlers {

class PasswordResetRequestHandler final
    : public userver::server::handlers::HttpHandlerJsonBase {
 public:
  static constexpr std::string_view kName =
      "handler-auth-password-reset-request";

  PasswordResetRequestHandler(
      const userver::components::ComponentConfig& config,
      const userver::components::ComponentContext& context);

  Value HandleRequestJsonThrow(const HttpRequest& request, const Value& body,
                               RequestContext& context) const override;

 private:
  application::services::PasswordService& password_service_;
  infrastructure::http::RequestMetaExtractor& request_meta_extractor_;
};

}  // namespace smirkly::auth::api::v0::handlers
