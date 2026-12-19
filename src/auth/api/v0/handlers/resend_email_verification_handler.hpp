#pragma once

#include <userver/server/handlers/http_handler_json_base.hpp>
#include <userver/server/http/http_request.hpp>
#include <userver/server/http/http_response.hpp>

namespace smirkly::auth::infrastructure::http {
class RequestMetaExtractor;
}

namespace smirkly::auth::application::services {
class IdentityService;
}

namespace smirkly::auth::api::v0::handlers {
class ResendEmailVerificationHandler final
    : public userver::server::handlers::HttpHandlerJsonBase {
 public:
  static constexpr std::string_view kName = "handler-resend-email-verification";

  ResendEmailVerificationHandler(
      const userver::components::ComponentConfig& config,
      const userver::components::ComponentContext& context);

  Value HandleRequestJsonThrow(const HttpRequest& request, const Value& body,
                               RequestContext& context) const override;

 private:
  application::services::IdentityService& identity_service_;
  smirkly::auth::infrastructure::http::RequestMetaExtractor&
      request_meta_extractor_;
};
}  // namespace smirkly::auth::api::v0::handlers
