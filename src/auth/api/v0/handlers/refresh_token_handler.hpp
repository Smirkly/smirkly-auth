#pragma once

#include <chrono>

#include <auth/api/v0/handlers/auth_json_handler.hpp>

namespace smirkly::auth::infrastructure::http {
class RequestMetaExtractor;
}

namespace smirkly::auth::application::services {
class AuthenticationService;
}

namespace smirkly::auth::api::v0::handlers {
class RefreshHandler final : public AuthJsonHandler {
 public:
  static constexpr std::string_view kName = "handler-auth-refresh";

  RefreshHandler(const userver::components::ComponentConfig& config,
                 const userver::components::ComponentContext& context);

 private:
  Value Handle(const HttpRequest& request, const Value& body) const override;

  application::services::AuthenticationService& authentication_service_;
  smirkly::auth::infrastructure::http::RequestMetaExtractor&
      request_meta_extractor_;
  const std::chrono::seconds access_token_ttl_;
};
}  // namespace smirkly::auth::api::v0::handlers
