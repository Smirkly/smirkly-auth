#pragma once

#include <userver/utils/statistics/metrics_storage.hpp>

#include <auth/api/v0/handlers/auth_json_handler.hpp>

namespace smirkly::auth::infrastructure::http {
class RequestMetaExtractor;
}

namespace smirkly::auth::application::services {
class AuthenticationService;
}

namespace smirkly::auth::api::v0::handlers {
class TokenHandler final : public AuthJsonHandler {
 public:
  static constexpr std::string_view kName = "handler-auth-token";

  TokenHandler(const userver::components::ComponentConfig& config,
               const userver::components::ComponentContext& context);

 private:
  bool RequiresJsonContentType() const override { return true; }

  Value Handle(const HttpRequest& request, const Value& body) const override;

  application::services::AuthenticationService& authentication_service_;
  smirkly::auth::infrastructure::http::RequestMetaExtractor&
      request_meta_extractor_;
  userver::utils::statistics::MetricsStoragePtr metrics_;
};
}  // namespace smirkly::auth::api::v0::handlers
