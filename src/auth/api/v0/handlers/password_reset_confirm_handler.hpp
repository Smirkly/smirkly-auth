#pragma once

#include <auth/api/v0/handlers/auth_json_handler.hpp>

namespace smirkly::auth::infrastructure::http {
class RequestMetaExtractor;
}

namespace smirkly::auth::application::services {
class PasswordService;
}

namespace smirkly::auth::api::v0::handlers {

class PasswordResetConfirmHandler final : public AuthJsonHandler {
 public:
  static constexpr std::string_view kName =
      "handler-auth-password-reset-confirm";

  PasswordResetConfirmHandler(
      const userver::components::ComponentConfig& config,
      const userver::components::ComponentContext& context);

 private:
  Value Handle(const HttpRequest& request, const Value& body) const override;

  application::services::PasswordService& password_service_;
  infrastructure::http::RequestMetaExtractor& request_meta_extractor_;
};

}  // namespace smirkly::auth::api::v0::handlers
