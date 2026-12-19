#pragma once

#include <userver/server/handlers/http_handler_json_base.hpp>

namespace smirkly::auth::application::services {
class AuthenticationService;
class PasswordService;
}  // namespace smirkly::auth::application::services

namespace smirkly::auth::api::v0::handlers {
class ChangePasswordHandler final
    : public userver::server::handlers::HttpHandlerJsonBase {
 public:
  static constexpr std::string_view kName = "handler-auth-change-password";

  ChangePasswordHandler(const userver::components::ComponentConfig& config,
                        const userver::components::ComponentContext& context);

  Value HandleRequestJsonThrow(const HttpRequest& request, const Value& body,
                               RequestContext& context) const override;

 private:
  application::services::AuthenticationService& authentication_service_;
  application::services::PasswordService& password_service_;
};
}  // namespace smirkly::auth::api::v0::handlers
