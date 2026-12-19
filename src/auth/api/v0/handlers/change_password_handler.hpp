#pragma once

#include <auth/api/v0/handlers/auth_json_handler.hpp>

namespace smirkly::auth::application::services {
class AuthenticationService;
class PasswordService;
}  // namespace smirkly::auth::application::services

namespace smirkly::auth::api::v0::handlers {
class ChangePasswordHandler final : public AuthJsonHandler {
 public:
  static constexpr std::string_view kName = "handler-auth-change-password";

  ChangePasswordHandler(const userver::components::ComponentConfig& config,
                        const userver::components::ComponentContext& context);

 private:
  Value Handle(const HttpRequest& request, const Value& body) const override;

  application::services::AuthenticationService& authentication_service_;
  application::services::PasswordService& password_service_;
};
}  // namespace smirkly::auth::api::v0::handlers
