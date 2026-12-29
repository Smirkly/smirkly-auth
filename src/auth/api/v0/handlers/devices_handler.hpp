#pragma once
#include <auth/api/v0/handlers/auth_json_handler.hpp>
namespace smirkly::auth::application::services {
class AuthenticationService;
class DeviceService;
}  // namespace smirkly::auth::application::services
namespace smirkly::auth::api::v0::handlers {
class DeviceHandlerBase : public AuthJsonHandler {
 public:
  DeviceHandlerBase(const userver::components::ComponentConfig& config,
                    const userver::components::ComponentContext& context);

 protected:
  application::services::AuthenticationService& authentication_;
  application::services::DeviceService& devices_;
};
class DevicesHandler final : public DeviceHandlerBase {
 public:
  using DeviceHandlerBase::DeviceHandlerBase;
  static constexpr std::string_view kName = "handler-auth-devices";

 private:
  Value Handle(const HttpRequest& request, const Value& body) const override;
};
}  // namespace smirkly::auth::api::v0::handlers
