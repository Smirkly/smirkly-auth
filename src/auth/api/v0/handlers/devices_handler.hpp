#pragma once
#include <auth/api/v0/handlers/auth_json_handler.hpp>
#include <auth/application/ports/repositories/device_repository.hpp>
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
  Value Mutate(const HttpRequest& request,
               application::ports::DeviceAction action,
               const std::optional<std::string>& name = std::nullopt) const;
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
class DeviceRenameHandler final : public DeviceHandlerBase {
 public:
  using DeviceHandlerBase::DeviceHandlerBase;
  static constexpr std::string_view kName = "handler-auth-device-rename";

 private:
  bool RequiresJsonContentType() const override { return true; }
  Value Handle(const HttpRequest& request, const Value& body) const override;
};
class DeviceRevokeHandler final : public DeviceHandlerBase {
 public:
  using DeviceHandlerBase::DeviceHandlerBase;
  static constexpr std::string_view kName = "handler-auth-device-revoke";

 private:
  Value Handle(const HttpRequest& request, const Value& body) const override;
};
class DeviceUntrustHandler final : public DeviceHandlerBase {
 public:
  using DeviceHandlerBase::DeviceHandlerBase;
  static constexpr std::string_view kName = "handler-auth-device-untrust";

 private:
  Value Handle(const HttpRequest& request, const Value&) const override;
};
class DeviceForgetHandler final : public DeviceHandlerBase {
 public:
  using DeviceHandlerBase::DeviceHandlerBase;
  static constexpr std::string_view kName = "handler-auth-device-forget";

 private:
  Value Handle(const HttpRequest& request, const Value& body) const override;
};
class SecurityEventsHandler final : public DeviceHandlerBase {
 public:
  using DeviceHandlerBase::DeviceHandlerBase;
  static constexpr std::string_view kName = "handler-auth-security-events";

 private:
  Value Handle(const HttpRequest& request, const Value& body) const override;
};
}  // namespace smirkly::auth::api::v0::handlers
