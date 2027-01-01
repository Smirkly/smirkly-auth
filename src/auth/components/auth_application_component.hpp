#pragma once

#include <memory>
#include <string_view>

#include <userver/components/loggable_component_base.hpp>

namespace smirkly::auth::application::services {
class AccountService;
class AuthenticationService;
class IdentityService;
class PasswordService;
class SessionService;
class QrService;
class PasskeyService;
class DeviceService;
}  // namespace smirkly::auth::application::services

namespace smirkly::auth::components {

class AuthApplicationComponent final
    : public userver::components::LoggableComponentBase {
 public:
  static constexpr std::string_view kName = "auth-service";

  AuthApplicationComponent(
      const userver::components::ComponentConfig& config,
      const userver::components::ComponentContext& context);

  ~AuthApplicationComponent() override;

  static userver::yaml_config::Schema GetStaticConfigSchema();

  application::services::AuthenticationService&
  GetAuthenticationService() noexcept;

  application::services::IdentityService& GetIdentityService() noexcept;

  application::services::PasswordService& GetPasswordService() noexcept;

  application::services::SessionService& GetSessionService() noexcept;

  application::services::QrService& GetQrService() noexcept;
  application::services::PasskeyService& GetPasskeyService() noexcept;
  application::services::DeviceService& GetDeviceService() noexcept;

  application::services::AccountService& GetAccountService() noexcept;

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

}  // namespace smirkly::auth::components
