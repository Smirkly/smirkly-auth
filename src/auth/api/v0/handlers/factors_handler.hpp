#pragma once

#include <auth/api/v0/handlers/auth_json_handler.hpp>
#include <auth/application/services/authentication_service.hpp>
#include <auth/infrastructure/http/request_meta_extractor.hpp>

namespace smirkly::auth::api::v0::handlers {
class FactorHandler : public AuthJsonHandler {
 public:
  FactorHandler(const userver::components::ComponentConfig& config,
                const userver::components::ComponentContext& context);

 protected:
  static bool ValidScope(const std::optional<std::string>& action,
                         const std::optional<std::string>& target);
  Value Confirm(const HttpRequest&, const Value&, bool recovery) const;
  bool RequiresJsonContentType() const override { return true; }
  application::services::AuthenticationService& authentication_;
  infrastructure::http::RequestMetaExtractor& meta_;
};

class ActionProofHandler final : public FactorHandler {
 public:
  using FactorHandler::FactorHandler;
  static constexpr std::string_view kName = "handler-auth-action-proof";

 private:
  Value Handle(const HttpRequest& request, const Value& body) const override;
};

class RecoveryCodesHandler final : public FactorHandler {
 public:
  using FactorHandler::FactorHandler;
  static constexpr std::string_view kName = "handler-auth-recovery-codes";

 private:
  Value Handle(const HttpRequest& request, const Value& body) const override;
};

class TotpEnrollHandler final : public FactorHandler {
 public:
  using FactorHandler::FactorHandler;
  static constexpr std::string_view kName = "handler-auth-totp-enroll";

 private:
  Value Handle(const HttpRequest& request, const Value& body) const override;
};

class TotpConfirmHandler final : public FactorHandler {
 public:
  using FactorHandler::FactorHandler;
  static constexpr std::string_view kName = "handler-auth-totp-confirm";

 private:
  Value Handle(const HttpRequest& request, const Value& body) const override;
};

class TotpDisableHandler final : public FactorHandler {
 public:
  using FactorHandler::FactorHandler;
  static constexpr std::string_view kName = "handler-auth-totp-disable";

 private:
  Value Handle(const HttpRequest& request, const Value& body) const override;
};

class TotpRecoverHandler final : public FactorHandler {
 public:
  using FactorHandler::FactorHandler;
  static constexpr std::string_view kName = "handler-auth-totp-recover";

 private:
  Value Handle(const HttpRequest& request, const Value& body) const override;
};

class RecoveryConfirmHandler final : public FactorHandler {
 public:
  using FactorHandler::FactorHandler;
  static constexpr std::string_view kName = "handler-auth-recovery-confirm";

 private:
  Value Handle(const HttpRequest& request, const Value& body) const override;
};

class DeviceTrustHandler final : public FactorHandler {
 public:
  using FactorHandler::FactorHandler;
  static constexpr std::string_view kName = "handler-auth-device-trust";

 private:
  Value Handle(const HttpRequest& request, const Value& body) const override;
};
}  // namespace smirkly::auth::api::v0::handlers
