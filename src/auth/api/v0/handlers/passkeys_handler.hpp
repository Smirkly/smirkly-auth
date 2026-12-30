#pragma once
#include <auth/api/v0/handlers/factors_handler.hpp>
#include <auth/application/services/passkey_service.hpp>
namespace smirkly::auth::api::v0::handlers {
class PasskeyHandler : public FactorHandler {
 public:
  PasskeyHandler(const userver::components::ComponentConfig&,
                 const userver::components::ComponentContext&);

 protected:
  application::services::PasskeyService& keys_;
};
class PasskeyOptionsHandler final : public PasskeyHandler {
 public:
  using PasskeyHandler::PasskeyHandler;
  static constexpr std::string_view kName = "handler-auth-passkey-options";

 private:
  Value Handle(const HttpRequest&, const Value&) const override;
};
class PasskeyListHandler final : public PasskeyHandler {
 public:
  using PasskeyHandler::PasskeyHandler;
  static constexpr std::string_view kName = "handler-auth-passkey-list";

 private:
  bool RequiresJsonContentType() const override { return false; }
  Value Handle(const HttpRequest&, const Value&) const override;
};
class PasskeyFinishHandler final : public PasskeyHandler {
 public:
  using PasskeyHandler::PasskeyHandler;
  static constexpr std::string_view kName = "handler-auth-passkey-finish";

 private:
  Value Handle(const HttpRequest&, const Value&) const override;
};
class PasskeyCancelHandler final : public PasskeyHandler {
 public:
  using PasskeyHandler::PasskeyHandler;
  static constexpr std::string_view kName = "handler-auth-passkey-cancel";

 private:
  Value Handle(const HttpRequest&, const Value&) const override;
};
class PasskeyRemoveHandler final : public PasskeyHandler {
 public:
  using PasskeyHandler::PasskeyHandler;
  static constexpr std::string_view kName = "handler-auth-passkey-remove";

 private:
  Value Handle(const HttpRequest&, const Value&) const override;
};
}  // namespace smirkly::auth::api::v0::handlers
