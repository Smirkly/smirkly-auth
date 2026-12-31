#pragma once

#include <auth/api/v0/handlers/factors_handler.hpp>
#include <auth/application/services/account_service.hpp>

namespace smirkly::auth::api::v0::handlers {
class RestoreAccountHandler final : public FactorHandler {
 public:
  RestoreAccountHandler(const userver::components::ComponentConfig&,
                        const userver::components::ComponentContext&);
  static constexpr std::string_view kName = "handler-auth-restore-account";

 private:
  Value Handle(const HttpRequest& request, const Value& body) const override;
  application::services::AccountService& accounts_;
};

class AccountHandler final : public FactorHandler {
 public:
  AccountHandler(const userver::components::ComponentConfig& config,
                 const userver::components::ComponentContext& context);
  static constexpr std::string_view kName = "handler-auth-account";

 private:
  Value Handle(const HttpRequest& request, const Value& body) const override;
  application::services::AccountService& accounts_;
};
}  // namespace smirkly::auth::api::v0::handlers
