#pragma once
#include <auth/api/v0/handlers/factors_handler.hpp>
#include <auth/application/services/qr_service.hpp>

namespace smirkly::auth::api::v0::handlers {
class QrHandler final : public FactorHandler {
 public:
  static constexpr std::string_view kName = "handler-auth-qr";
  QrHandler(const userver::components::ComponentConfig& config,
            const userver::components::ComponentContext& context);

 private:
  Value Handle(const HttpRequest& request, const Value& body) const override;
  application::services::QrService& qr_;
};
}  // namespace smirkly::auth::api::v0::handlers
