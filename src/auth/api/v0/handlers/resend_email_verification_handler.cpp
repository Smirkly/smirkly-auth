#include <auth/api/v0/handlers/resend_email_verification_handler.hpp>

#include <userver/components/component_context.hpp>

#include <auth/api/v0/utils/json_error.hpp>
#include <auth/api/v0/utils/json_request.hpp>
#include <auth/application/services/identity_service.hpp>
#include <auth/components/auth_application_component.hpp>
#include <auth/components/auth_http_component.hpp>
#include <auth/infrastructure/http/request_meta_extractor.hpp>

namespace smirkly::auth::api::v0::handlers {
ResendEmailVerificationHandler::ResendEmailVerificationHandler(
    const userver::components::ComponentConfig& config,
    const userver::components::ComponentContext& context)
    : AuthJsonHandler(config, context,
                      utils::AuthErrorContext::kResendEmailVerification),
      identity_service_(
          context.FindComponent<components::AuthApplicationComponent>()
              .GetIdentityService()),
      request_meta_extractor_(
          context.FindComponent<smirkly::auth::components::AuthHttpComponent>()
              .GetRequestMetaExtractor()) {}

ResendEmailVerificationHandler::Value ResendEmailVerificationHandler::Handle(
    const HttpRequest& request, const Value& body) const {
  const auto email = utils::GetString(body, "email");

  if (!email || email->empty()) {
    return utils::BadRequestResponse(
        request, "auth.resend_email_verification.validation_failed",
        "email is required");
  }

  if (!utils::IsValidEmailShape(*email)) {
    return utils::BadRequestResponse(
        request, "auth.resend_email_verification.validation_failed",
        "invalid email format");
  }

  identity_service_.ResendEmailVerification(
      application::contracts::ResendEmailVerificationCommand{.email = *email},
      request_meta_extractor_.Extract(request));

  return NoContent(request);
}
}  // namespace smirkly::auth::api::v0::handlers
