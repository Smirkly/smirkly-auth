#include <auth/api/v0/handlers/token_handler.hpp>

#include <userver/components/component_context.hpp>
#include <userver/components/statistics_storage.hpp>
#include <userver/server/http/http_status.hpp>
#include <userver/utils/statistics/by_label_storage.hpp>
#include <userver/utils/statistics/metric_tag.hpp>
#include <userver/utils/statistics/rate_counter.hpp>

#include <auth/api/v0/auth/bearer_token.hpp>
#include <auth/api/v0/auth/refresh_cookie.hpp>
#include <auth/api/v0/dto/token_request.hpp>
#include <auth/api/v0/mapping/dto_mappers.hpp>
#include <auth/api/v0/utils/json_error.hpp>
#include <auth/application/services/authentication_service.hpp>
#include <auth/components/auth_application_component.hpp>
#include <auth/components/auth_http_component.hpp>
#include <auth/infrastructure/http/request_meta_extractor.hpp>

namespace smirkly::auth::api::v0::handlers {
namespace {
struct TokenLabels final {
  std::string_view type;
};

using TokenCounters = userver::utils::statistics::MonotonicByLabelStorage<
    TokenLabels, userver::utils::statistics::RateCounter>;
const userver::utils::statistics::MetricTag<TokenCounters> kTokenRequests{
    "auth.token.requests.total"};
}  // namespace

TokenHandler::TokenHandler(const userver::components::ComponentConfig& config,
                           const userver::components::ComponentContext& context)
    : AuthJsonHandler(config, context),
      authentication_service_(
          context.FindComponent<components::AuthApplicationComponent>()
              .GetAuthenticationService()),
      request_meta_extractor_(
          context.FindComponent<components::AuthHttpComponent>()
              .GetRequestMetaExtractor()),
      metrics_(context.FindComponent<userver::components::StatisticsStorage>()
                   .GetMetricsStorage()) {}

TokenHandler::Value TokenHandler::Handle(const HttpRequest& request,
                                         const Value& body) const {
  const auto input = dto::ParseTokenRequest(body);
  if (!input) {
    return utils::BadRequestResponse(request, "auth.token.validation_failed",
                                     "invalid token request body");
  }
  auto& requests = metrics_->GetMetric(kTokenRequests);
  const auto meta = request_meta_extractor_.Extract(request);
  if (const auto* sign_in = std::get_if<dto::SignInRequest>(&*input)) {
    ++requests[TokenLabels{"password"}];
    const auto result =
        authentication_service_.SignIn(mapping::ToCommand(*sign_in), meta);
    auth::SetRefreshCookie(request, result.tokens.refresh_token,
                           result.refresh_token_max_age);
    request.GetHttpResponse().SetHeader(std::string_view{"X-Service-Name"},
                                        std::string{"smirkly-auth"});
    return mapping::ToSessionJson(result);
  }

  const auto* reauth = std::get_if<dto::ReauthenticateRequest>(&*input);
  ++requests[TokenLabels{reauth ? "reauthentication" : "refresh_token"}];
  if (!reauth && request.HasHeader("Sec-Fetch-Site") &&
      request.GetHeader("Sec-Fetch-Site") != "same-origin") {
    request.GetHttpResponse().SetStatus(
        userver::server::http::HttpStatus::kForbidden);
    return utils::ErrorResponse("auth.cross_origin_request",
                                "refresh requires a same-origin request");
  }
  const auto rotated = [&] {
    if (reauth) {
      const auto context =
          auth::RequireAccessContext(request, authentication_service_);
      return authentication_service_.Reauthenticate(context, reauth->password,
                                                    meta);
    }
    return authentication_service_.Refresh(
        {.refresh_token = auth::GetRefreshCookie(request)}, meta);
  }();
  auth::SetRefreshCookie(request, rotated.refresh_token,
                         rotated.refresh_token_max_age);
  return mapping::ToSessionJson(rotated);
}

}  // namespace smirkly::auth::api::v0::handlers
