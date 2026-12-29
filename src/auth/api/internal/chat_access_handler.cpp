#include <auth/api/internal/chat_access_handler.hpp>

#include <exception>

#include <userver/components/component_context.hpp>
#include <userver/server/http/http_status.hpp>

#include <auth/api/v0/auth/bearer_token.hpp>
#include <auth/application/services/authentication_service.hpp>
#include <auth/components/auth_application_component.hpp>

namespace smirkly::auth::api::internal {

ChatAccessHandler::ChatAccessHandler(
    const userver::components::ComponentConfig& config,
    const userver::components::ComponentContext& context)
    : HttpHandlerBase(config, context, /*is_monitor=*/true),
      authentication_(
          context.FindComponent<components::AuthApplicationComponent>()
              .GetAuthenticationService()) {}

std::string ChatAccessHandler::GetUrlForLogging(const HttpRequest& request,
                                                RequestContext&) const {
  return request.GetRequestPath();
}

std::string ChatAccessHandler::HandleRequestThrow(const HttpRequest& request,
                                                  RequestContext&) const {
  using Status = userver::server::http::HttpStatus;
  auto& response = request.GetHttpResponse();
  response.SetHeader(std::string_view{"Cache-Control"},
                     std::string{"no-store"});
  if (!request.RequestBody().empty() || request.ArgCount() != 0) {
    response.SetStatus(Status::kBadRequest);
    return {};
  }

  try {
    const auto token = v0::auth::ExtractBearerToken(request);
    if (authentication_.HasChatAccess(token)) {
      response.SetStatus(Status::kNoContent);
    } else {
      response.SetStatus(Status::kUnauthorized);
      response.SetHeader(std::string_view{"WWW-Authenticate"},
                         std::string{"Bearer"});
    }
  } catch (const std::exception&) {
    response.SetStatus(Status::kServiceUnavailable);
  }
  return {};
}

}  // namespace smirkly::auth::api::internal
