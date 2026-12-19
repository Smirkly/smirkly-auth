#include <auth/api/v0/handlers/auth_json_handler.hpp>

#include <auth/api/v0/utils/json_error.hpp>

namespace smirkly::auth::api::v0::handlers {

AuthJsonHandler::AuthJsonHandler(
    const userver::components::ComponentConfig& config,
    const userver::components::ComponentContext& context,
    utils::AuthErrorContext error_context)
    : HttpHandlerJsonBase(config, context), error_context_(error_context) {}

AuthJsonHandler::Value AuthJsonHandler::HandleRequestJsonThrow(
    const HttpRequest& request, const Value& body, RequestContext&) const {
  try {
    return Handle(request, body);
  } catch (const application::errors::AuthError& error) {
    const auto mapped = utils::MapAuthError(error, error_context_);
    request.GetHttpResponse().SetStatus(mapped.status);
    return utils::ErrorResponse(mapped.code, mapped.message);
  }
}

AuthJsonHandler::Value AuthJsonHandler::NoContent(const HttpRequest& request) {
  request.GetHttpResponse().SetStatus(
      userver::server::http::HttpStatus::kNoContent);
  return {};
}

}  // namespace smirkly::auth::api::v0::handlers
