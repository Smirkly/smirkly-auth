#include <auth/api/v0/handlers/auth_json_handler.hpp>

#include <string>
#include <string_view>

#include <userver/http/common_headers.hpp>
#include <userver/server/handlers/exceptions.hpp>
#include <userver/utils/str_icase.hpp>
#include <userver/utils/text_light.hpp>

#include <auth/api/v0/utils/json_error.hpp>
#include <common/strings/trim.hpp>

namespace smirkly::auth::api::v0::handlers {

namespace {

bool IsJson(std::string_view content_type) {
  // RFC 8259 defines no charset parameter. Decode JSON as UTF-8 regardless
  // of any parameters, including a quoted charset.
  const auto type = content_type.substr(0, content_type.find(';'));
  return userver::utils::StrIcaseEqual{}(common::strings::TrimView(type),
                                         "application/json");
}

}  // namespace

AuthJsonHandler::AuthJsonHandler(
    const userver::components::ComponentConfig& config,
    const userver::components::ComponentContext& context,
    utils::AuthErrorContext error_context)
    : HttpHandlerJsonBase(config, context), error_context_(error_context) {}

void AuthJsonHandler::ParseRequestData(const HttpRequest& request,
                                       RequestContext& context) const {
  namespace headers = userver::http::headers;
  namespace server_handlers = userver::server::handlers;
  auto& response = request.GetHttpResponse();
  response.SetHeader(headers::kCacheControl, "no-store");
  response.SetHeader(headers::kPragma, "no-cache");

  if ((RequiresJsonContentType() || !request.RequestBody().empty()) &&
      !IsJson(request.GetHeader(headers::kContentType))) {
    throw server_handlers::CustomHandlerException(
        server_handlers::HandlerErrorCode::kUnsupportedMediaType,
        server_handlers::ServiceErrorCode{"auth.unsupported_media_type"},
        server_handlers::ExternalBody{"expected application/json"});
  }
  try {
    if (RequiresJsonContentType() &&
        !userver::utils::text::IsUtf8(request.RequestBody())) {
      throw server_handlers::RequestParseError(
          server_handlers::InternalMessage{"token body is not UTF-8"});
    }
    HttpHandlerJsonBase::ParseRequestData(request, context);
  } catch (const server_handlers::RequestParseError&) {
    throw server_handlers::RequestParseError(
        server_handlers::ServiceErrorCode{"auth.invalid_json"},
        server_handlers::ExternalBody{"invalid JSON body"});
  }
}

AuthJsonHandler::Value AuthJsonHandler::HandleRequestJsonThrow(
    const HttpRequest& request, const Value& body, RequestContext&) const {
  try {
    return Handle(request, body);
  } catch (const application::errors::AuthError& error) {
    const auto mapped = utils::MapAuthError(error, error_context_);
    auto& response = request.GetHttpResponse();
    response.SetStatus(mapped.status);
    if (!mapped.challenge.empty()) {
      response.SetHeader(userver::http::headers::kWWWAuthenticate,
                         std::string{mapped.challenge});
    }
    return utils::ErrorResponse(mapped.code, mapped.message);
  }
}

AuthJsonHandler::Value AuthJsonHandler::NoContent(const HttpRequest& request) {
  request.GetHttpResponse().SetStatus(
      userver::server::http::HttpStatus::kNoContent);
  return {};
}

}  // namespace smirkly::auth::api::v0::handlers
