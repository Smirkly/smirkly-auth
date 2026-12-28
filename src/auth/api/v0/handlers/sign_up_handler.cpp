#include <auth/api/v0/handlers/sign_up_handler.hpp>

#include <userver/components/component_context.hpp>
#include <userver/formats/json/value_builder.hpp>
#include <userver/server/http/http_status.hpp>

#include <auth/api/v0/dto/sign_up_request.hpp>
#include <auth/api/v0/mapping/dto_mappers.hpp>
#include <auth/api/v0/utils/json_error.hpp>
#include <auth/api/v0/utils/json_request.hpp>
#include <auth/application/services/identity_service.hpp>
#include <auth/components/auth_application_component.hpp>
#include <auth/components/auth_http_component.hpp>
#include <auth/infrastructure/http/request_meta_extractor.hpp>

namespace smirkly::auth::api::v0::handlers {
SignUpHandler::SignUpHandler(
    const userver::components::ComponentConfig& config,
    const userver::components::ComponentContext& context)
    : AuthJsonHandler(config, context),
      identity_service_(
          context.FindComponent<components::AuthApplicationComponent>()
              .GetIdentityService()),
      request_meta_extractor_(
          context.FindComponent<smirkly::auth::components::AuthHttpComponent>()
              .GetRequestMetaExtractor()) {}

SignUpHandler::Value SignUpHandler::Handle(const HttpRequest& request,
                                           const Value& body) const {
  const auto input = utils::TryParseRequest<dto::SignUpRequest>(body);
  if (!input || body.GetSize() != (input->phone ? 4u : 3u)) {
    return utils::BadRequestResponse(request, "sign_up.validation_failed",
                                     "invalid request body");
  }

  const auto cmd = mapping::ToCommand(*input);
  const auto meta = request_meta_extractor_.Extract(request);

  const auto result = identity_service_.SignUp(cmd, meta);

  userver::formats::json::ValueBuilder builder;
  builder["user"] = mapping::ToUserDto(result.user).ToJson();

  request.GetHttpResponse().SetStatus(
      userver::server::http::HttpStatus::kCreated);
  return builder.ExtractValue();
}
}  // namespace smirkly::auth::api::v0::handlers
