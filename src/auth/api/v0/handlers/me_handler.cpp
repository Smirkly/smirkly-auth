#include <auth/api/v0/handlers/me_handler.hpp>

#include <userver/components/component_context.hpp>
#include <userver/formats/json/value_builder.hpp>
#include <userver/server/http/http_status.hpp>

#include <auth/api/v0/auth/bearer_token.hpp>
#include <auth/api/v0/mapping/dto_mappers.hpp>
#include <auth/application/services/authentication_service.hpp>
#include <auth/components/auth_application_component.hpp>

namespace smirkly::auth::api::v0::handlers {
MeHandler::MeHandler(const userver::components::ComponentConfig& config,
                     const userver::components::ComponentContext& context)
    : AuthJsonHandler(config, context),
      authentication_service_(
          context.FindComponent<components::AuthApplicationComponent>()
              .GetAuthenticationService()) {}

MeHandler::Value MeHandler::Handle(const HttpRequest& request,
                                   const Value&) const {
  const auto result = authentication_service_.AuthenticateCurrentUser(
      auth::RequireBearerToken(request));
  const auto user_dto = mapping::ToUserDto(result.user);

  userver::formats::json::ValueBuilder response;
  response["user"] = user_dto.ToJson();
  response["session_id"] = result.session_id.Value();

  request.GetHttpResponse().SetStatus(userver::server::http::HttpStatus::kOk);
  return response.ExtractValue();
}
}  // namespace smirkly::auth::api::v0::handlers
