#include <auth/api/v0/handlers/me_handler.hpp>

#include <userver/components/component_context.hpp>
#include <userver/formats/json/value_builder.hpp>
#include <userver/server/http/http_status.hpp>

#include <auth/api/v0/auth/bearer_token.hpp>
#include <auth/components/auth_application_component.hpp>
#include <auth/infra/mapping/dto_mappers.hpp>
#include <auth/services/usecases/identity_service.hpp>

namespace smirkly::auth::api::v0::handlers {
MeHandler::MeHandler(const userver::components::ComponentConfig& config,
                     const userver::components::ComponentContext& context)
    : HttpHandlerJsonBase(config, context),
      authentication_service_(
          context.FindComponent<components::AuthApplicationComponent>()
              .GetAuthenticationService()),
      identity_service_(
          context.FindComponent<components::AuthApplicationComponent>()
              .GetIdentityService()) {}

MeHandler::Value MeHandler::HandleRequestJsonThrow(const HttpRequest& request,
                                                   const Value&,
                                                   RequestContext&) const {
  return auth::WithAccessContext(
      request, authentication_service_, [&](const auto& context) -> Value {
        const auto result = identity_service_.GetCurrentUser(context);
        const auto user_dto = infra::mapping::ToUserDto(result.user);

        userver::formats::json::ValueBuilder response;
        response["user"] = user_dto.ToJson();
        response["session_id"] = result.session_id.Value();

        request.GetHttpResponse().SetStatus(
            userver::server::http::HttpStatus::kOk);
        return response.ExtractValue();
      });
}
}  // namespace smirkly::auth::api::v0::handlers
