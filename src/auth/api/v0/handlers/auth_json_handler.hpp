#pragma once

#include <userver/server/handlers/http_handler_json_base.hpp>

#include <auth/api/v0/utils/auth_error_mapper.hpp>

namespace smirkly::auth::api::v0::handlers {

class AuthJsonHandler : public userver::server::handlers::HttpHandlerJsonBase {
 protected:
  AuthJsonHandler(const userver::components::ComponentConfig& config,
                  const userver::components::ComponentContext& context,
                  utils::AuthErrorContext error_context =
                      utils::AuthErrorContext::kGeneric);

  [[nodiscard]] static Value NoContent(const HttpRequest& request);

 private:
  std::string GetUrlForLogging(const HttpRequest&,
                               RequestContext&) const final {
    return std::string{HandlerName()};
  }

  void ParseRequestData(const HttpRequest& request,
                        RequestContext& context) const final;

  Value HandleRequestJsonThrow(const HttpRequest& request, const Value& body,
                               RequestContext&) const final;

  virtual bool RequiresJsonContentType() const { return false; }

  virtual Value Handle(const HttpRequest& request, const Value& body) const = 0;

  const utils::AuthErrorContext error_context_;
};

}  // namespace smirkly::auth::api::v0::handlers
