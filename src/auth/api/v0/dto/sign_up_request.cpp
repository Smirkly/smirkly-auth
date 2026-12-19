#include <auth/api/v0/dto/sign_up_request.hpp>

#include <userver/formats/json/exception.hpp>

namespace smirkly::auth::api::v0::dto {

SignUpRequest Parse(const userver::formats::json::Value& body,
                    userver::formats::parse::To<SignUpRequest>) {
  SignUpRequest dto;
  dto.username = body["username"].As<std::string>();
  dto.password = body["password"].As<std::string>();

  // Missing contacts are optional, but v0 rejects an explicit null.
  if (body.HasMember("phone")) {
    dto.phone = body["phone"].As<std::string>();
  }
  if (body.HasMember("email")) {
    dto.email = body["email"].As<std::string>();
  }
  if (!dto.phone && !dto.email) {
    throw userver::formats::json::ParseException("email or phone is required");
  }
  return dto;
}

}  // namespace smirkly::auth::api::v0::dto
