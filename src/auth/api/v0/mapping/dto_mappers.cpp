#include <auth/api/v0/mapping/dto_mappers.hpp>

#include <chrono>

#include <userver/formats/json/value_builder.hpp>

#include <auth/api/v0/dto/tokens_response.hpp>

namespace smirkly::auth::api::v0::mapping {
namespace {
namespace json = userver::formats::json;

void WriteSession(json::ValueBuilder& response, const auto& result,
                  const std::string& access_token) {
  using namespace std::chrono;
  response["session_id"] = result.session_id.Value();
  response["authenticated_at"] =
      floor<seconds>(result.authenticated_at.time_since_epoch()).count();
  response["absolute_expires_at"] =
      floor<seconds>(result.absolute_expires_at.time_since_epoch()).count();
  response["tokens"] =
      dto::TokensResponse{access_token, result.access_token_ttl}.ToJson();
}
}  // namespace

application::contracts::SignUpCommand ToCommand(const dto::SignUpRequest& dto) {
  application::contracts::SignUpCommand cmd;
  cmd.username = dto.username;
  cmd.password = dto.password;
  cmd.phone = dto.phone;
  cmd.email = dto.email;
  return cmd;
}

application::contracts::SignInCommand ToCommand(const dto::SignInRequest& dto) {
  application::contracts::SignInCommand cmd;
  cmd.username = dto.username;
  cmd.email = dto.email;
  cmd.phone = dto.phone;
  cmd.password = dto.password;
  cmd.device = dto.device;
  cmd.totp = dto.totp;
  cmd.trust_token = dto.trust_token;
  return cmd;
}

json::Value ToSessionJson(const application::contracts::SignInResult& result) {
  json::ValueBuilder response;
  WriteSession(response, result, result.tokens.access_token);
  if (result.device_binding)
    response["device_binding"] = *result.device_binding;
  response["user"]["id"] = result.user.id;
  response["user"]["username"] = result.user.username;

  if (result.user.email) {
    response["user"]["email"] = *result.user.email;
  } else {
    response["user"]["email"] = nullptr;
  }

  if (result.user.phone) {
    response["user"]["phone"] = *result.user.phone;
  } else {
    response["user"]["phone"] = nullptr;
  }

  response["user"]["is_email_verified"] = result.user.is_email_verified;
  response["user"]["is_phone_verified"] = result.user.is_phone_verified;

  return response.ExtractValue();
}

json::Value ToSessionJson(const application::contracts::RefreshResult& result) {
  json::ValueBuilder response;
  WriteSession(response, result, result.access_token);
  return response.ExtractValue();
}

dto::UserResponse ToUserDto(const domain::entities::User& user) {
  dto::UserResponse dto;
  dto.id = user.id;
  dto.username = user.username;
  dto.phone = user.phone;
  dto.email = user.email;
  dto.is_email_verified = user.is_email_verified;
  dto.is_phone_verified = user.is_phone_verified;

  return dto;
}
}  // namespace smirkly::auth::api::v0::mapping
