#include <auth/api/v0/mapping/dto_mappers.hpp>

namespace smirkly::auth::api::v0::mapping {
services::contracts::SignUpCommand ToCommand(const dto::SignUpRequest& dto) {
  services::contracts::SignUpCommand cmd;
  cmd.username = dto.username;
  cmd.password = dto.password;
  cmd.phone = dto.phone;
  cmd.email = dto.email;
  return cmd;
}

services::contracts::SignInCommand ToCommand(const dto::SignInRequest& dto) {
  services::contracts::SignInCommand cmd;
  cmd.username = dto.username;
  cmd.email = dto.email;
  cmd.phone = dto.phone;
  cmd.password = dto.password;
  return cmd;
}

dto::TokensResponse ToTokensDto(
    const services::contracts::SignInResult& result) {
  dto::TokensResponse dto;
  const auto& tokens = result.tokens;
  dto.access_token = tokens.access_token;
  dto.refresh_token = tokens.refresh_token;
  return dto;
}

dto::UserResponse ToUserDto(const domain::models::User& user) {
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
