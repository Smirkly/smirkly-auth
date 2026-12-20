#include <auth/api/v0/mapping/dto_mappers.hpp>

namespace smirkly::auth::api::v0::mapping {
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
  return cmd;
}

dto::TokensResponse ToTokensDto(
    const application::contracts::SignInResult& result,
    std::chrono::seconds expires_in) {
  return {result.tokens.access_token, expires_in};
}

dto::TokensResponse ToTokensDto(
    const application::contracts::RefreshResult& result,
    std::chrono::seconds expires_in) {
  return {result.access_token, expires_in};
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
