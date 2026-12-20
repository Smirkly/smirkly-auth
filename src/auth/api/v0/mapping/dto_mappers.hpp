#pragma once

#include <chrono>

#include <auth/api/v0/dto/sign_in_request.hpp>
#include <auth/api/v0/dto/sign_up_request.hpp>
#include <auth/api/v0/dto/tokens_response.hpp>
#include <auth/api/v0/dto/user_response.hpp>
#include <auth/application/contracts/refresh.hpp>
#include <auth/application/contracts/sign_in.hpp>
#include <auth/application/contracts/sign_up.hpp>

namespace smirkly::auth::api::v0::mapping {
application::contracts::SignUpCommand ToCommand(const dto::SignUpRequest& dto);

application::contracts::SignInCommand ToCommand(const dto::SignInRequest& dto);

dto::TokensResponse ToTokensDto(
    const application::contracts::SignInResult& result,
    std::chrono::seconds expires_in);

dto::TokensResponse ToTokensDto(
    const application::contracts::RefreshResult& result,
    std::chrono::seconds expires_in);

dto::UserResponse ToUserDto(const domain::entities::User& user);
}  // namespace smirkly::auth::api::v0::mapping
