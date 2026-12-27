#include <auth/api/v0/dto/token_request.hpp>

#include <auth/api/v0/utils/json_request.hpp>

namespace smirkly::auth::api::v0::dto {

std::optional<TokenRequest> ParseTokenRequest(
    const userver::formats::json::Value& body) {
  const auto type = utils::GetString(body, "type");
  if (!type) return std::nullopt;

  if (*type == "refresh_token" && body.GetSize() == 1) {
    return RefreshTokenRequest{};
  }
  if (*type == "reauthentication" && body.GetSize() == 2) {
    if (auto password = utils::GetString(body, "password")) {
      return ReauthenticateRequest{std::move(*password)};
    }
  }
  if (*type == "password" && body.GetSize() == 3) {
    const auto identifiers = static_cast<int>(body.HasMember("username")) +
                             static_cast<int>(body.HasMember("email")) +
                             static_cast<int>(body.HasMember("phone"));
    if (identifiers == 1) {
      auto input = utils::TryParseRequest<SignInRequest>(body);
      if (input && (input->username || input->email || input->phone)) {
        return std::move(*input);
      }
    }
  }
  return std::nullopt;
}

}  // namespace smirkly::auth::api::v0::dto
