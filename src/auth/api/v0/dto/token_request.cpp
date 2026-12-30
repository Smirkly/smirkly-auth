#include <auth/api/v0/dto/token_request.hpp>

#include <unicode/uchar.h>
#include <unicode/utf8.h>
#include <auth/api/v0/utils/json_request.hpp>

namespace smirkly::auth::api::v0::dto {

bool ValidDeviceLabel(std::string_view value) {
  if (value.size() > 320) return false;
  bool visible = false;
  int count = 0;
  auto size = static_cast<std::int32_t>(value.size());
  for (std::int32_t i = 0; i < size;) {
    UChar32 point;
    U8_NEXT(value.data(), i, size, point);
    if (point < 0 || u_charType(point) == U_CONTROL_CHAR || ++count > 80)
      return false;
    visible |= !u_isUWhiteSpace(point);
  }
  return visible;
}

namespace {
std::optional<application::contracts::Installation> ParseInstallation(
    const userver::formats::json::Value& device) {
  if (!device.IsObject() ||
      device.GetSize() != (device.HasMember("binding") ? 5u : 4u))
    return std::nullopt;
  const auto client = utils::GetString(device, "client_type");
  auto name = utils::GetString(device, "name");
  auto os = utils::GetString(device, "os_version");
  auto app = utils::GetString(device, "app_version");
  if (!name || !os || !app || !ValidDeviceLabel(*name) ||
      !ValidDeviceLabel(*os) || !ValidDeviceLabel(*app))
    return std::nullopt;
  using Type = domain::entities::DeviceType;
  Type type;
  if (client == "desktop")
    type = Type::kDesktop;
  else if (client == "web")
    type = Type::kWeb;
  else if (client == "ios")
    type = Type::kIos;
  else if (client == "android")
    type = Type::kAndroid;
  else
    return std::nullopt;
  auto secret = utils::GetString(device, "binding");
  if (device.HasMember("binding") &&
      (!secret || secret->size() != 43 ||
       secret->find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrs"
                                 "tuvwxyz0123456789-_") != std::string::npos))
    return std::nullopt;
  return application::contracts::Installation{type, std::move(*name),
                                              std::move(*os), std::move(*app),
                                              std::move(secret)};
}
}  // namespace

std::optional<TokenRequest> ParseTokenRequest(
    const userver::formats::json::Value& body) {
  const auto type = utils::GetString(body, "type");
  if (!type) return std::nullopt;

  if (*type == "refresh_token" && body.GetSize() == 1) {
    return RefreshTokenRequest{};
  }
  const auto totp = utils::GetString(body, "totp");
  if (body.HasMember("totp") &&
      (!totp || totp->size() != 6 ||
       totp->find_first_not_of("0123456789") != std::string::npos))
    return std::nullopt;
  const auto fields = body.GetSize() - (totp ? 1u : 0u);
  if (*type == "reauthentication" && fields == 2) {
    if (auto password = utils::GetString(body, "password")) {
      return ReauthenticateRequest{std::move(*password), totp.value_or("")};
    }
  }
  const auto trust = utils::GetString(body, "trust_token");
  if (body.HasMember("trust_token") &&
      (!trust || trust->size() != 43 || totp || !body.HasMember("device")))
    return std::nullopt;
  if (*type == "password" &&
      fields == (body.HasMember("device") ? 4u : 3u) + (trust ? 1u : 0u)) {
    const auto identifiers = static_cast<int>(body.HasMember("username")) +
                             static_cast<int>(body.HasMember("email")) +
                             static_cast<int>(body.HasMember("phone"));
    if (identifiers == 1) {
      auto input = utils::TryParseRequest<SignInRequest>(body);
      if (input && (input->username || input->email || input->phone)) {
        if (body.HasMember("device")) {
          input->device = ParseInstallation(body["device"]);
          if (!input->device) return std::nullopt;
        }
        if (trust && (!input->device || !input->device->binding))
          return std::nullopt;
        input->trust_token = trust;
        input->totp = totp.value_or("");
        return std::move(*input);
      }
    }
  }
  return std::nullopt;
}

}  // namespace smirkly::auth::api::v0::dto
