#pragma once

#include <optional>
#include <string>
#include <string_view>

#include <userver/formats/json/exception.hpp>
#include <userver/formats/json/value.hpp>

namespace smirkly::auth::api::v0::utils {

template <typename Request>
[[nodiscard]] std::optional<Request> TryParseRequest(
    const userver::formats::json::Value& body) {
  try {
    return body.As<Request>();
  } catch (const userver::formats::json::Exception&) {
    return std::nullopt;
  }
}

[[nodiscard]] inline std::optional<std::string> GetString(
    const userver::formats::json::Value& body, std::string_view member) {
  if (!body.IsObject() || !body.HasMember(member)) {
    return std::nullopt;
  }

  try {
    return body[member].As<std::string>();
  } catch (const userver::formats::json::Exception&) {
    return std::nullopt;
  }
}

[[nodiscard]] inline bool IsValidEmailShape(std::string_view email) {
  return !email.empty() && email.size() <= 320 &&
         email.find('@') != std::string_view::npos;
}

}  // namespace smirkly::auth::api::v0::utils
