#pragma once

#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <userver/utils/boost_uuid4.hpp>

#include <userver/formats/json/exception.hpp>
#include <userver/formats/json/value.hpp>

namespace smirkly::auth::api::v0::utils {

[[nodiscard]] inline bool CanonicalUuid(const std::string& id) {
  try {
    return id.size() == 36 &&
           userver::utils::ToString(userver::utils::BoostUuidFromString(id)) ==
               id;
  } catch (const std::runtime_error&) {
    return false;
  }
}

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

}  // namespace smirkly::auth::api::v0::utils
