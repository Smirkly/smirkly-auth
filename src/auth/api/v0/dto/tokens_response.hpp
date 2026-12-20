#pragma once

#include <chrono>
#include <string>

#include <userver/formats/json/value.hpp>
#include <userver/formats/json/value_builder.hpp>

namespace smirkly::auth::api::v0::dto {
struct TokensResponse final {
  std::string access_token;
  std::chrono::seconds expires_in;

  [[nodiscard]] userver::formats::json::Value ToJson() const {
    userver::formats::json::ValueBuilder builder;
    builder["access_token"] = access_token;
    builder["token_type"] = "Bearer";
    builder["expires_in"] = expires_in.count();
    return builder.ExtractValue();
  }
};
}  // namespace smirkly::auth::api::v0::dto
