#pragma once

#include <optional>
#include <string>

#include <userver/formats/json/value.hpp>
#include <userver/formats/parse/to.hpp>

namespace smirkly::auth::api::v0::dto {

struct SignUpRequest final {
  std::string username;
  std::string password;
  std::optional<std::string> phone;
  std::optional<std::string> email;
};

SignUpRequest Parse(const userver::formats::json::Value& body,
                    userver::formats::parse::To<SignUpRequest>);

}  // namespace smirkly::auth::api::v0::dto
