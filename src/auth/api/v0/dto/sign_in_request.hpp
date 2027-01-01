#pragma once

#include <auth/application/contracts/sign_in.hpp>
#include <optional>
#include <string>

#include <userver/formats/json/value.hpp>
#include <userver/formats/parse/common.hpp>
#include <userver/formats/parse/common_containers.hpp>

namespace smirkly::auth::api::v0::dto {
struct SignInRequest final {
  std::optional<std::string> username;
  std::optional<std::string> email;
  std::optional<std::string> phone;
  std::string password;
  std::optional<application::contracts::Installation> device{};
  std::string totp{};
  std::optional<std::string> trust_token{};
};

SignInRequest Parse(const userver::formats::json::Value& value,
                    userver::formats::parse::To<SignInRequest>);
}  // namespace smirkly::auth::api::v0::dto
