#pragma once

#include <chrono>
#include <optional>
#include <string>

#include <auth/application/contracts/auth_tokens.hpp>
#include <auth/domain/entities/device.hpp>
#include <auth/domain/entities/user.hpp>
#include <auth/domain/types/identifiers.hpp>

namespace smirkly::auth::application::contracts {
struct Installation final {
  domain::entities::DeviceType type;
  std::string name;
  std::string os_version;
  std::string app_version;
  std::optional<std::string> binding;
};

struct SignInCommand final {
  std::optional<std::string> username;
  std::optional<std::string> email;
  std::optional<std::string> phone;
  std::string password;
  std::optional<Installation> device{};
  std::string totp{};
  std::optional<std::string> trust_token{};
};

struct SignInResult final {
  domain::entities::User user;
  AuthTokens tokens;
  domain::SessionId session_id;
  std::chrono::seconds refresh_token_max_age;
  std::chrono::seconds access_token_ttl;
  std::chrono::system_clock::time_point authenticated_at;
  std::chrono::system_clock::time_point absolute_expires_at;
  std::optional<std::string> device_binding{};
};
}  // namespace smirkly::auth::application::contracts
