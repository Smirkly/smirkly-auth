#pragma once

#include <string_view>

namespace smirkly::auth::application::contracts {
enum class CredentialUse { kSignIn, kAction };

constexpr std::string_view EventType(CredentialUse use) {
  return use == CredentialUse::kSignIn ? "sign_in" : "action_confirmation";
}
}  // namespace smirkly::auth::application::contracts
