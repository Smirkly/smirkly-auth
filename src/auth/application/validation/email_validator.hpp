#pragma once

#include <stdexcept>
#include <string>
#include <string_view>

#include <auth/domain/value_objects/email.hpp>

namespace smirkly::auth::application::validation {

template <typename ValidationError>
[[nodiscard]] std::string ValidateEmail(std::string_view raw) {
  try {
    return domain::value_objects::Email{raw}.Value();
  } catch (const std::invalid_argument&) {
    throw ValidationError("invalid email format");
  }
}

}  // namespace smirkly::auth::application::validation
