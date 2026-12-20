#include <auth/application/validation/sign_up_validator.hpp>

#include <stdexcept>
#include <utility>

#include <auth/application/errors/sign_up_errors.hpp>

namespace smirkly::auth::application::validation {
SignUpValidator::SignUpValidator(policies::SignUpPolicy policy)
    : policy_(std::move(policy)), password_validator_(policy_.password) {}

NormalizedSignUpInput SignUpValidator::ValidateAndNormalize(
    const contracts::SignUpCommand& cmd) const {
  if (policy_.require_email && !cmd.email) {
    throw errors::SignUpValidation("email is required");
  }
  if (policy_.require_phone && !cmd.phone) {
    throw errors::SignUpValidation("phone is required");
  }
  if (policy_.require_contact && !cmd.email && !cmd.phone) {
    throw errors::SignUpValidation("email or phone is required");
  }

  try {
    NormalizedSignUpInput input{
        .username = domain::value_objects::Username{cmd.username},
        .password = password_validator_.ValidateAndNormalize(cmd.password),
        .email = std::nullopt,
        .phone = std::nullopt,
    };

    if (PasswordValidator::MatchesUsername(input.password,
                                           input.username.Value())) {
      throw errors::SignUpValidation(
          "password is based on username, choose a unique passphrase");
    }
    if (cmd.email) {
      input.email = domain::value_objects::Email{*cmd.email};
    }
    if (cmd.phone) {
      input.phone = domain::value_objects::Phone{*cmd.phone};
    }

    return input;
  } catch (const std::invalid_argument& e) {
    throw errors::SignUpValidation(e.what());
  }
}
}  // namespace smirkly::auth::application::validation
