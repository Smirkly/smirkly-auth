#include <auth/application/errors/sign_up_errors.hpp>
#include <auth/application/validation/sign_up_validator.hpp>

#include <userver/utest/utest.hpp>

namespace {
using smirkly::auth::application::contracts::SignUpCommand;
using smirkly::auth::application::errors::SignUpValidation;
using smirkly::auth::application::validation::SignUpValidator;

void ExpectValidationError(const SignUpValidator& validator,
                           const SignUpCommand& cmd) {
  try {
    static_cast<void>(validator.ValidateAndNormalize(cmd));
    FAIL() << "expected SignUpValidation";
  } catch (const SignUpValidation&) {
  }
}

UTEST(SignUpValidator, NormalizesValidInput) {
  SignUpValidator validator;
  SignUpCommand cmd{
      .username = "  Capy_Name  ",
      .password = "StrongerPass123!",
      .phone = "+7 (999) 000-00-00",
      .email = "  CAPY@Example.COM  ",
  };

  const auto input = validator.ValidateAndNormalize(cmd);

  EXPECT_EQ(input.username.Value(), "capy_name");
  ASSERT_TRUE(input.email.has_value());
  EXPECT_EQ(input.email->Value(), "capy@example.com");
  ASSERT_TRUE(input.phone.has_value());
  EXPECT_EQ(input.phone->Value(), "+79990000000");
  EXPECT_EQ(input.password, "StrongerPass123!");
}

UTEST(SignUpValidator, RejectsMissingContact) {
  SignUpValidator validator;
  SignUpCommand cmd{
      .username = "capy",
      .password = "StrongerPass123!",
      .phone = std::nullopt,
      .email = std::nullopt,
  };

  ExpectValidationError(validator, cmd);
}

UTEST(SignUpValidator, RejectsWeakPassword) {
  SignUpValidator validator;
  SignUpCommand cmd{
      .username = "capy",
      .password = "password",
      .phone = std::nullopt,
      .email = "capy@example.com",
  };

  ExpectValidationError(validator, cmd);
}

UTEST(SignUpValidator, RejectsInvalidUsername) {
  SignUpValidator validator;
  SignUpCommand cmd{
      .username = "_bad-name",
      .password = "StrongerPass123!",
      .phone = std::nullopt,
      .email = "capy@example.com",
  };

  ExpectValidationError(validator, cmd);
}

UTEST(SignUpValidator, RejectsInvalidEmail) {
  SignUpValidator validator;
  SignUpCommand cmd{
      .username = "capy",
      .password = "StrongerPass123!",
      .phone = std::nullopt,
      .email = "invalid-email",
  };

  ExpectValidationError(validator, cmd);
}

UTEST(SignUpValidator, RejectsInvalidPhone) {
  SignUpValidator validator;
  SignUpCommand cmd{
      .username = "capy",
      .password = "StrongerPass123!",
      .phone = "79990000000",
      .email = std::nullopt,
  };

  ExpectValidationError(validator, cmd);
}
}  // namespace
