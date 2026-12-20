#include <stdexcept>
#include <string>

#include <userver/utest/utest.hpp>

#include <auth/application/validation/password_validator.hpp>

namespace {
using smirkly::auth::application::policies::PasswordPolicy;
using smirkly::auth::application::validation::PasswordValidator;

UTEST(PasswordValidator, AcceptsPassphrasesWithoutCompositionRules) {
  const PasswordValidator validator;
  EXPECT_EQ(validator.ValidateAndNormalize("fifteen letters"),
            "fifteen letters");
  EXPECT_EQ(validator.ValidateAndNormalize("  seaside garden  "),
            "  seaside garden  ");
  EXPECT_THROW(validator.ValidateAndNormalize("StrongPass123!"),
               std::invalid_argument);
  EXPECT_THROW(validator.ValidateAndNormalize(""), std::invalid_argument);
}

UTEST(PasswordValidator, CountsUnicodeCodePointsAfterNfc) {
  const PasswordValidator validator;
  EXPECT_THROW(validator.ValidateAndNormalize("awesome river\u0301"),
               std::invalid_argument);
  EXPECT_THROW(validator.ValidateAndNormalize("thirteenwordse\u0301"),
               std::invalid_argument);
  EXPECT_EQ(validator.ValidateAndNormalize("fourteen wordse\u0301"),
            "fourteen wordsé");
  std::string password;
  for (int i = 0; i < 128; ++i) password += "🌙🌊";
  EXPECT_EQ(validator.ValidateAndNormalize(password), password);
  EXPECT_NO_THROW(PasswordValidator::ValidateExisting(password));
  EXPECT_THROW(validator.ValidateAndNormalize(password + "a"),
               std::invalid_argument);
  EXPECT_THROW(PasswordValidator::ValidateExisting(password + "a"),
               std::invalid_argument);
}

UTEST(PasswordValidator, RejectsInvalidUtf8AndControlsWithoutTruncation) {
  const PasswordValidator validator;
  EXPECT_THROW(validator.ValidateAndNormalize("lantern in the sky\n"),
               std::invalid_argument);
  EXPECT_THROW(validator.ValidateAndNormalize("lantern in the sky\xff"),
               std::invalid_argument);
  EXPECT_THROW(
      validator.ValidateAndNormalize(std::string("lantern in the sky") + '\0'),
      std::invalid_argument);
}

UTEST(PasswordValidator, BlocksWholeValuesWithoutRejectingSubstrings) {
  const PasswordValidator validator;
  EXPECT_THROW(validator.ValidateAndNormalize("PasswordPassword"),
               std::invalid_argument);
  EXPECT_THROW(validator.ValidateAndNormalize("SMIRKLYpassword"),
               std::invalid_argument);
  EXPECT_THROW(validator.ValidateAndNormalize(std::string(20, ' ')),
               std::invalid_argument);
  EXPECT_NO_THROW(
      validator.ValidateAndNormalize("PasswordPassword under the moon"));
  EXPECT_TRUE(PasswordValidator::MatchesUsername("Sailor_at_dawn123!",
                                                 "sailor_at_dawn"));
  EXPECT_FALSE(PasswordValidator::MatchesUsername(
      "Sailor_at_dawn from the north", "sailor_at_dawn"));
}

UTEST(PasswordValidator, ExistingPasswordsAreExemptFromNewEnrollmentRules) {
  EXPECT_NO_THROW(PasswordValidator::ValidateExisting("OldPass1!"));
  EXPECT_NO_THROW(PasswordValidator::ValidateExisting("PasswordPassword"));
}

UTEST(PasswordValidator, RespectsConfiguredLengthBounds) {
  const PasswordValidator validator{
      PasswordPolicy{.min_length = 16, .max_length = 18}};
  EXPECT_THROW(validator.ValidateAndNormalize("fifteen letters"),
               std::invalid_argument);
  EXPECT_NO_THROW(validator.ValidateAndNormalize("sixteen letters!"));
  EXPECT_THROW(validator.ValidateAndNormalize("several more letters"),
               std::invalid_argument);
  EXPECT_THROW(
      PasswordValidator(PasswordPolicy{.min_length = 16, .max_length = 8}),
      std::invalid_argument);
}
}  // namespace
