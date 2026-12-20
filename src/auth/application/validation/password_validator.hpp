#pragma once

#include <string>
#include <string_view>

#include <auth/application/policies/password_policy.hpp>
#include <auth/application/ports/security/password_hasher.hpp>

namespace smirkly::auth::application::validation {

class PasswordValidator final {
 public:
  explicit PasswordValidator(policies::PasswordPolicy policy = {});

  std::string ValidateAndNormalize(std::string_view password) const;
  static bool MatchesUsername(std::string_view password,
                              std::string_view username);

  // Existing credentials only need input bounds. Never apply enrollment rules.
  static void ValidateExisting(std::string_view password);

 private:
  policies::PasswordPolicy policy_;
};

bool VerifyExistingPassword(const ports::PasswordHasher& hasher,
                            std::string_view password, std::string_view hash);

}  // namespace smirkly::auth::application::validation
