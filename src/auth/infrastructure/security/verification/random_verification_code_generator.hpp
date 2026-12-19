#pragma once

#include <auth/application/policies/verification_code_policy.hpp>
#include <auth/application/ports/support/verification_code_generator.hpp>

namespace smirkly::auth::infrastructure::security {
class RandomVerificationCodeGenerator
    : public application::ports::VerificationCodeGenerator {
 public:
  explicit RandomVerificationCodeGenerator(
      std::size_t length = application::policies::kVerificationCodeLength);

  std::string Generate() override;

 private:
  std::size_t length_;
};
}  // namespace smirkly::auth::infrastructure::security
