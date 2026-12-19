#pragma once

#include <string>

namespace smirkly::auth::application::ports {
class VerificationCodeGenerator {
 public:
  virtual ~VerificationCodeGenerator() = default;

  virtual std::string Generate() = 0;
};
}  // namespace smirkly::auth::application::ports
