#pragma once

#include <cstddef>
#include <string>

#include <auth/application/ports/security/token_generator.hpp>

namespace smirkly::auth::infrastructure::security {

class RandomTokenGenerator final
    : public application::ports::security::TokenGenerator {
 public:
  explicit RandomTokenGenerator(std::size_t byte_length = 32);

  [[nodiscard]] std::string Generate() override;

 private:
  std::size_t byte_length_;
};

}  // namespace smirkly::auth::infrastructure::security
