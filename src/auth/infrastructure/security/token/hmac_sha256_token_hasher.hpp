#pragma once

#include <string>

#include <auth/application/ports/security/token_hasher.hpp>
#include <common/strings/secret_string.hpp>

namespace smirkly::auth::infrastructure::security {
class HmacSha256TokenHasher final
    : public application::ports::security::TokenHasher {
 public:
  explicit HmacSha256TokenHasher(std::string pepper);

  [[nodiscard]] std::string Hash(std::string_view token) const override;

  [[nodiscard]] bool Verify(std::string_view token,
                            std::string_view hash) const override;

 private:
  common::strings::SecretString pepper_;
};
}  // namespace smirkly::auth::infrastructure::security
