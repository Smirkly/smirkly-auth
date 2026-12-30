#pragma once

#include <optional>
#include <string>
#include <string_view>

namespace smirkly::auth::application::ports::security {
class TokenHasher {
 public:
  virtual ~TokenHasher() = default;

  [[nodiscard]] virtual std::string Hash(std::string_view token) const = 0;

  [[nodiscard]] virtual std::optional<std::string> PreviousHash(
      std::string_view) const {
    return std::nullopt;
  }

  [[nodiscard]] virtual bool Verify(std::string_view token,
                                    std::string_view hash) const = 0;
};
}  // namespace smirkly::auth::application::ports::security
