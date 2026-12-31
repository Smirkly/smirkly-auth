#pragma once

#include <auth/application/ports/security/token_hasher.hpp>

namespace smirkly::auth::application::ports::security {
struct RequestBucket final {
  std::string current;
  std::optional<std::string> next;

  static RequestBucket ForAddress(const TokenHasher& hasher,
                                  const std::string& input) {
    auto active = hasher.Hash(input);
    if (auto old = hasher.PreviousHash(input))
      return {std::move(*old), std::move(active)};
    return {std::move(active), std::nullopt};
  }
};
}  // namespace smirkly::auth::application::ports::security
