#pragma once

#include <auth/domain/types/identifiers.hpp>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace smirkly::auth::application::ports::security {

struct TotpSeed final {
  std::string secret;
  std::string sealed;
};

class FactorSecurity {
 public:
  virtual ~FactorSecurity() = default;
  virtual TotpSeed Generate(const domain::UserId&) const = 0;
  virtual std::optional<std::int64_t> Match(const domain::UserId&,
                                            const std::string& sealed,
                                            const std::string& code) const = 0;
  // Only for opaque, uniformly random 256-bit secrets.
  virtual std::string Verifier(std::string_view input) const = 0;
};

}  // namespace smirkly::auth::application::ports::security
