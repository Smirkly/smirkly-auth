#pragma once

#include <string>
#include <string_view>

namespace smirkly::auth::application::ports::security {

class FactorSecurity {
 public:
  virtual ~FactorSecurity() = default;
  // Only for opaque, uniformly random 256-bit secrets.
  virtual std::string Verifier(std::string_view input) const = 0;
};

}  // namespace smirkly::auth::application::ports::security
