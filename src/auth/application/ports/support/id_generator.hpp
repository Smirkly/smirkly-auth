#pragma once

#include <string>

namespace smirkly::auth::application::ports::support {
class IdGenerator {
 public:
  virtual ~IdGenerator() = default;

  [[nodiscard]] virtual std::string Generate() = 0;
};
}  // namespace smirkly::auth::application::ports::support
