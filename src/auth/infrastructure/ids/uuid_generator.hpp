#pragma once

#include <auth/application/ports/support/id_generator.hpp>

namespace smirkly::auth::infrastructure::ids {
class UuidGenerator final : public application::ports::support::IdGenerator {
 public:
  [[nodiscard]] std::string Generate() override;
};
}  // namespace smirkly::auth::infrastructure::ids
