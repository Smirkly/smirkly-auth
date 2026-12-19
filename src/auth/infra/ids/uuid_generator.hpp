#pragma once

#include <auth/application/ports/support/id_generator.hpp>

namespace smirkly::auth::infra::ids {
    class UuidGenerator final : public application::ports::support::IdGenerator {
    public:
        [[nodiscard]] std::string Generate() override;
    };
}
