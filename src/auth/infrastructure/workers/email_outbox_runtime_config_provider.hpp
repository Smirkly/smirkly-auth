#pragma once

#include <auth/infrastructure/workers/email_outbox_runtime_config.hpp>

namespace smirkly::auth::infrastructure::workers {

class EmailOutboxRuntimeConfigProvider {
 public:
  virtual ~EmailOutboxRuntimeConfigProvider() = default;

  [[nodiscard]] virtual EmailOutboxRuntimeConfig Get() const = 0;
};

}  // namespace smirkly::auth::infrastructure::workers
