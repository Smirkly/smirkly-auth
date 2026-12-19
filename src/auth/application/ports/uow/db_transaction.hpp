#pragma once

namespace smirkly::auth::application::ports {
class DbTransaction {
 public:
  virtual ~DbTransaction() noexcept = default;

  virtual void Commit() = 0;
};
}  // namespace smirkly::auth::application::ports
