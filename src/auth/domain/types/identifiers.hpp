#pragma once

#include <string>
#include <utility>

namespace smirkly::auth::domain {

// Keep the wire representation at the adapters. Distinct tags prevent mixing
// the subject, session and token family in the same operation.
template <typename Tag>
class Id final {
 public:
  explicit Id(std::string value) : value_(std::move(value)) {}

  [[nodiscard]] const std::string& Value() const noexcept { return value_; }

  friend bool operator==(const Id&, const Id&) = default;

 private:
  std::string value_;
};

using UserId = Id<struct UserIdTag>;
using SessionId = Id<struct SessionIdTag>;
using TokenFamilyId = Id<struct TokenFamilyIdTag>;

}  // namespace smirkly::auth::domain
