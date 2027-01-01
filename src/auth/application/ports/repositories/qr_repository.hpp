#pragma once
#include <auth/application/ports/security/request_bucket.hpp>
#include <stdexcept>
#include <string_view>
#include <utility>

#include <auth/application/contracts/auth_context.hpp>
#include <auth/application/contracts/sign_in.hpp>
#include <auth/application/ports/uow/db_transaction.hpp>

namespace smirkly::auth::application::ports {

using QrId = domain::Id<struct QrIdTag>;

enum class QrState {
  kWaiting,
  kScanned,
  kApproved,
  kCancelled,
  kRejected,
  kCollected,
  kExpired
};

inline constexpr std::pair<QrState, std::string_view> kQrStates[] = {
    {QrState::kWaiting, "waiting"},   {QrState::kScanned, "scanned"},
    {QrState::kApproved, "approved"}, {QrState::kCancelled, "cancelled"},
    {QrState::kRejected, "rejected"}, {QrState::kCollected, "collected"},
    {QrState::kExpired, "expired"}};

inline std::string_view QrStateName(QrState state) {
  for (const auto& [value, name] : kQrStates)
    if (value == state) return name;
  throw std::logic_error("unknown QR state");
}

inline QrState ParseQrState(std::string_view name) {
  for (const auto& [value, label] : kQrStates)
    if (label == name) return value;
  throw std::logic_error("unknown QR state");
}

constexpr bool Pending(QrState state) {
  return state == QrState::kWaiting || state == QrState::kScanned ||
         state == QrState::kApproved;
}

struct QrAccess final {
  std::optional<std::string> secret_verifier{};
  std::optional<std::string> scan_verifier{};
  std::optional<contracts::AuthContext> approver{};
};

struct QrRequest final {
  QrState state;
  std::string match;
  contracts::Installation device;
  std::optional<contracts::AuthContext> approver;
};

class QrRepository {
 public:
  virtual ~QrRepository() = default;
  virtual bool Create(DbTransaction&, const QrId&,
                      const std::string& scan_verifier,
                      const std::string& secret_verifier,
                      const std::string& match,
                      const ports::security::RequestBucket& bucket,
                      const contracts::Installation&) = 0;
  virtual std::optional<QrRequest> Lock(DbTransaction&, const QrId&,
                                        const QrAccess&) = 0;
  // Only for the row locked in this transaction. Recheck the deadline after
  // waiting on the approver lock, before granting a state change.
  virtual bool Transition(DbTransaction&, const QrId&, QrState state,
                          const std::optional<contracts::AuthContext>&) = 0;
};
}  // namespace smirkly::auth::application::ports
