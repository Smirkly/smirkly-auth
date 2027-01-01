#pragma once

#include <userver/utils/statistics/metrics_storage_fwd.hpp>

#include <auth/application/ports/observability/email_outbox_metrics.hpp>

namespace smirkly::auth::infrastructure::observability {

class UserverEmailOutboxMetrics final
    : public application::ports::observability::EmailOutboxMetrics {
 public:
  explicit UserverEmailOutboxMetrics(
      userver::utils::statistics::MetricsStoragePtr metrics);

  void RecordDeliveryOutcome(
      application::ports::observability::EmailOutboxDeliveryOutcome
          outcome) noexcept override;

  void RecordError(application::ports::observability::EmailOutboxErrorStage
                       stage) noexcept override;

  void RecordPoll(std::chrono::seconds oldest_ready) noexcept override;
  void ObserveAcceptance(
      std::chrono::duration<double> elapsed) noexcept override;

  void ObserveProcessingDuration(
      std::chrono::duration<double> duration) noexcept override;

 private:
  userver::utils::statistics::MetricsStoragePtr metrics_;
};

}  // namespace smirkly::auth::infrastructure::observability
