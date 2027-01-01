#pragma once

#include <chrono>
#include <cstddef>

#include <userver/utils/periodic_task.hpp>

#include <auth/infrastructure/workers/email_outbox_runtime_config.hpp>
#include <auth/infrastructure/workers/email_outbox_runtime_config_provider.hpp>

namespace userver::engine {
class TaskProcessor;
}

namespace smirkly::auth::application::ports {
class TransactionManager;
class EmailOutboxRepository;
class EmailVerificationSender;
}  // namespace smirkly::auth::application::ports

namespace smirkly::auth::application::ports::observability {
class EmailOutboxMetrics;
}  // namespace smirkly::auth::application::ports::observability

namespace smirkly::auth::infrastructure::workers {
struct EmailOutboxWorkerStaticConfig final {
  bool enabled{true};
  std::chrono::seconds minimum_lease{31};
  std::chrono::milliseconds poll_interval{1000};
};

class EmailOutboxProcessor final {
 public:
  EmailOutboxProcessor(
      application::ports::TransactionManager& tx_manager,
      application::ports::EmailOutboxRepository& outbox_repo,
      application::ports::EmailVerificationSender& sender,
      userver::engine::TaskProcessor& task_processor,
      EmailOutboxWorkerStaticConfig static_config,
      const EmailOutboxRuntimeConfigProvider& runtime_config_provider,
      application::ports::observability::EmailOutboxMetrics& metrics);

  ~EmailOutboxProcessor();

  EmailOutboxProcessor(const EmailOutboxProcessor&) = delete;

  EmailOutboxProcessor& operator=(const EmailOutboxProcessor&) = delete;

  void Start();

  void Stop() noexcept;

 private:
  void Tick();

 private:
  application::ports::TransactionManager& tx_manager_;
  application::ports::EmailOutboxRepository& outbox_repo_;
  application::ports::EmailVerificationSender& sender_;
  userver::engine::TaskProcessor& task_processor_;

  EmailOutboxWorkerStaticConfig static_config_;
  const EmailOutboxRuntimeConfigProvider& runtime_config_provider_;
  application::ports::observability::EmailOutboxMetrics& metrics_;
  userver::utils::PeriodicTask task_;
  bool started_{false};
};
}  // namespace smirkly::auth::infrastructure::workers
