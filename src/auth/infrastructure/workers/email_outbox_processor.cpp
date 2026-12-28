#include <algorithm>
#include <cstddef>
#include <exception>
#include <optional>
#include <string>
#include <string_view>

#include <userver/formats/json.hpp>
#include <userver/logging/log.hpp>
#include <userver/utils/fast_scope_guard.hpp>

#include <auth/application/ports/notifications/email_verification_sender.hpp>
#include <auth/application/ports/observability/email_outbox_metrics.hpp>
#include <auth/application/ports/repositories/email_outbox_repository.hpp>
#include <auth/application/ports/uow/db_transaction.hpp>
#include <auth/application/ports/uow/transaction_manager.hpp>
#include <auth/infrastructure/workers/email_outbox_processor.hpp>
#include <auth/infrastructure/workers/email_outbox_retry_policy.hpp>

namespace smirkly::auth::infrastructure::workers {
EmailOutboxProcessor::EmailOutboxProcessor(
    application::ports::TransactionManager& tx_manager,
    application::ports::EmailOutboxRepository& outbox_repo,
    application::ports::EmailVerificationSender& sender,
    userver::engine::TaskProcessor& task_processor,
    EmailOutboxWorkerStaticConfig static_config,
    const EmailOutboxRuntimeConfigProvider& runtime_config_provider,
    application::ports::observability::EmailOutboxMetrics& metrics)
    : tx_manager_(tx_manager),
      outbox_repo_(outbox_repo),
      sender_(sender),
      task_processor_(task_processor),
      static_config_(static_config),
      runtime_config_provider_(runtime_config_provider),
      metrics_(metrics) {}

EmailOutboxProcessor::~EmailOutboxProcessor() { Stop(); }

void EmailOutboxProcessor::Start() {
  if (started_ || !static_config_.enabled) return;

  auto settings = userver::utils::PeriodicTask::Settings{
      std::chrono::duration_cast<std::chrono::milliseconds>(
          static_config_.poll_interval)};
  settings.task_processor = &task_processor_;
  task_.Start("email-outbox-processor", settings, [this] { Tick(); });

  started_ = true;
  LOG_INFO() << "EmailOutboxProcessor started";
}

void EmailOutboxProcessor::Stop() noexcept {
  if (!started_) return;
  try {
    task_.Stop();
  } catch (...) {
  }
  started_ = false;
}

void EmailOutboxProcessor::Tick() {
  const auto cfg = runtime_config_provider_.Get();
  for (std::size_t i = 0; i < cfg.batch_size; ++i) {
    std::optional<application::ports::EmailOutboxEntry> claimed;
    try {
      auto tx = tx_manager_.Begin("email_outbox.claim");
      claimed = outbox_repo_.ClaimNext(
          *tx, {
                   .delivery_enabled = cfg.processing_enabled,
                   .lease = std::max(cfg.stuck_timeout,
                                     static_config_.minimum_lease),
                   .max_attempts = cfg.max_attempts,
                   .max_code_attempts = cfg.max_code_attempts,
                   .max_token_attempts = cfg.max_token_attempts,
               });
      tx->Commit();
    } catch (const std::exception&) {
      metrics_.RecordError(
          application::ports::observability::EmailOutboxErrorStage::kClaim);
      LOG_ERROR() << "EmailOutboxProcessor: claim failed";
      return;
    }
    if (!claimed) return;
    const auto& job = *claimed;
    if (job.discarded) {
      metrics_.RecordDeliveryOutcome(
          application::ports::observability::EmailOutboxDeliveryOutcome::kDead);
      continue;
    }
    const auto processing_started_at = std::chrono::steady_clock::now();
    const userver::utils::FastScopeGuard processing_timer{
        [this, processing_started_at]() noexcept {
          metrics_.ObserveProcessingDuration(std::chrono::steady_clock::now() -
                                             processing_started_at);
        }};

    using Outcome =
        application::ports::observability::EmailOutboxDeliveryOutcome;
    auto outcome = Outcome::kSent;
    std::string_view diagnostic;
    const auto attempt = static_cast<std::size_t>(job.attempts);
    try {
      if (job.template_name == "verification_code") {
        application::ports::VerificationEmail msg;
        try {
          const auto payload =
              USERVER_NAMESPACE::formats::json::FromString(job.payload_json);
          msg.to_email = job.to_email;
          msg.code = payload["code"].As<std::string>();
          msg.locale =
              payload["locale"].As<std::string>("en") == "ru" ? "ru" : "en";
          msg.expires_utc = job.expires_utc;
          msg.correlation_id = job.correlation_id;
        } catch (const std::exception&) {
          throw application::ports::EmailDeliveryError(
              "invalid verification email outbox payload", false);
        }
        sender_.SendVerificationEmail(msg);
      } else if (job.template_name == "password_reset") {
        application::ports::PasswordResetEmail msg;
        try {
          const auto payload =
              USERVER_NAMESPACE::formats::json::FromString(job.payload_json);
          msg.to_email = job.to_email;
          msg.token = payload["token"].As<std::string>();
          msg.locale =
              payload["locale"].As<std::string>("en") == "ru" ? "ru" : "en";
          msg.expires_utc = job.expires_utc;
          msg.correlation_id = job.correlation_id;
        } catch (const std::exception&) {
          throw application::ports::EmailDeliveryError(
              "invalid password reset email outbox payload", false);
        }
        sender_.SendPasswordResetEmail(msg);
      } else {
        throw application::ports::EmailDeliveryError(
            "unknown email outbox template: " + job.template_name, false);
      }

    } catch (const std::exception& e) {
      const auto* error =
          dynamic_cast<const application::ports::EmailDeliveryError*>(&e);
      const bool retryable = !error || error->IsRetryable();
      outcome = ShouldMarkEmailOutboxDead(attempt, cfg.max_attempts, retryable)
                    ? Outcome::kDead
                    : Outcome::kRetryScheduled;
      diagnostic = !retryable                  ? "delivery_permanent"
                   : outcome == Outcome::kDead ? "attempts_exhausted"
                                               : "delivery_temporary";
    }

    // SMTP may already have accepted the message. A failed commit leaves
    // ownership with this lease until recovery, never a second write.
    try {
      auto tx = tx_manager_.Begin("email_outbox.persist");
      const auto now = std::chrono::system_clock::now();
      bool persisted;
      if (outcome == Outcome::kSent) {
        persisted = outbox_repo_.MarkSent(*tx, job.id, job.lease_id, now);
      } else if (outcome == Outcome::kDead) {
        persisted =
            outbox_repo_.MarkDead(*tx, job.id, job.lease_id, now, diagnostic);
      } else {
        const auto next = now + ComputeEmailOutboxRetryDelay(attempt, cfg);
        persisted = outbox_repo_.Reschedule(*tx, job.id, job.lease_id, next,
                                            diagnostic);
      }
      tx->Commit();
      metrics_.RecordDeliveryOutcome(persisted ? outcome : Outcome::kLeaseLost);
    } catch (const std::exception&) {
      metrics_.RecordError(
          application::ports::observability::EmailOutboxErrorStage::kPersist);
      LOG_ERROR() << "EmailOutboxProcessor: result persistence failed job_id="
                  << job.id;
    }
  }
}
}  // namespace smirkly::auth::infrastructure::workers
