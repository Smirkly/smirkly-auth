#include <algorithm>
#include <cstddef>
#include <exception>
#include <optional>
#include <string>
#include <string_view>
#include <variant>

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
namespace {
namespace ports = application::ports;

ports::EmailOutboxClaim ClaimOptions(const EmailOutboxRuntimeConfig& cfg,
                                     std::chrono::seconds minimum_lease) {
  return {.delivery_enabled = cfg.processing_enabled,
          .lease = std::max(cfg.stuck_timeout, minimum_lease),
          .max_attempts = cfg.max_attempts,
          .max_code_attempts = cfg.max_code_attempts,
          .max_token_attempts = cfg.max_token_attempts};
}

using Message = std::variant<ports::VerificationEmail,
                             ports::PasswordResetEmail, ports::SecurityAlert>;

Message ParseMessage(const ports::EmailOutboxEntry& job) {
  try {
    const auto payload = userver::formats::json::FromString(job.payload_json);
    const auto locale =
        payload["locale"].As<std::string>("en") == "ru" ? "ru" : "en";
    if (job.template_name == "security_alert") {
      return ports::SecurityAlert{job.to_email,
                                  payload["event_type"].As<std::string>(),
                                  payload["occurred_utc"].As<std::string>()};
    }
    if (job.template_name == "verification_code") {
      return ports::VerificationEmail{
          job.to_email, payload["code"].As<std::string>(), job.correlation_id,
          locale, job.expires_utc};
    }
    if (job.template_name == "password_reset") {
      return ports::PasswordResetEmail{
          job.to_email, payload["token"].As<std::string>(), job.correlation_id,
          locale, job.expires_utc};
    }
  } catch (const std::exception&) {
    throw ports::EmailDeliveryError("invalid email outbox payload", false);
  }
  throw ports::EmailDeliveryError("unknown email outbox template", false);
}
}  // namespace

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
  const auto batch_size = runtime_config_provider_.Get().batch_size;
  for (std::size_t i = 0; i < batch_size; ++i) {
    auto cfg = runtime_config_provider_.Get();
    if (i >= cfg.batch_size) return;
    std::optional<ports::EmailOutboxEntry> claimed;
    try {
      auto tx = tx_manager_.Begin("email_outbox.claim");
      const auto oldest = i == 0 ? outbox_repo_.OldestReadyAge(*tx)
                                 : std::chrono::seconds::zero();
      claimed = outbox_repo_.ClaimNext(
          *tx, ClaimOptions(cfg, static_config_.minimum_lease));
      tx->Commit();
      if (i == 0) metrics_.RecordPoll(oldest);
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
      const auto message = ParseMessage(job);
      // A claim is only a reservation. Recheck after its commit and release
      // all database locks before handing the message to SMTP.
      try {
        cfg = runtime_config_provider_.Get();
        auto tx = tx_manager_.Begin("email_outbox.begin_delivery");
        const auto decision = outbox_repo_.BeginDelivery(
            *tx, job, ClaimOptions(cfg, static_config_.minimum_lease));
        tx->Commit();
        if (decision == ports::DeliveryDecision::kPaused) return;
        if (decision != ports::DeliveryDecision::kReady) {
          metrics_.RecordDeliveryOutcome(
              decision == ports::DeliveryDecision::kDiscarded
                  ? Outcome::kDead
                  : Outcome::kLeaseLost);
          continue;
        }
      } catch (const std::exception&) {
        metrics_.RecordError(
            ports::observability::EmailOutboxErrorStage::kClaim);
        LOG_ERROR()
            << "EmailOutboxProcessor: delivery eligibility check failed";
        return;
      }
      if (const auto* verification =
              std::get_if<ports::VerificationEmail>(&message)) {
        sender_.SendVerificationEmail(*verification);
      } else if (const auto* alert =
                     std::get_if<ports::SecurityAlert>(&message)) {
        sender_.SendSecurityAlert(*alert);
      } else {
        sender_.SendPasswordResetEmail(
            std::get<ports::PasswordResetEmail>(message));
      }
      metrics_.ObserveAcceptance(std::chrono::system_clock::now() -
                                 job.created_at);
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
      if (persisted) {
        const auto* event = outcome == Outcome::kSent   ? "accepted"
                            : outcome == Outcome::kDead ? "dead"
                                                        : "retry";
        LOG_INFO() << "mail " << event << " job_id=" << job.id;
      }
    } catch (const std::exception&) {
      metrics_.RecordError(
          application::ports::observability::EmailOutboxErrorStage::kPersist);
      LOG_ERROR() << "EmailOutboxProcessor: result persistence failed job_id="
                  << job.id;
    }
  }
}
}  // namespace smirkly::auth::infrastructure::workers
