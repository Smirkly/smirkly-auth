#pragma once

#include <string>

#include <userver/components/component_config.hpp>

#include <auth/infrastructure/messaging/smtp/curl_smtp_client.hpp>
#include <auth/infrastructure/workers/email_outbox_processor.hpp>

namespace smirkly::auth::config {

struct EmailOutboxWorkerConfig final {
  bool enabled{true};
  std::string task_processor_name{"email-outbox-task-processor"};
  infrastructure::workers::EmailOutboxWorkerStaticConfig worker;
  infrastructure::messaging::smtp::SmtpConfig smtp;
  std::string from_email;
  std::string from_name;
};

EmailOutboxWorkerConfig ParseEmailOutboxWorkerConfig(
    const userver::components::ComponentConfig& cfg);

}  // namespace smirkly::auth::config
