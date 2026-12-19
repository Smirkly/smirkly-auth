#pragma once

#include <userver/dynamic_config/snapshot.hpp>
#include <userver/formats/json/value.hpp>
#include <userver/formats/parse/to.hpp>

#include <auth/application/policies/auth_runtime_policies.hpp>
#include <auth/infrastructure/workers/email_outbox_runtime_config.hpp>

namespace smirkly::auth::application::policies {

AuthRuntimePolicies Parse(const userver::formats::json::Value& value,
                          userver::formats::parse::To<AuthRuntimePolicies>);

}  // namespace smirkly::auth::application::policies

namespace smirkly::auth::infrastructure::workers {

EmailOutboxRuntimeConfig Parse(
    const userver::formats::json::Value& value,
    userver::formats::parse::To<EmailOutboxRuntimeConfig>);

}  // namespace smirkly::auth::infrastructure::workers

namespace smirkly::auth::config {

using AuthRuntimeConfig = application::policies::AuthRuntimePolicies;
using EmailOutboxRuntimeConfig =
    infrastructure::workers::EmailOutboxRuntimeConfig;

extern const userver::dynamic_config::Key<AuthRuntimeConfig> kAuthRuntimeConfig;

extern const userver::dynamic_config::Key<EmailOutboxRuntimeConfig>
    kEmailOutboxRuntimeConfig;

}  // namespace smirkly::auth::config
