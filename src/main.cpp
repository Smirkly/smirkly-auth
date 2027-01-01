#include <userver/clients/dns/component.hpp>
#include <userver/clients/http/component.hpp>
#include <userver/clients/http/middlewares/pipeline_component.hpp>
#include <userver/components/component_list.hpp>
#include <userver/components/minimal_server_component_list.hpp>
#include <userver/congestion_control/component.hpp>
#include <userver/dynamic_config/client/component.hpp>
#include <userver/dynamic_config/updater/component.hpp>
#include <userver/server/handlers/dns_client_control.hpp>
#include <userver/server/handlers/dynamic_debug_log.hpp>
#include <userver/server/handlers/log_level.hpp>
#include <userver/server/handlers/on_log_rotate.hpp>
#include <userver/server/handlers/server_monitor.hpp>
#if SMIRKLY_AUTH_ENABLE_PUBLIC_PING
#include <userver/server/handlers/ping.hpp>
#endif
#if SMIRKLY_AUTH_ENABLE_TEST_CONTROL
#include <userver/server/handlers/tests_control.hpp>
#endif
#include <userver/storages/postgres/component.hpp>
#include <userver/storages/secdist/component.hpp>
#include <userver/storages/secdist/provider_component.hpp>
#include <userver/testsuite/testsuite_support.hpp>
#include <userver/utils/daemon_run.hpp>

#include <auth/api/health/liveness_handler.hpp>
#include <auth/api/health/readiness_handler.hpp>
#include <auth/api/internal/chat_access_handler.hpp>
#include <auth/api/v0/handlers/account_handler.hpp>
#include <auth/api/v0/handlers/change_password_handler.hpp>
#include <auth/api/v0/handlers/devices_handler.hpp>
#include <auth/api/v0/handlers/factors_handler.hpp>
#include <auth/api/v0/handlers/jwks_handler.hpp>
#include <auth/api/v0/handlers/logout_handler.hpp>
#include <auth/api/v0/handlers/me_handler.hpp>
#include <auth/api/v0/handlers/passkeys_handler.hpp>
#include <auth/api/v0/handlers/password_reset_confirm_handler.hpp>
#include <auth/api/v0/handlers/password_reset_request_handler.hpp>
#include <auth/api/v0/handlers/qr_handler.hpp>
#include <auth/api/v0/handlers/resend_email_verification_handler.hpp>
#include <auth/api/v0/handlers/session_revoke_handler.hpp>
#include <auth/api/v0/handlers/sessions_handler.hpp>
#include <auth/api/v0/handlers/sessions_revoke_all_handler.hpp>
#include <auth/api/v0/handlers/sessions_revoke_others_handler.hpp>
#include <auth/api/v0/handlers/sign_up_handler.hpp>
#include <auth/api/v0/handlers/token_handler.hpp>
#include <auth/api/v0/handlers/verify_email_handler.hpp>
#include <auth/components/auth_application_component.hpp>
#include <auth/components/auth_http_component.hpp>
#include <auth/components/auth_infra_component.hpp>
#include <auth/components/auth_security_component.hpp>
#include <auth/components/email_outbox_worker_component.hpp>

int main(int argc, char* argv[]) {
  auto components =
      userver::components::MinimalServerComponentList()
          .Append<userver::components::Postgres>("postgres-auth")
          .Append<userver::clients::dns::Component>()
          .Append<userver::components::HttpClientCore>()
          .Append<userver::clients::http::MiddlewarePipelineComponent>()
          .Append<userver::components::HttpClient>()
          .Append<userver::components::DynamicConfigClient>()
          .Append<userver::components::DynamicConfigClientUpdater>()
#if SMIRKLY_AUTH_ENABLE_PUBLIC_PING
          .Append<userver::server::handlers::Ping>()
#endif
          .Append<userver::server::handlers::ServerMonitor>()
          .Append<userver::server::handlers::LogLevel>()
          .Append<userver::server::handlers::DynamicDebugLog>()
          .Append<userver::server::handlers::DnsClientControl>()
          .Append<userver::server::handlers::OnLogRotate>()
          .Append<userver::components::TestsuiteSupport>()
#if SMIRKLY_AUTH_ENABLE_TEST_CONTROL
          .Append<userver::server::handlers::TestsControl>()
#endif
          .Append<userver::congestion_control::Component>()
          .Append<userver::components::DefaultSecdistProvider>()
          .Append<userver::components::Secdist>()
          .Append<smirkly::auth::components::AuthInfraComponent>()
          .Append<smirkly::auth::components::AuthHttpComponent>()
          .Append<smirkly::auth::components::AuthSecurityComponent>()
          .Append<smirkly::auth::components::EmailOutboxWorkerComponent>()
          .Append<smirkly::auth::components::AuthApplicationComponent>()
          .Append<smirkly::auth::api::health::LivenessHandler>()
          .Append<smirkly::auth::api::health::ReadinessHandler>()
          .Append<smirkly::auth::api::internal::ChatAccessHandler>()
          .Append<smirkly::auth::api::v0::handlers::SignUpHandler>()
          .Append<smirkly::auth::api::v0::handlers::VerifyEmailHandler>()
          .Append<smirkly::auth::api::v0::handlers::
                      ResendEmailVerificationHandler>()
          .Append<
              smirkly::auth::api::v0::handlers::PasswordResetRequestHandler>()
          .Append<
              smirkly::auth::api::v0::handlers::PasswordResetConfirmHandler>()
          .Append<smirkly::auth::api::v0::handlers::TokenHandler>()
          .Append<smirkly::auth::api::v0::handlers::QrHandler>()
          .Append<smirkly::auth::api::v0::handlers::LogoutHandler>()
          .Append<smirkly::auth::api::v0::handlers::ChangePasswordHandler>()
          .Append<smirkly::auth::api::v0::handlers::MeHandler>()
          .Append<smirkly::auth::api::v0::handlers::AccountHandler>()
          .Append<smirkly::auth::api::v0::handlers::RestoreAccountHandler>()
          .Append<smirkly::auth::api::v0::handlers::PasskeyListHandler>()
          .Append<smirkly::auth::api::v0::handlers::PasskeyFinishHandler>()
          .Append<smirkly::auth::api::v0::handlers::PasskeyCancelHandler>()
          .Append<smirkly::auth::api::v0::handlers::PasskeyRemoveHandler>()
          .Append<smirkly::auth::api::v0::handlers::PasskeyOptionsHandler>()
          .Append<smirkly::auth::api::v0::handlers::ActionProofHandler>()
          .Append<smirkly::auth::api::v0::handlers::RecoveryCodesHandler>()
          .Append<smirkly::auth::api::v0::handlers::TotpEnrollHandler>()
          .Append<smirkly::auth::api::v0::handlers::TotpConfirmHandler>()
          .Append<smirkly::auth::api::v0::handlers::TotpDisableHandler>()
          .Append<smirkly::auth::api::v0::handlers::TotpRecoverHandler>()
          .Append<smirkly::auth::api::v0::handlers::RecoveryConfirmHandler>()
          .Append<smirkly::auth::api::v0::handlers::DeviceTrustHandler>()
          .Append<smirkly::auth::api::v0::handlers::DeviceUntrustHandler>()
          .Append<smirkly::auth::api::v0::handlers::DevicesHandler>()
          .Append<smirkly::auth::api::v0::handlers::DeviceRenameHandler>()
          .Append<smirkly::auth::api::v0::handlers::DeviceRevokeHandler>()
          .Append<smirkly::auth::api::v0::handlers::DeviceForgetHandler>()
          .Append<smirkly::auth::api::v0::handlers::SecurityEventsHandler>()
          .Append<smirkly::auth::api::v0::handlers::SessionsHandler>()
          .Append<smirkly::auth::api::v0::handlers::SessionsRevokeAllHandler>()
          .Append<smirkly::auth::api::v0::handlers::SessionRevokeHandler>()
          .Append<
              smirkly::auth::api::v0::handlers::SessionsRevokeOthersHandler>()
          .Append<smirkly::auth::api::v0::handlers::JwksHandler>();

  return userver::utils::DaemonMain(argc, argv, components);
}
