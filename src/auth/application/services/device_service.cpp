#include <auth/application/errors/access_token_errors.hpp>
#include <auth/application/policies/session_window.hpp>
#include <auth/application/services/device_service.hpp>
namespace smirkly::auth::application::services {
bool DeviceService::Update(const contracts::AuthContext& context,
                           const std::string& id, ports::DeviceAction action,
                           const std::optional<std::string>& name) {
  auto tx = transactions_.Begin("auth.devices.update");
  const auto session =
      sessions_.LockById(*tx, context.user_id, context.session_id);
  if (!session || session->revoked_at ||
      policies::IsExpired(*session, std::chrono::system_clock::now()))
    throw errors::AuthSessionRevoked("current session is no longer active");
  if (!devices_.Update(*tx, context.user_id.Value(), id, action, name))
    throw errors::DeviceNotFound("device not found");
  tx->Commit();
  return action == ports::DeviceAction::kRevoke && session->device_id == id;
}
}  // namespace smirkly::auth::application::services
