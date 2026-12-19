#include <auth/application/factories/device_factory.hpp>

#include <utility>

namespace smirkly::auth::application::factories {
ports::NewDeviceData DeviceFactory::WebDevice(std::string user_id,
                                              const contracts::RequestMeta&) {
  return ports::NewDeviceData{
      .user_id = std::move(user_id),
      .device_type = domain::entities::DeviceType::kWeb,
      .device_name = std::nullopt,
      .os_version = std::nullopt,
      .app_version = std::nullopt,
      .fingerprint = std::nullopt,
  };
}
}  // namespace smirkly::auth::application::factories
