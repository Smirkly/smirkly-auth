#pragma once

#include <string>

#include <auth/application/contracts/request_meta.hpp>
#include <auth/application/ports/repositories/device_repository.hpp>

namespace smirkly::auth::application::factories {
class DeviceFactory final {
 public:
  [[nodiscard]] static ports::NewDeviceData WebDevice(
      std::string user_id, const contracts::RequestMeta&);
};
}  // namespace smirkly::auth::application::factories
