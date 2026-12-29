#pragma once

#include <optional>
#include <string>
#include <string_view>

#include <auth/application/ports/uow/db_transaction.hpp>
#include <auth/domain/entities/device.hpp>

namespace smirkly::auth::application::ports {
struct NewDeviceData final {
  std::string user_id;
  domain::entities::DeviceType device_type;
  std::optional<std::string> device_name;
  std::optional<std::string> os_version;
  std::optional<std::string> app_version;
  std::optional<std::string> fingerprint;
  std::optional<std::string> binding_hash{};
};

class DeviceRepository {
 public:
  virtual ~DeviceRepository() = default;

  virtual std::optional<std::string> Recognize(DbTransaction& tx,
                                               const NewDeviceData& data) = 0;
  virtual domain::entities::Device Insert(DbTransaction& tx,
                                          const NewDeviceData& data) = 0;

  virtual std::optional<domain::entities::Device> FindById(
      std::string_view device_id) = 0;
};
}  // namespace smirkly::auth::application::ports
