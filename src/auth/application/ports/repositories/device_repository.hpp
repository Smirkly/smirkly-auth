#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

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
  std::optional<std::string> previous_binding_hash{};
};

enum class DeviceAction { kRename, kForgetBinding, kRevoke, kUntrust };
struct SecurityEvent final {
  std::string id;
  std::string type;
  std::chrono::system_clock::time_point occurred_at;
  std::string outcome;
  std::optional<std::string> device_id;
};
struct AccountDevice final {
  struct Session {
    std::string id;
    std::string family;
  };
  std::string id;
  std::optional<std::string> name;
  std::string type;
  std::optional<std::string> os, app;
  std::chrono::system_clock::time_point activity;
  bool bound;
  std::optional<std::chrono::system_clock::time_point> trusted_until{};
  std::vector<Session> sessions{};
};

class DeviceRepository {
 public:
  virtual ~DeviceRepository() = default;
  virtual std::vector<SecurityEvent> Events(const std::string& owner,
                                            std::optional<std::int64_t> before,
                                            std::int32_t limit) = 0;
  virtual bool Update(DbTransaction& tx, const std::string& owner,
                      const std::string& id, DeviceAction action,
                      const std::optional<std::string>& name) = 0;
  virtual std::vector<AccountDevice> List(const std::string& owner) = 0;

  virtual std::optional<std::string> Recognize(DbTransaction& tx,
                                               const NewDeviceData& data) = 0;
  virtual domain::entities::Device Insert(DbTransaction& tx,
                                          const NewDeviceData& data) = 0;

  virtual std::optional<domain::entities::Device> FindById(
      std::string_view device_id) = 0;
};
}  // namespace smirkly::auth::application::ports
