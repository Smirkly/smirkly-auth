#pragma once

#include <memory>
#include <optional>
#include <string_view>

#include <auth/application/ports/repositories/device_repository.hpp>

USERVER_NAMESPACE_BEGIN
namespace storages::postgres {
class Cluster;
using ClusterPtr = std::shared_ptr<Cluster>;
}  // namespace storages::postgres

USERVER_NAMESPACE_END

namespace smirkly::auth::infrastructure::postgres {
class PostgresDeviceRepository final
    : public application::ports::DeviceRepository {
 public:
  explicit PostgresDeviceRepository(
      USERVER_NAMESPACE::storages::postgres::ClusterPtr pg_cluster);

  std::optional<std::string> Recognize(
      application::ports::DbTransaction& tx,
      const application::ports::NewDeviceData& data) override;
  domain::entities::Device Insert(
      application::ports::DbTransaction& tx,
      const application::ports::NewDeviceData& data) override;

  std::optional<domain::entities::Device> FindById(
      std::string_view device_id) override;

  std::vector<application::ports::AccountDevice> List(
      const std::string& owner) override;

  bool Update(application::ports::DbTransaction& tx, const std::string& owner,
              const std::string& id, application::ports::DeviceAction action,
              const std::optional<std::string>& name) override;

  std::vector<application::ports::SecurityEvent> Events(
      const std::string& owner, std::optional<std::int64_t> before,
      std::int32_t limit) override;

 private:
  USERVER_NAMESPACE::storages::postgres::ClusterPtr pg_cluster_;
};
}  // namespace smirkly::auth::infrastructure::postgres
