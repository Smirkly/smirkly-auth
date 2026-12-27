#pragma once

#include <memory>
#include <string_view>

#include <auth/application/ports/repositories/user_repository.hpp>

USERVER_NAMESPACE_BEGIN
namespace storages::postgres {
class Cluster;
using ClusterPtr = std::shared_ptr<Cluster>;
}  // namespace storages::postgres

USERVER_NAMESPACE_END

namespace smirkly::auth::infrastructure::postgres {
namespace ports = application::ports;

class PostgresUserRepository : public ports::UserRepository {
 public:
  explicit PostgresUserRepository(
      USERVER_NAMESPACE::storages::postgres::ClusterPtr pg_cluster);

  [[nodiscard]] bool ExistsByUsername(std::string_view username) override;

  [[nodiscard]] bool ExistsByEmail(std::string_view email) override;

  [[nodiscard]] bool ExistsByPhone(std::string_view phone) override;

  [[nodiscard]] std::optional<domain::entities::User> FindById(
      std::string_view id, ports::ReadConsistency consistency) override;

  [[nodiscard]] std::optional<domain::entities::User> LockById(
      ports::DbTransaction& tx, std::string_view id) override;

  [[nodiscard]] std::optional<domain::entities::User> FindByUsername(
      std::string_view username, ports::ReadConsistency consistency) override;

  [[nodiscard]] std::optional<domain::entities::User> FindByEmail(
      std::string_view email, ports::ReadConsistency consistency) override;

  [[nodiscard]] std::optional<domain::entities::User> FindByPhone(
      std::string_view phone, ports::ReadConsistency consistency) override;

  [[nodiscard]] domain::entities::User Insert(
      ports::DbTransaction& tx, const ports::NewUserData& data) override;

  void SetEmailVerified(ports::DbTransaction& tx, std::string_view user_id,
                        bool verified) override;

  void SetPhoneVerified(ports::DbTransaction& tx, std::string_view user_id,
                        bool verified) override;

  void SoftDelete(ports::DbTransaction& tx, std::string_view user_id) override;

  void UpdatePasswordHash(ports::DbTransaction& tx, std::string_view user_id,
                          std::string_view new_password_hash) override;

 private:
  USERVER_NAMESPACE::storages::postgres::ClusterPtr pg_cluster_;
};
}  // namespace smirkly::auth::infrastructure::postgres
