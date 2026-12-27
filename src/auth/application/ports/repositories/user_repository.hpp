#pragma once

#include <optional>
#include <string>
#include <string_view>

#include <auth/application/ports/repositories/read_consistency.hpp>
#include <auth/application/ports/uow/db_transaction.hpp>
#include <auth/domain/entities/user.hpp>

namespace smirkly::auth::application::ports {
struct NewUserData {
  std::string username;
  std::string password_hash;
  std::optional<std::string> email;
  std::optional<std::string> phone;
};

class UserRepository {
 public:
  virtual ~UserRepository() = default;

  [[nodiscard]] virtual bool ExistsByUsername(std::string_view username) = 0;

  [[nodiscard]] virtual bool ExistsByEmail(std::string_view email) = 0;

  [[nodiscard]] virtual bool ExistsByPhone(std::string_view phone) = 0;

  [[nodiscard]] virtual std::optional<domain::entities::User> FindById(
      std::string_view id,
      ReadConsistency consistency = ReadConsistency::kEventual) = 0;

  [[nodiscard]] virtual std::optional<domain::entities::User> LockById(
      DbTransaction& tx, std::string_view id) = 0;

  [[nodiscard]] virtual std::optional<domain::entities::User> FindByUsername(
      std::string_view username,
      ReadConsistency consistency = ReadConsistency::kEventual) = 0;

  [[nodiscard]] virtual std::optional<domain::entities::User> FindByEmail(
      std::string_view email,
      ReadConsistency consistency = ReadConsistency::kEventual) = 0;

  [[nodiscard]] virtual std::optional<domain::entities::User> FindByPhone(
      std::string_view phone,
      ReadConsistency consistency = ReadConsistency::kEventual) = 0;

  [[nodiscard]] virtual domain::entities::User Insert(
      DbTransaction& tx, const NewUserData& data) = 0;

  virtual void SetEmailVerified(DbTransaction& tx, std::string_view user_id,
                                bool verified) = 0;

  virtual void SetPhoneVerified(DbTransaction& tx, std::string_view user_id,
                                bool verified) = 0;

  virtual void SoftDelete(DbTransaction& tx, std::string_view user_id) = 0;

  virtual void UpdatePasswordHash(DbTransaction& tx, std::string_view user_id,
                                  std::string_view new_password_hash) = 0;
};
}  // namespace smirkly::auth::application::ports
