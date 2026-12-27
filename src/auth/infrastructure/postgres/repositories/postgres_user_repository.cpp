#include <auth/infrastructure/postgres/repositories/postgres_user_repository.hpp>

#include <utility>

#include <userver/storages/postgres/cluster.hpp>
#include <userver/storages/postgres/io/row_types.hpp>

#include <auth/application/errors/sign_up_errors.hpp>
#include <auth/infrastructure/postgres/mappers/user_mapper.hpp>
#include <auth/infrastructure/postgres/transactions/pg_tx_cast.hpp>
#include <auth/infrastructure/postgres/types/user_pg.hpp>
#include <smirkly::auth/sql_queries.hpp>

namespace smirkly::auth::infrastructure::postgres {
namespace pgsql = USERVER_NAMESPACE::storages::postgres;
namespace ports = application::ports;

namespace {
pgsql::ClusterHostType ToPgHost(ports::ReadConsistency consistency) {
  return consistency == ports::ReadConsistency::kStrong
             ? pgsql::ClusterHostType::kMaster
             : pgsql::ClusterHostType::kSlave;
}
}  // namespace

PostgresUserRepository::PostgresUserRepository(
    USERVER_NAMESPACE::storages::postgres::ClusterPtr pg_cluster)
    : pg_cluster_(std::move(pg_cluster)) {}

bool PostgresUserRepository::ExistsByUsername(std::string_view username) {
  const auto res = pg_cluster_->Execute(
      USERVER_NAMESPACE::storages::postgres::ClusterHostType::kSlave,
      sql::kUsersExistsByUsername, username);
  return res.AsSingleRow<bool>();
}

bool PostgresUserRepository::ExistsByEmail(std::string_view email) {
  const auto res = pg_cluster_->Execute(
      USERVER_NAMESPACE::storages::postgres::ClusterHostType::kSlave,
      sql::kUsersExistsByEmail, email);
  return res.AsSingleRow<bool>();
}

bool PostgresUserRepository::ExistsByPhone(std::string_view phone) {
  const auto res = pg_cluster_->Execute(
      USERVER_NAMESPACE::storages::postgres::ClusterHostType::kSlave,
      sql::kUsersExistsByPhone, phone);
  return res.AsSingleRow<bool>();
}

std::optional<domain::entities::User> PostgresUserRepository::FindById(
    std::string_view id, ports::ReadConsistency consistency) {
  const auto res =
      pg_cluster_->Execute(ToPgHost(consistency), sql::kUsersSelectById, id);

  if (res.IsEmpty()) {
    return std::nullopt;
  }

  const auto row = res.AsSingleRow<types::UserPg>(pgsql::kRowTag);
  return mappers::ToDomain(row);
}

std::optional<domain::entities::User> PostgresUserRepository::LockById(
    ports::DbTransaction& tx, std::string_view id) {
  auto& native = AsPgTx(tx, "PostgresUserRepository::LockById").Native();
  const auto res = native.Execute(sql::kUsersSelectByIdForUpdate, id);
  if (res.IsEmpty()) return std::nullopt;
  return mappers::ToDomain(res.AsSingleRow<types::UserPg>(pgsql::kRowTag));
}

std::optional<domain::entities::User> PostgresUserRepository::FindByUsername(
    std::string_view username, ports::ReadConsistency consistency) {
  const auto res = pg_cluster_->Execute(ToPgHost(consistency),
                                        sql::kUsersSelectByUsername, username);

  if (res.IsEmpty()) {
    return std::nullopt;
  }

  const auto row = res.AsSingleRow<types::UserPg>(pgsql::kRowTag);
  return mappers::ToDomain(row);
}

std::optional<domain::entities::User> PostgresUserRepository::FindByEmail(
    std::string_view email, ports::ReadConsistency consistency) {
  const auto res = pg_cluster_->Execute(ToPgHost(consistency),
                                        sql::kUsersSelectByEmail, email);

  if (res.IsEmpty()) {
    return std::nullopt;
  }

  const auto row = res.AsSingleRow<types::UserPg>(pgsql::kRowTag);
  return mappers::ToDomain(row);
}

std::optional<domain::entities::User> PostgresUserRepository::FindByPhone(
    std::string_view phone, ports::ReadConsistency consistency) {
  const auto res = pg_cluster_->Execute(ToPgHost(consistency),
                                        sql::kUsersSelectByPhone, phone);

  if (res.IsEmpty()) {
    return std::nullopt;
  }

  const auto row = res.AsSingleRow<types::UserPg>(pgsql::kRowTag);
  return mappers::ToDomain(row);
}

domain::entities::User PostgresUserRepository::Insert(
    ports::DbTransaction& tx, const ports::NewUserData& data) {
  try {
    auto& pg_tx = AsPgTx(tx, "PostgresUserRepository::Insert");

    const auto res =
        pg_tx.Native().Execute(sql::kUsersInsert, data.username, data.email,
                               data.phone, data.password_hash);

    const auto row = res.AsSingleRow<types::UserPg>(pgsql::kRowTag);
    return mappers::ToDomain(row);
  } catch (const USERVER_NAMESPACE::storages::postgres::UniqueViolation& e) {
    const auto constraint = e.GetConstraint();
    if (constraint == "users_username_uniq")
      throw application::errors::UsernameTaken("username taken");
    if (constraint == "users_email_uniq")
      throw application::errors::EmailTaken("email taken");
    if (constraint == "users_phone_uniq")
      throw application::errors::PhoneTaken("phone taken");
    throw;
  }
}

void PostgresUserRepository::SetEmailVerified(ports::DbTransaction& tx,
                                              std::string_view user_id,
                                              bool verified) {
  auto& pg_tx = AsPgTx(tx, "PostgresUserRepository::SetEmailVerified");

  pg_tx.Native().Execute(sql::kUsersSetEmailVerified, user_id, verified);
}

void PostgresUserRepository::SetPhoneVerified(ports::DbTransaction& tx,
                                              std::string_view user_id,
                                              bool verified) {
  auto& pg_tx = AsPgTx(tx, "PostgresUserRepository::SetPhoneVerified");

  pg_tx.Native().Execute(sql::kUsersSetPhoneVerified, user_id, verified);
}

void PostgresUserRepository::SoftDelete(ports::DbTransaction& tx,
                                        std::string_view user_id) {
  auto& pg_tx = AsPgTx(tx, "PostgresUserRepository::SoftDelete");

  pg_tx.Native().Execute(sql::kUsersSoftDelete, user_id);
}

void PostgresUserRepository::UpdatePasswordHash(
    ports::DbTransaction& tx, std::string_view user_id,
    std::string_view new_password_hash) {
  auto& pg_tx = AsPgTx(tx, "PostgresUserRepository::UpdatePasswordHash");

  pg_tx.Native().Execute(sql::kUsersUpdatePasswordHash, user_id,
                         new_password_hash);
}
}  // namespace smirkly::auth::infrastructure::postgres
