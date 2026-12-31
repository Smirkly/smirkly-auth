#pragma once

#include <auth/application/ports/repositories/account_repository.hpp>
#include <auth/application/services/authentication_service.hpp>
#include <auth/domain/value_objects/phone.hpp>
#include <auth/domain/value_objects/username.hpp>

namespace smirkly::auth::application::services {
class AccountService final {
 public:
  struct Dependencies {
    ports::TransactionManager& transactions;
    ports::AccountRepository& accounts;
    AuthenticationService& authentication;
  };

  explicit AccountService(Dependencies deps) : deps_(deps) {}
  void Rename(const contracts::AuthContext&,
              const domain::value_objects::Username&, const std::string& proof);

  void ChangePhone(const contracts::AuthContext&,
                   const domain::value_objects::Phone&, bool remove,
                   const std::string& proof);

 private:
  Dependencies deps_;
};
}  // namespace smirkly::auth::application::services
