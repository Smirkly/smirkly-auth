#pragma once

#include <auth/domain/types/identifiers.hpp>
#include <auth/application/contracts/auth_context.hpp>
#include <auth/application/ports/repositories/session_repository.hpp>
#include <auth/application/ports/uow/transaction_manager.hpp>

namespace smirkly::auth::application::services {

class SessionService final {
 public:
  SessionService(ports::TransactionManager& transaction_manager,
                 ports::SessionRepository& session_repo);

  contracts::SessionsResult ListSessions(
      const contracts::AuthContext& context) const;

  void RevokeSession(const contracts::AuthContext& context,
                     const domain::SessionId& session_id);

  void RevokeCurrentSession(const contracts::AuthContext& context);

  void RevokeAllSessions(const contracts::AuthContext& context);

 private:
  ports::TransactionManager& transaction_manager_;
  ports::SessionRepository& session_repo_;
};

}  // namespace smirkly::auth::application::services
