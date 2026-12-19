#pragma once

#include <auth/application/ports/repositories/password_reset_repository.hpp>
#include <auth/infrastructure/postgres/types/password_reset_pg.hpp>

namespace smirkly::auth::infrastructure::postgres::mappers {

application::ports::PasswordReset ToDomain(const types::PasswordResetPg& row);

}  // namespace smirkly::auth::infrastructure::postgres::mappers
