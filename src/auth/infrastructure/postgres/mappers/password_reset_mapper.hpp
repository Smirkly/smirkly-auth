#pragma once

#include <auth/infrastructure/postgres/types/password_reset_pg.hpp>
#include <auth/application/ports/repositories/password_reset_repository.hpp>

namespace smirkly::auth::infrastructure::postgres::mappers {

application::ports::PasswordReset ToDomain(const types::PasswordResetPg& row);

}  // namespace smirkly::auth::infrastructure::postgres::mappers
