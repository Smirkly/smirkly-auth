#pragma once

#include <auth/domain/entities/user.hpp>
#include <auth/infrastructure/postgres/types/user_pg.hpp>

namespace smirkly::auth::infrastructure::postgres::mappers {
    domain::entities::User ToDomain(const types::UserPg &row);
}
