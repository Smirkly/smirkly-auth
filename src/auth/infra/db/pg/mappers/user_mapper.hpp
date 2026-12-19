#pragma once

#include <auth/domain/entities/user.hpp>
#include <auth/infra/db/pg/types/user_pg.hpp>

namespace smirkly::auth::infra::db::pg::mappers {
    domain::entities::User ToDomain(const types::UserPg &row);
}
