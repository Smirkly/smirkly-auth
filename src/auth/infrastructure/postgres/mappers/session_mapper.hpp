#pragma once

#include <auth/domain/entities/session.hpp>
#include <auth/infrastructure/postgres/types/session_pg.hpp>

namespace smirkly::auth::infrastructure::postgres::mappers {
    domain::entities::Session ToDomain(const types::SessionPg &r);
}
