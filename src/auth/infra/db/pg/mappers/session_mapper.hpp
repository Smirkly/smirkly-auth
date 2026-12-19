#pragma once

#include <auth/domain/entities/session.hpp>
#include <auth/infra/db/pg/types/session_pg.hpp>

namespace smirkly::auth::infra::db::pg::mappers {
    domain::entities::Session ToDomain(const types::SessionPg &r);
}
