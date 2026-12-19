#pragma once

#include <auth/domain/entities/device.hpp>
#include <auth/infra/db/pg/types/device_pg.hpp>

namespace smirkly::auth::infra::db::pg::mappers {
    domain::entities::Device ToDomain(const types::DevicePg &r);

    std::string ToPg(domain::entities::DeviceType type);
}
