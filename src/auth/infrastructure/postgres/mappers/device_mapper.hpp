#pragma once

#include <auth/domain/entities/device.hpp>
#include <auth/infrastructure/postgres/types/device_pg.hpp>

namespace smirkly::auth::infrastructure::postgres::mappers {
domain::entities::Device ToDomain(const types::DevicePg& r);

domain::entities::DeviceType DeviceTypeFromPg(std::string_view value);
std::string ToPg(domain::entities::DeviceType type);
}  // namespace smirkly::auth::infrastructure::postgres::mappers
