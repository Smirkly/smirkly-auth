#include <auth/infrastructure/ids/uuid_generator.hpp>

#include <userver/utils/boost_uuid4.hpp>

namespace smirkly::auth::infrastructure::ids {

std::string UuidGenerator::Generate() {
  return USERVER_NAMESPACE::utils::ToString(
      USERVER_NAMESPACE::utils::generators::GenerateBoostUuid());
}

}  // namespace smirkly::auth::infrastructure::ids
