#pragma once

#include <string>

#include <userver/utils/strong_typedef.hpp>

namespace smirkly::auth::common::strings {

using SecretString =
    userver::utils::NonLoggable<class SecretStringTag, std::string>;

}  // namespace smirkly::auth::common::strings
