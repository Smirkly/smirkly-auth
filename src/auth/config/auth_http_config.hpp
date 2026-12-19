#pragma once

#include <userver/components/component_config.hpp>

#include <auth/infrastructure/http/request_meta_extractor.hpp>

namespace smirkly::auth::config {

infrastructure::http::ClientIpExtractorConfig ParseClientIpExtractorConfig(
    const userver::components::ComponentConfig& cfg);

}  // namespace smirkly::auth::config
