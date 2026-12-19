#pragma once

namespace smirkly::auth::application::ports {
    enum class ReadConsistency {
        kEventual,
        kStrong,
    };
}
