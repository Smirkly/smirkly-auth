#pragma once

#include <auth/infrastructure/postgres/types/email_verifications_pg.hpp>

#include "auth/application/ports/repositories/email_verification_repository.hpp"

namespace smirkly::auth::infrastructure::postgres::mappers {
application::ports::EmailVerification ToDomain(
    const types::EmailVerificationPg& r);
}
