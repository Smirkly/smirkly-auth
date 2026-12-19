#pragma once

#include <auth/infra/db/pg/types/email_verifications_pg.hpp>

#include "auth/application/ports/repositories/email_verification_repository.hpp"

namespace smirkly::auth::infra::db::pg::mappers {
    application::ports::EmailVerification ToDomain(const types::EmailVerificationPg &r);
}
