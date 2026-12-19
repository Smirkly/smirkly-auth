#include <auth/infra/db/pg/transactions/pg_tx_cast.hpp>

#include <stdexcept>

#include <userver/utest/utest.hpp>

namespace smirkly::auth::infra::db::pg {
namespace {

class ForeignTransaction final : public application::ports::DbTransaction {
 public:
  void Commit() override {}
};

UTEST(PgTransaction, RejectsForeignTransaction) {
  ForeignTransaction tx;
  EXPECT_THROW(AsPgTx(tx, "test"), std::logic_error);
}

}  // namespace
}  // namespace smirkly::auth::infra::db::pg
