#include <auth/application/services/account_service.hpp>

namespace smirkly::auth::application::services {
void AccountService::Rename(const contracts::AuthContext& ctx,
                            const domain::value_objects::Username& name,
                            const std::string& proof) {
  auto tx = deps_.transactions.Begin("auth.account.rename");
  deps_.authentication.ConsumeActionProof(*tx, ctx, "username_change",
                                          name.Value(), proof);
  deps_.accounts.Rename(*tx, ctx.user_id, name.Value());
  tx->Commit();
}

void AccountService::ChangePhone(const contracts::AuthContext& ctx,
                                 const domain::value_objects::Phone& number,
                                 bool remove, const std::string& proof) {
  auto tx = deps_.transactions.Begin("auth.account.phone");
  deps_.authentication.ConsumeActionProof(
      *tx, ctx, remove ? "phone_remove" : "phone_change", number.Value(),
      proof);
  deps_.accounts.ChangePhone(*tx, ctx.user_id, number.Value(), remove);
  tx->Commit();
}
}  // namespace smirkly::auth::application::services
