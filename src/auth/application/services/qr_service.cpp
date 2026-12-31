#include <auth/application/errors/access_token_errors.hpp>
#include <auth/application/errors/sign_in_errors.hpp>
#include <auth/application/services/authentication_service.hpp>
#include <auth/application/services/qr_service.hpp>

namespace smirkly::auth::application::services {
QrService::Created QrService::Create(const contracts::Installation& device,
                                     const contracts::RequestMeta& meta) {
  auto& deps = auth_.deps_;
  auto& tokens = deps.refresh_tokens;
  const auto& security = deps.factor_security;
  Created created{ports::QrId{deps.ids.Generate()}, tokens.Generate(),
                  tokens.Generate(),
                  security.Verifier(tokens.Generate()).substr(0, 8)};
  auto tx = deps.transactions.Begin("auth.qr.create");
  if (!requests_.Create(
          *tx, created.id, security.Verifier("scan:" + created.scan),
          security.Verifier("collect:" + created.secret), created.match,
          deps.binding_hasher.Hash("qr-ip:" + meta.ip.value_or("")), device))
    throw errors::TooManySignInAttempts("too many QR requests");
  tx->Commit();
  return created;
}

std::string QrService::Status(const ports::QrId& id,
                              const std::string& secret) {
  auto& deps = auth_.deps_;
  auto tx = deps.transactions.Begin("auth.qr.status");
  auto qr = requests_.Lock(
      *tx, id,
      {.secret_verifier = deps.factor_security.Verifier("collect:" + secret)});
  if (!qr) throw errors::QrDenied("invalid QR request");
  tx->Commit();
  return qr->state;
}

QrService::Review QrService::Phone(const contracts::AuthContext& ctx,
                                   const ports::QrId& id,
                                   const std::string& action,
                                   const std::string& scan) {
  auto& deps = auth_.deps_;
  auto tx = deps.transactions.Begin("auth.qr.phone");
  ports::QrAccess access;
  if (action == "scan")
    access.scan_verifier = deps.factor_security.Verifier("scan:" + scan);
  else
    access.approver = ctx;

  auto qr = requests_.Lock(*tx, id, access);
  if (!qr) throw errors::QrDenied("invalid QR request");
  auth_.LockCurrent(*tx, ctx);
  const auto owner = deps.users.LockById(*tx, ctx.user_id.Value());
  if (!owner) throw errors::AuthUserNotFound("user not found");

  auto advance = [&](const std::string& next) {
    qr->state = requests_.Transition(*tx, id, next, ctx) ? next : "expired";
  };
  if (action == "scan" && qr->state == "waiting") advance("scanned");
  if (action == "reject" && (qr->state == "scanned" || qr->state == "approved"))
    advance("rejected");
  tx->Commit();
  if (qr->state == "scanned")
    return {"scanned", owner->username, std::move(qr)};
  return {qr->state};
}
}  // namespace smirkly::auth::application::services
