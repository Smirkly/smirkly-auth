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
  auto qr = requests_.Lock(*tx, id,
                           deps.factor_security.Verifier("collect:" + secret));
  if (!qr) throw errors::QrDenied("invalid QR request");
  tx->Commit();
  return qr->state;
}
}  // namespace smirkly::auth::application::services
