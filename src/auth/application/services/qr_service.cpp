#include <auth/application/errors/access_token_errors.hpp>
#include <auth/application/errors/sign_in_errors.hpp>
#include <auth/application/services/authentication_service.hpp>
#include <auth/application/services/qr_service.hpp>

namespace smirkly::auth::application::services {
using ports::QrState;

QrService::Created QrService::Create(const contracts::Installation& device,
                                     const contracts::RequestMeta& meta) {
  auto& tokens = deps_.tokens;
  const auto& security = deps_.factor_security;
  Created created{ports::QrId{deps_.ids.Generate()}, tokens.Generate(),
                  tokens.Generate(),
                  security.Verifier(tokens.Generate()).substr(0, 8)};
  auto tx = deps_.transactions.Begin("auth.qr.create");
  if (!deps_.requests.Create(
          *tx, created.id, security.Verifier("scan:" + created.scan),
          security.Verifier("collect:" + created.secret), created.match,
          ports::security::RequestBucket::ForAddress(
              deps_.budget_hasher, "qr-ip:" + meta.ip.value_or("")),
          device))
    throw errors::TooManySignInAttempts("too many QR requests");
  tx->Commit();
  return created;
}

QrService::Outcome QrService::Desktop(const ports::QrId& id,
                                      const std::string& secret,
                                      const std::string& action,
                                      const contracts::RequestMeta& meta) {
  auto tx = deps_.transactions.Begin("auth.qr.desktop");
  const auto qr = deps_.requests.Lock(
      *tx, id,
      {.secret_verifier = deps_.factor_security.Verifier("collect:" + secret)});
  if (!qr) throw errors::QrDenied("invalid QR request");

  if (action == "cancel" && Pending(qr->state)) {
    const auto cancelled =
        deps_.requests.Transition(*tx, id, QrState::kCancelled, std::nullopt);
    tx->Commit();
    return {cancelled ? QrState::kCancelled : QrState::kExpired};
  }
  if (action == "collect" && qr->state == QrState::kApproved) {
    const auto& ctx = qr->approver.value();
    const auto runtime = deps_.policies.Get();
    const auto owner = deps_.users.LockById(*tx, ctx.user_id.Value());
    const auto session =
        deps_.sessions.LockById(*tx, ctx.user_id, ctx.session_id);
    if (!owner ||
        (runtime.sign_in.require_verified_email && owner->email &&
         !owner->is_email_verified) ||
        !session || session->revoked_at ||
        policies::IsExpired(*session, std::chrono::system_clock::now())) {
      const auto cancelled =
          deps_.requests.Transition(*tx, id, QrState::kCancelled, std::nullopt);
      tx->Commit();
      return {cancelled ? QrState::kCancelled : QrState::kExpired};
    }
    if (!deps_.requests.Transition(*tx, id, QrState::kCollected, std::nullopt))
      return {QrState::kExpired};
    contracts::SignInCommand input;
    input.device = qr->device;
    // IssueSession commits the transition, device, family and notification
    // together.
    return {QrState::kCollected,
            deps_.authentication.IssueSession(*tx, *owner, input, meta,
                                              runtime.session)};
  }
  tx->Commit();
  return {qr->state};
}

QrService::Review QrService::Phone(const contracts::AuthContext& ctx,
                                   const ports::QrId& id,
                                   const std::string& action,
                                   const std::string& scan,
                                   const std::string& match,
                                   const std::string& proof) {
  auto tx = deps_.transactions.Begin("auth.qr.phone");
  ports::QrAccess access;
  if (action == "scan")
    access.scan_verifier = deps_.factor_security.Verifier("scan:" + scan);
  else
    access.approver = ctx;

  auto qr = deps_.requests.Lock(*tx, id, access);
  if (!qr) throw errors::QrDenied("invalid QR request");
  deps_.authentication.LockCurrent(*tx, ctx);
  const auto owner = deps_.users.LockById(*tx, ctx.user_id.Value());
  if (!owner) throw errors::AuthUserNotFound("user not found");

  auto advance = [&](QrState next) {
    qr->state = deps_.requests.Transition(*tx, id, next, ctx)
                    ? next
                    : QrState::kExpired;
  };
  if (action == "scan" && qr->state == QrState::kWaiting)
    advance(QrState::kScanned);
  if (action == "approve" && qr->state == QrState::kScanned) {
    if (match != qr->match) throw errors::QrDenied("comparison failed");
    deps_.authentication.ConsumeActionProof(*tx, ctx, "qr_approve", id.Value(),
                                            proof);
    advance(QrState::kApproved);
    if (qr->state == QrState::kExpired)
      return {QrState::kExpired};  // Roll back the proof.
  }
  if (action == "reject" &&
      (qr->state == QrState::kScanned || qr->state == QrState::kApproved))
    advance(QrState::kRejected);
  tx->Commit();
  if (qr->state == QrState::kScanned)
    return {QrState::kScanned, owner->username, std::move(qr)};
  return {qr->state};
}
}  // namespace smirkly::auth::application::services
