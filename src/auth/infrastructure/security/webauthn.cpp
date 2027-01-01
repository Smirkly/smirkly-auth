#include <fido.h>
#include <fido/es256.h>
#include <auth/application/errors/sign_in_errors.hpp>
#include <auth/infrastructure/security/webauthn.hpp>
#include <memory>
#include <userver/crypto/base64.hpp>
#include <userver/crypto/hash.hpp>
#include <userver/formats/json/serialize.hpp>

namespace smirkly::auth::infrastructure::security {
using application::ports::security::PasskeyResponse;
using application::ports::security::VerifiedKey;
namespace {
namespace b64 = userver::crypto::base64;
namespace json = userver::formats::json;
template <auto Free>
struct Release {
  template <class T>
  void operator()(T* ptr) const {
    Free(&ptr);
  }
};
void Check(bool valid) {
  if (!valid) throw application::errors::MfaRejected("invalid passkey");
}
const unsigned char* Bytes(const std::string& data) {
  return reinterpret_cast<const unsigned char*>(data.data());
}
std::string Encode(const unsigned char* ptr, std::size_t len) {
  Check(ptr && len > 0);
  return b64::Base64UrlEncode({reinterpret_cast<const char*>(ptr), len},
                              b64::Pad::kWithout);
}
std::string Decode(const std::string& input) {
  auto decoded = input;
  Check(b64::Base64UniversalDecodeInPlace(decoded) && !decoded.empty() &&
        b64::Base64UrlEncode(decoded, b64::Pad::kWithout) == input);
  return decoded;
}
std::string ClientData(const PasskeyResponse& response,
                       const std::string& origin, std::string_view type) {
  auto raw = Decode(response.client_data_json);
  try {
    const auto data = json::FromString(raw);
    Check(data["type"].As<std::string>() == type &&
          data["origin"].As<std::string>() == origin &&
          data["challenge"].As<std::string>() == response.challenge &&
          !data["crossOrigin"].As<bool>(false) && !data.HasMember("topOrigin"));
  } catch (const json::Exception&) {
    Check(false);
  }
  return raw;
}
void CheckFlags(unsigned flags) {
  // UP and UV are mandatory. BS is only valid for a backup eligible credential.
  Check((flags & 0x05) == 0x05 && (flags & 0x18) != 0x10);
}
}  // namespace
// WebAuthn "none" attestation. The browser supplies getAuthenticatorData();
// the scoped action proof authorizes binding. No vendor attestation is trusted.
VerifiedKey FidoWebAuthn::Register(const std::string& origin,
                                   const std::string& rp_id,
                                   const PasskeyResponse& response) const {
  fido_init(0);
  ClientData(response, origin, "webauthn.create");
  const auto data = Decode(response.authenticator_data);
  Check(data.size() >= 55 &&
        data.substr(0, 32) ==
            userver::crypto::hash::Sha256(
                rp_id, userver::crypto::hash::OutputEncoding::kBinary));
  std::unique_ptr<fido_cred_t, Release<fido_cred_free>> cred(fido_cred_new());
  Check(cred && fido_cred_set_type(cred.get(), COSE_ES256) == FIDO_OK &&
        fido_cred_set_authdata_raw(cred.get(), Bytes(data), data.size()) ==
            FIDO_OK);
  const auto flags = fido_cred_flags(cred.get());
  CheckFlags(flags);
  Check((flags & 0x40) != 0 && fido_cred_id_len(cred.get()) <= 1023 &&
        Encode(fido_cred_id_ptr(cred.get()), fido_cred_id_len(cred.get())) ==
            response.id);
  const auto* key = fido_cred_pubkey_ptr(cred.get());
  const auto size = fido_cred_pubkey_len(cred.get());
  std::unique_ptr<es256_pk_t, Release<es256_pk_free>> pk(es256_pk_new());
  Check(pk && key && size == 64 &&
        es256_pk_from_ptr(pk.get(), key, size) == FIDO_OK);
  return {Encode(key, size), bool(flags & 8), bool(flags & 16),
          fido_cred_sigcount(cred.get())};
}

VerifiedKey FidoWebAuthn::Verify(
    const std::string& origin, const std::string& rp_id,
    const std::string& owner,
    const application::ports::security::PasskeyAssertion& assertion,
    const VerifiedKey& stored) const {
  fido_init(0);
  Check(Decode(assertion.user_handle) == owner);
  const auto raw = ClientData(assertion.response, origin, "webauthn.get");
  const auto data = Decode(assertion.response.authenticator_data);
  const auto signature = Decode(assertion.signature);
  const auto public_key = Decode(stored.public_key);
  std::unique_ptr<es256_pk_t, Release<es256_pk_free>> pk(es256_pk_new());
  Check(pk && es256_pk_from_ptr(pk.get(), public_key.data(),
                                public_key.size()) == FIDO_OK);
  std::unique_ptr<fido_assert_t, Release<fido_assert_free>> statement(
      fido_assert_new());
  auto* value = statement.get();
  Check(value && fido_assert_set_count(value, 1) == FIDO_OK &&
        fido_assert_set_rp(value, rp_id.c_str()) == FIDO_OK &&
        fido_assert_set_up(value, FIDO_OPT_TRUE) == FIDO_OK &&
        fido_assert_set_uv(value, FIDO_OPT_TRUE) == FIDO_OK &&
        fido_assert_set_clientdata(value, Bytes(raw), raw.size()) == FIDO_OK &&
        fido_assert_set_authdata_raw(value, 0, Bytes(data), data.size()) ==
            FIDO_OK &&
        fido_assert_set_sig(value, 0, Bytes(signature), signature.size()) ==
            FIDO_OK &&
        fido_assert_verify(value, 0, COSE_ES256, pk.get()) == FIDO_OK);
  const auto flags = fido_assert_flags(value, 0);
  CheckFlags(flags);
  Check((flags & 0x40) == 0 && bool(flags & 8) == stored.backup_eligible);
  return {stored.public_key, stored.backup_eligible, bool(flags & 16),
          fido_assert_sigcount(value, 0)};
}

}  // namespace smirkly::auth::infrastructure::security
