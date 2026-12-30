#pragma once
#include <cstdint>
#include <string>

namespace smirkly::auth::application::ports::security {
struct PasskeyResponse final {
  std::string id;
  std::string challenge;
  std::string client_data_json;
  std::string authenticator_data;
};
struct PasskeyAssertion final {
  PasskeyResponse response;
  std::string user_handle;
  std::string signature;
};
struct VerifiedKey final {
  std::string public_key;
  bool backup_eligible;
  bool backed_up;
  std::int64_t sign_count;
};
class WebAuthn {
 public:
  virtual VerifiedKey Verify(const std::string& origin,
                             const std::string& rp_id, const std::string& owner,
                             const PasskeyAssertion&,
                             const VerifiedKey&) const = 0;
  virtual ~WebAuthn() = default;
  virtual VerifiedKey Register(const std::string& origin,
                               const std::string& rp_id,
                               const PasskeyResponse&) const = 0;
};
}  // namespace smirkly::auth::application::ports::security
