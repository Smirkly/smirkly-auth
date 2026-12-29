#pragma once
#include <auth/application/contracts/auth_context.hpp>
#include <auth/application/ports/repositories/device_repository.hpp>
#include <auth/application/ports/repositories/session_repository.hpp>
#include <auth/application/ports/uow/transaction_manager.hpp>
namespace smirkly::auth::application::services {
class DeviceService final {
 public:
  DeviceService(ports::TransactionManager& transactions,
                ports::SessionRepository& sessions,
                ports::DeviceRepository& devices)
      : transactions_(transactions), sessions_(sessions), devices_(devices) {}
  std::vector<ports::AccountDevice> List(
      const contracts::AuthContext& context) const {
    return devices_.List(context.user_id.Value());
  }

  [[nodiscard]] bool Update(const contracts::AuthContext& context,
                            const std::string& id, ports::DeviceAction action,
                            const std::optional<std::string>& name);

  struct EventPage final {
    std::vector<ports::SecurityEvent> events;
    std::optional<std::string> next_before{};
  };
  EventPage History(const contracts::AuthContext& context,
                    std::optional<std::int64_t> before,
                    std::int32_t limit) const {
    EventPage page{devices_.Events(context.user_id.Value(), before, limit + 1)};
    if (page.events.size() > static_cast<std::size_t>(limit)) {
      page.events.pop_back();
      page.next_before = page.events.back().id;
    }
    return page;
  }

 private:
  ports::TransactionManager& transactions_;
  ports::SessionRepository& sessions_;
  ports::DeviceRepository& devices_;
};
}  // namespace smirkly::auth::application::services
