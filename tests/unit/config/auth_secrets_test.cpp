#include <auth/config/auth_secrets.hpp>
#include <auth/config/auth_security_config.hpp>

#include <array>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>

#include <userver/formats/json.hpp>
#include <userver/fs/blocking/temp_file.hpp>
#include <userver/fs/blocking/write.hpp>
#include <userver/storages/secdist/provider_component.hpp>
#include <userver/utest/utest.hpp>

namespace {
namespace config = smirkly::auth::config;
namespace json = userver::formats::json;
namespace secdist = userver::storages::secdist;

constexpr std::array kFields{"refresh_token_pepper", "verification_code_pepper",
                             "smtp_password"};

json::Value ValidDocument() {
  return json::FromString(R"({
    "postgresql_settings": {"databases": {}},
    "auth": {
      "refresh_token_pepper": "test-refresh",
      "verification_code_pepper": "test-verification",
      "smtp_password": "  test password  "
    }
  })");
}

UTEST(AuthSecrets, ReadsNativeSecdistWithoutChangingSecretBytes) {
  secdist::DefaultLoader::Settings settings;
  settings.inline_config = ValidDocument();
  secdist::DefaultLoader provider{std::move(settings)};
  const secdist::SecdistConfig storage{{&provider}};
  const auto& secrets = storage.Get<config::AuthSecrets>();
  EXPECT_EQ(secrets.RefreshTokenPepper().GetUnderlying(), "test-refresh");
  EXPECT_EQ(secrets.VerificationCodePepper().GetUnderlying(),
            "test-verification");
  EXPECT_EQ(secrets.SmtpPassword().GetUnderlying(), "  test password  ");
}

UTEST(AuthSecrets, RequiresAuthObjectAndAllThreeSecrets) {
  for (const auto* invalid : {"null", "[]", "{}", R"({"auth":true})"}) {
    EXPECT_THROW(config::AuthSecrets{json::FromString(invalid)},
                 std::runtime_error);
  }
  for (const auto* field : kFields) {
    json::ValueBuilder document{ValidDocument()};
    document["auth"].Remove(field);
    EXPECT_THROW(config::AuthSecrets{document.ExtractValue()},
                 std::runtime_error);
  }
}

UTEST(AuthSecrets, InvalidSecretsNeverAppearInDiagnostics) {
  for (const auto* field : kFields) {
    for (const auto* invalid :
         {"null", "123", R"({"value":"test-hidden"})", R"("")", R"(" \t\r\n")",
          R"(" <no value> ")", R"("test-hidden\u0000suffix")"}) {
      json::ValueBuilder document{ValidDocument()};
      document["auth"][field] = json::FromString(invalid);
      try {
        static_cast<void>(config::AuthSecrets{document.ExtractValue()});
        FAIL() << "expected invalid auth." << field << " to be rejected";
      } catch (const std::runtime_error& error) {
        const std::string_view message{error.what()};
        EXPECT_NE(message.find(field), std::string_view::npos);
        EXPECT_EQ(message.find("test-"), std::string_view::npos);
        EXPECT_EQ(message.find("test password"), std::string_view::npos);
        EXPECT_EQ(message.find("<no value>"), std::string_view::npos);
      }
    }
  }
}

UTEST(AuthSecrets, RejectsEmptyOrUnrenderedJwtKeyFiles) {
  namespace fs = userver::fs::blocking;
  const auto file = fs::TempFile::Create();
  config::JwtSettings settings{};
  settings.private_key_path = file.GetPath();
  settings.public_key_path = file.GetPath();
  for (const auto* invalid : {"", " \n\t", "<no value>\n"}) {
    fs::RewriteFileContents(file.GetPath(), invalid);
    EXPECT_THROW(
        config::LoadJwtConfig(settings, config::AuthSecrets{ValidDocument()}),
        std::runtime_error);
  }
}

}  // namespace
