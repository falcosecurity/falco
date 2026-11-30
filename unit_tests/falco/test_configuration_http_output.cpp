// SPDX-License-Identifier: Apache-2.0
/*
Copyright (C) 2026 The Falco Authors.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

#include <gtest/gtest.h>
#include <falco/configuration.h>

#include <string>
#include <vector>

namespace {

std::string http_output_config(const std::string& url, const std::string& extra) {
	return "http_output:\n  enabled: true\n  url: \"" + url + "\"\n" + extra;
}

// Load a configuration with an https url followed by `extra`, which must be indented as
// `http_output` children, and return the http output options.
std::map<std::string, std::string> load_http_options(
        const std::string& extra,
        const std::vector<std::string>& cmdline = {},
        const std::string& url = "https://example.com/") {
	falco_configuration falco_config;
	falco_config.init_from_content(http_output_config(url, extra), cmdline);
	for(const auto& o : falco_config.m_outputs) {
		if(o.name == "http") {
			return o.options;
		}
	}
	throw std::runtime_error("http output not found");
}

const std::string bearer_auth = R"(
  auth:
    bearer:
      token: tok
)";

}  // namespace

TEST(ConfigurationHttpOutput, compression_default) {
	auto options = load_http_options("");
	EXPECT_EQ(options["compression"], "none");
	EXPECT_EQ(options["compress_uploads"], "false");
}

TEST(ConfigurationHttpOutput, compression_gzip) {
	auto options = load_http_options("  compression: gzip\n");
	EXPECT_EQ(options["compression"], "gzip");
}

TEST(ConfigurationHttpOutput, compression_invalid) {
	EXPECT_THROW(load_http_options("  compression: brotli\n"), std::logic_error);
}

TEST(ConfigurationHttpOutput, compress_uploads_keeps_its_legacy_behavior) {
	// `compress_uploads` does not compress the request body.
	auto options = load_http_options("  compress_uploads: true\n");
	EXPECT_EQ(options["compress_uploads"], "true");
	EXPECT_EQ(options["compression"], "none");

	options = load_http_options("  compression: gzip\n  compress_uploads: true\n");
	EXPECT_EQ(options["compress_uploads"], "true");
	EXPECT_EQ(options["compression"], "gzip");
}

TEST(ConfigurationHttpOutput, client_key_password) {
	auto options = load_http_options("");
	EXPECT_EQ(options["client_key_password"], "");

	options = load_http_options("  client_key_password: secret\n");
	EXPECT_EQ(options["client_key_password"], "secret");
}

TEST(ConfigurationHttpOutput, auth_none) {
	auto options = load_http_options("");
	EXPECT_EQ(options.count("auth.type"), 0);

	options = load_http_options("  auth: {}\n");
	EXPECT_EQ(options.count("auth.type"), 0);

	options = load_http_options("  auth:\n");
	EXPECT_EQ(options.count("auth.type"), 0);
}

TEST(ConfigurationHttpOutput, auth_basic) {
	auto options = load_http_options(R"(
  auth:
    basic:
      username: user
      password: pass
)");
	EXPECT_EQ(options["auth.type"], "basic");
	EXPECT_EQ(options["auth.basic.username"], "user");
	EXPECT_EQ(options["auth.basic.password"], "pass");
}

TEST(ConfigurationHttpOutput, auth_bearer) {
	auto options = load_http_options(bearer_auth);
	EXPECT_EQ(options["auth.type"], "bearer");
	EXPECT_EQ(options["auth.bearer.token"], "tok");
}

TEST(ConfigurationHttpOutput, auth_api_key) {
	auto options = load_http_options(R"(
  auth:
    api_key:
      header: X-API-Key
      value: key
)");
	EXPECT_EQ(options["auth.type"], "api_key");
	EXPECT_EQ(options["auth.api_key.header"], "X-API-Key");
	EXPECT_EQ(options["auth.api_key.value"], "key");
}

TEST(ConfigurationHttpOutput, auth_multiple_types) {
	EXPECT_THROW(load_http_options(R"(
  auth:
    bearer:
      token: tok
    api_key:
      header: X-API-Key
      value: key
)"),
	             std::logic_error);
}

TEST(ConfigurationHttpOutput, auth_unknown_keys) {
	// A typo must not silently disable the authentication.
	EXPECT_THROW(load_http_options(R"(
  auth:
    bearr:
      token: tok
)"),
	             std::logic_error);

	EXPECT_THROW(load_http_options("  auth: bearer\n"), std::logic_error);
	EXPECT_THROW(load_http_options("  auth:\n    bearer: tok\n"), std::logic_error);
}

TEST(ConfigurationHttpOutput, auth_empty_fields) {
	EXPECT_THROW(load_http_options(R"(
  auth:
    bearer:
      token: ""
)"),
	             std::logic_error);

	// An unset environment variable resolves to an empty string.
	EXPECT_THROW(load_http_options(R"(
  auth:
    bearer:
      token: "${FALCO_TEST_HTTP_OUTPUT_UNSET_VAR}"
)"),
	             std::logic_error);

	// All the fields are required, including the password.
	EXPECT_THROW(load_http_options(R"(
  auth:
    basic:
      username: user
)"),
	             std::logic_error);

	// A sub-section without fields.
	EXPECT_THROW(load_http_options(R"(
  auth:
    bearer:
)"),
	             std::logic_error);
}

TEST(ConfigurationHttpOutput, auth_invalid_values) {
	// RFC 7617: the user-id cannot contain a colon.
	EXPECT_THROW(load_http_options(R"(
  auth:
    basic:
      username: "us:er"
      password: pass
)"),
	             std::logic_error);

	EXPECT_THROW(load_http_options(R"(
  auth:
    bearer:
      token: "tok\r\nX-Injected: 1"
)"),
	             std::logic_error);

	EXPECT_THROW(load_http_options(R"(
  auth:
    api_key:
      header: "X API Key"
      value: key
)"),
	             std::logic_error);

	EXPECT_THROW(load_http_options(R"(
  auth:
    api_key:
      header: X-API-Key
      value: "key\u0001"
)"),
	             std::logic_error);

	// The api_key header cannot collide with the other headers generated by Falco.
	for(const auto* header : {"Content-Type", "content-encoding"}) {
		EXPECT_THROW(load_http_options(std::string(R"(
  auth:
    api_key:
      header: )") + header + R"(
      value: key
)"),
		             std::logic_error)
		        << header;
	}
}

// The scheme is checked with libcurl, only available when the http output is built.
#ifdef HAS_HTTP_OUTPUT
TEST(ConfigurationHttpOutput, auth_requires_https) {
	EXPECT_NO_THROW(load_http_options(bearer_auth, {}, "HTTPS://example.com/"));
	EXPECT_THROW(load_http_options(bearer_auth, {}, "http://example.com/"), std::logic_error);
	// libcurl uses http when the scheme is omitted.
	EXPECT_THROW(load_http_options(bearer_auth, {}, "example.com/hook"), std::logic_error);

	auto options = load_http_options(bearer_auth + "  allow_cleartext_auth: true\n",
	                                 {},
	                                 "http://example.com/");
	EXPECT_EQ(options["auth.type"], "bearer");

	// Without authentication, any url is accepted.
	EXPECT_NO_THROW(load_http_options("", {}, "http://example.com/"));
}
#endif

TEST(ConfigurationHttpOutput, headers) {
	auto options = load_http_options(R"(
  headers:
    X-Custom: value
    Content-Type: text/csv
    X-Removed: ""
    X-Null:
    X-Tab: "a	b"
)");
	EXPECT_EQ(options["header.X-Custom"], "value");
	EXPECT_EQ(options["header.Content-Type"], "text/csv");
	EXPECT_EQ(options["header.X-Removed"], "");
	EXPECT_EQ(options["header.X-Null"], "");
	EXPECT_EQ(options["header.X-Tab"], "a\tb");
}

TEST(ConfigurationHttpOutput, headers_invalid) {
	EXPECT_THROW(load_http_options("  headers: [a, b]\n"), std::logic_error);
	// Names must be RFC 9110 tokens.
	EXPECT_THROW(load_http_options("  headers:\n    \"X Custom\": value\n"), std::logic_error);
	EXPECT_THROW(load_http_options("  headers:\n    \"X:Custom\": value\n"), std::logic_error);
	EXPECT_THROW(load_http_options("  headers:\n    \"X(Custom)\": value\n"), std::logic_error);
	// Values cannot contain control characters, nor leading or trailing whitespace.
	EXPECT_THROW(load_http_options("  headers:\n    X-Custom: \"a\\nb\"\n"), std::logic_error);
	EXPECT_THROW(load_http_options("  headers:\n    X-Custom: \"a\\u007fb\"\n"), std::logic_error);
	EXPECT_THROW(load_http_options("  headers:\n    X-Custom: \" a\"\n"), std::logic_error);
	EXPECT_THROW(load_http_options("  headers:\n    X-Custom: [a, b]\n"), std::logic_error);
}

TEST(ConfigurationHttpOutput, headers_case_insensitive_duplicates) {
	EXPECT_THROW(load_http_options("  headers:\n    X-Custom: a\n    x-custom: b\n"),
	             std::logic_error);
}

TEST(ConfigurationHttpOutput, headers_content_encoding_with_gzip) {
	// The header must match the compressed body.
	EXPECT_THROW(load_http_options("  compression: gzip\n  headers:\n    content-encoding: br\n"),
	             std::logic_error);
	EXPECT_THROW(load_http_options("  compression: gzip\n  headers:\n    Content-Encoding: \"\"\n"),
	             std::logic_error);

	auto options = load_http_options("  headers:\n    Content-Encoding: br\n");
	EXPECT_EQ(options["header.Content-Encoding"], "br");
}

TEST(ConfigurationHttpOutput, headers_from_cmdline) {
	auto options = load_http_options("", {"http_output.headers.X\\.Custom=value"});
	EXPECT_EQ(options["header.X.Custom"], "value");
}

TEST(ConfigurationHttpOutput, dump_redacts_secrets) {
	falco_configuration falco_config;
	falco_config.init_from_content(http_output_config("https://example.com/", R"(
  auth:
    basic:
      username: secret-user
      password: secret-password
  headers:
    X-Custom: secret-header
  client_key_password: secret-key-password
)"),
	                               {"http_output.auth.basic.password=secret-cmdline"});
	const auto dump = falco_config.dump();
	EXPECT_EQ(dump.find("secret"), std::string::npos) << dump;
	EXPECT_NE(dump.find("<redacted>"), std::string::npos) << dump;
	// Non secret values are kept.
	EXPECT_NE(dump.find("https://example.com/"), std::string::npos) << dump;
	EXPECT_NE(dump.find("X-Custom"), std::string::npos) << dump;
}

TEST(ConfigurationHttpOutput, is_secret_key) {
	EXPECT_TRUE(falco_configuration::is_secret_key("http_output.auth.bearer.token"));
	EXPECT_TRUE(falco_configuration::is_secret_key("http_output.client_key_password"));
	EXPECT_TRUE(falco_configuration::is_secret_key("http_output.headers.X-Custom"));
	EXPECT_TRUE(falco_configuration::is_secret_key("http_output.headers"));
	// Objects containing secrets.
	EXPECT_TRUE(falco_configuration::is_secret_key("http_output.auth"));
	EXPECT_TRUE(falco_configuration::is_secret_key("http_output"));

	EXPECT_FALSE(falco_configuration::is_secret_key("http_output.url"));
	EXPECT_FALSE(falco_configuration::is_secret_key("http_output.auth.api_key.header"));
	EXPECT_FALSE(falco_configuration::is_secret_key("http_output.client_key"));
	EXPECT_FALSE(falco_configuration::is_secret_key("http"));
	EXPECT_FALSE(falco_configuration::is_secret_key("log_level"));
}

TEST(ConfigurationHttpOutput, redact_cmdline_option) {
	EXPECT_EQ(falco_configuration::redact_cmdline_option("http_output.auth.bearer.token=tok"),
	          "http_output.auth.bearer.token=<redacted>");
	EXPECT_EQ(falco_configuration::redact_cmdline_option("http_output.auth={bearer: {token: tok}}"),
	          "http_output.auth=<redacted>");
	EXPECT_EQ(falco_configuration::redact_cmdline_option("http_output.headers.X\\.Y=v"),
	          "http_output.headers.X\\.Y=<redacted>");
	EXPECT_EQ(falco_configuration::redact_cmdline_option("http_output.url=https://a/?b=c"),
	          "http_output.url=https://a/?b=c");
	EXPECT_EQ(falco_configuration::redact_cmdline_option("no_equal_sign"), "no_equal_sign");
}

TEST(ConfigurationHttpOutput, redact_cmdline) {
	const std::string token = "http_output.auth.bearer.token=tok";
	const std::string url = "http_output.url=https://a/";
	// The `-o` values, as parsed from the command line.
	const std::vector<std::string> options = {token, url};

	// Every syntax accepted for `-o`, including grouped short options.
	for(const auto& args : std::vector<std::vector<std::string>>{
	            {"falco", "-o", token, "-o", url},
	            {"falco", "-o" + token, "-o" + url},
	            {"falco", "--option", token, "--option=" + url},
	            {"falco", "--option=" + token, "-U", "-o", url},
	            {"falco", "-Uo", token, "-o", url},
	            {"falco", "-Uo" + token, "-o", url},
	    }) {
		const auto cmdline = falco_configuration::redact_cmdline(args, options);
		EXPECT_EQ(cmdline.find("=tok"), std::string::npos) << cmdline;
		EXPECT_NE(cmdline.find("http_output.auth.bearer.token=<redacted>"), std::string::npos)
		        << cmdline;
		EXPECT_NE(cmdline.find(url), std::string::npos) << cmdline;
	}

	EXPECT_EQ(falco_configuration::redact_cmdline({"falco", "-U", "-o", url}, {url}),
	          "falco -U -o " + url);
}
