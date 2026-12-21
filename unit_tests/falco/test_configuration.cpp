// SPDX-License-Identifier: Apache-2.0
/*
Copyright (C) 2023 The Falco Authors.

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

TEST(Configuration, reload_control_is_disabled_by_default) {
	falco_configuration config;
	ASSERT_NO_THROW(config.init_from_content("{}", {}));
	EXPECT_FALSE(config.m_reload_control_config.m_enabled);
	EXPECT_EQ(config.m_reload_control_config.m_socket, "/run/falco/control.sock");
}

TEST(Configuration, reload_control_configuration) {
	falco_configuration config;
	const std::string input =
	        "webserver:\n  enabled: false\n"
	        "reload_control:\n  enabled: true\n  socket: /run/falco/control.sock\n";
#if defined(__linux__) && !defined(MINIMAL_BUILD)
	ASSERT_NO_THROW(config.init_from_content(input, {}));
	EXPECT_TRUE(config.m_reload_control_config.m_enabled);
	EXPECT_FALSE(config.m_webserver_enabled);
	EXPECT_EQ(config.m_reload_control_config.m_socket, "/run/falco/control.sock");
#else
	EXPECT_THROW(config.init_from_content(input, {}), std::logic_error);
#endif
}

#if defined(__linux__) && !defined(MINIMAL_BUILD)
TEST(Configuration, reload_control_rejects_invalid_paths_before_runtime_startup) {
	for(const auto &path : {std::string("control.sock"),
	                        std::string("/run/../control.sock"),
	                        std::string("/"),
	                        std::string(""),
	                        std::string("/") + std::string(107, 'a')}) {
		SCOPED_TRACE(path);
		falco_configuration config;
		const auto input = "reload_control:\n  enabled: true\n  socket: '" + path + "'\n";
		EXPECT_THROW(config.init_from_content(input, {}), std::logic_error);
	}
	falco_configuration config;
	EXPECT_THROW(
	        config.init_from_content("reload_control:\n  enabled: true\n  socket: \"/run/a\\0b\"\n",
	                                 {}),
	        std::logic_error);
}
#endif

static std::string sample_yaml =
        "base_value:\n"
        "    id: 1\n"
        "    name: 'sample_name'\n"
        "    subvalue:\n"
        "      subvalue2:\n"
        "        boolean: true\n"
        "base_value_2:\n"
        "  sample_list:\n"
        "    - elem1\n"
        "    - elem2\n"
        "    - elem3\n";

TEST(Configuration, configuration_exceptions) {
	yaml_helper conf;

	/* Broken YAML */
	std::string sample_broken_yaml = sample_yaml + " /  bad_symbol";
	EXPECT_ANY_THROW(conf.load_from_string(sample_broken_yaml));

	/* Right YAML */
	EXPECT_NO_THROW(conf.load_from_string(sample_yaml));
}

TEST(Configuration, configuration_reload) {
	yaml_helper conf;

	/* Clear and reload config */
	conf.load_from_string(sample_yaml);
	ASSERT_TRUE(conf.is_defined("base_value"));
	conf.clear();
	ASSERT_FALSE(conf.is_defined("base_value"));
	conf.load_from_string(sample_yaml);
	ASSERT_TRUE(conf.is_defined("base_value"));
}

TEST(Configuration, read_yaml_fields) {
	yaml_helper conf;
	conf.load_from_string(sample_yaml);

	/* is_defined */
	ASSERT_TRUE(conf.is_defined("base_value"));
	ASSERT_TRUE(conf.is_defined("base_value_2"));
	ASSERT_FALSE(conf.is_defined("unknown_base_value"));

	/* get some fields */
	ASSERT_EQ(conf.get_scalar<int>("base_value.id", -1), 1);
	ASSERT_STREQ(conf.get_scalar<std::string>("base_value.name", "none").c_str(), "sample_name");
	ASSERT_EQ(conf.get_scalar<bool>("base_value.subvalue.subvalue2.boolean", false), true);

	/* get list field elements */
	ASSERT_STREQ(conf.get_scalar<std::string>("base_value_2.sample_list[0]", "none").c_str(),
	             "elem1");
	ASSERT_STREQ(conf.get_scalar<std::string>("base_value_2.sample_list[1]", "none").c_str(),
	             "elem2");
	ASSERT_STREQ(conf.get_scalar<std::string>("base_value_2.sample_list[2]", "none").c_str(),
	             "elem3");

	/* get sequence */
	std::vector<std::string> seq;
	conf.get_sequence(seq, "base_value_2.sample_list");
	ASSERT_EQ(seq.size(), 3);
	ASSERT_STREQ(seq[0].c_str(), "elem1");
	ASSERT_STREQ(seq[1].c_str(), "elem2");
	ASSERT_STREQ(seq[2].c_str(), "elem3");
}

TEST(Configuration, modify_yaml_fields) {
	std::string key = "base_value.subvalue.subvalue2.boolean";
	yaml_helper conf;

	/* Get original value */
	conf.load_from_string(sample_yaml);
	ASSERT_EQ(conf.get_scalar<bool>(key, false), true);

	/* Modify the original value */
	conf.set_scalar<bool>(key, false);
	ASSERT_EQ(conf.get_scalar<bool>(key, true), false);

	/* Modify it again */
	conf.set_scalar<bool>(key, true);
	ASSERT_EQ(conf.get_scalar<bool>(key, false), true);
}

static std::string escaped_keys_yaml =
        "annotations:\n"
        "  kubernetes.io/role: master\n"
        "  example[0]: bracket_val\n"
        "nested:\n"
        "  level1.with.dots:\n"
        "    inner: value\n"
        "escape_test:\n"
        "  back\\slash: bslash_val\n";

TEST(Configuration, escaped_keys_read) {
	yaml_helper conf;
	conf.load_from_string(escaped_keys_yaml);

	/* Key containing literal dots */
	ASSERT_STREQ(conf.get_scalar<std::string>("annotations.kubernetes\\.io/role", "none").c_str(),
	             "master");

	/* Key containing literal bracket */
	ASSERT_STREQ(conf.get_scalar<std::string>("annotations.example\\[0]", "none").c_str(),
	             "bracket_val");

	/* Closing bracket may also be escaped (no-op outside bracket sections) */
	ASSERT_STREQ(conf.get_scalar<std::string>("annotations.example\\[0\\]", "none").c_str(),
	             "bracket_val");

	/* Multiple escaped dots */
	ASSERT_STREQ(conf.get_scalar<std::string>("nested.level1\\.with\\.dots.inner", "none").c_str(),
	             "value");

	/* Key containing literal backslash */
	ASSERT_STREQ(conf.get_scalar<std::string>("escape_test.back\\\\slash", "none").c_str(),
	             "bslash_val");
}

TEST(Configuration, escaped_keys_write) {
	yaml_helper conf;
	conf.load_from_string(escaped_keys_yaml);

	/* Modify a value accessed via escaped key */
	conf.set_scalar<std::string>("annotations.kubernetes\\.io/role", "worker");
	ASSERT_STREQ(conf.get_scalar<std::string>("annotations.kubernetes\\.io/role", "none").c_str(),
	             "worker");
}

TEST(Configuration, escaped_keys_errors) {
	yaml_helper conf;
	conf.load_from_string(escaped_keys_yaml);

	/* Trailing backslash */
	EXPECT_ANY_THROW(conf.get_scalar<std::string>("annotations\\", "none"));

	/* Invalid escape sequence */
	EXPECT_ANY_THROW(conf.get_scalar<std::string>("annotations\\x", "none"));
}

TEST(Configuration, unclosed_bracket_errors) {
	yaml_helper conf;
	conf.load_from_string(sample_yaml);

	/* Index without a closing bracket */
	EXPECT_ANY_THROW(conf.get_scalar<std::string>("base_value_2.sample_list[1", "none"));
	EXPECT_ANY_THROW(conf.set_scalar<std::string>("base_value_2.sample_list[1", "elem"));

	/* Append without a closing bracket */
	EXPECT_ANY_THROW(conf.set_scalar<std::string>("base_value_2.sample_list[", "elem"));

	/* The list is unchanged */
	std::vector<std::string> seq;
	conf.get_sequence(seq, "base_value_2.sample_list");
	ASSERT_EQ(seq.size(), 3);
}

TEST(Configuration, configuration_webserver_ip) {
	falco_configuration falco_config;

	std::vector<std::string> valid_addresses = {"127.0.0.1",
	                                            "1.127.0.1",
	                                            "1.1.127.1",
	                                            "1.1.1.127",
	                                            "::",
	                                            "::1",
	                                            "1200:0000:AB00:1234:0000:2552:7777:1313",
	                                            "1200::AB00:1234:0000:2552:7777:1313",
	                                            "1200:0000:AB00:1234::2552:7777:1313",
	                                            "21DA:D3:0:2F3B:2AA:FF:FE28:9C5A",
	                                            "FE80:0000:0000:0000:0202:B3FF:FE1E:8329",
	                                            "0.0.0.0",
	                                            "9.255.255.255",
	                                            "11.0.0.0",
	                                            "126.255.255.255",
	                                            "129.0.0.0",
	                                            "169.253.255.255",
	                                            "169.255.0.0",
	                                            "172.15.255.255",
	                                            "172.32.0.0",
	                                            "191.0.1.255",
	                                            "192.88.98.255",
	                                            "192.88.100.0",
	                                            "192.167.255.255",
	                                            "192.169.0.0",
	                                            "198.17.255.255",
	                                            "223.255.255.255"};

	for(const std::string &address : valid_addresses) {
		std::string option = "webserver.listen_address=";
		option.append(address);

		std::vector<std::string> cmdline_config_options;
		cmdline_config_options.push_back(option);

		EXPECT_NO_THROW(falco_config.init_from_content("", cmdline_config_options));

		ASSERT_EQ(falco_config.m_webserver_config.m_listen_address, address);
	}

	std::vector<std::string> invalid_addresses = {
	        "327.0.0.1",
	        "1.327.0.1",
	        "1.1.327.1",
	        "1.1.1.327",
	        "12 7.0.0.1",
	        "127. 0.0.1",
	        "127.0. 0.1",
	        "127.0.0. 1",
	        "!27.0.0.1",
	        "1200: 0000:AB00:1234:0000:2552:7777:1313",
	        "1200:0000: AB00:1234:0000:2552:7777:1313",
	        "1200:0000:AB00: 1234:0000:2552:7777:1313",
	        "1200:0000:AB00:1234: 0000:2552:7777:1313",
	        "1200:0000:AB00:1234:0000: 2552:7777:1313",
	        "1200:0000:AB00:1234:0000:2552: 7777:1313",
	        "1200:0000:AB00:1234:0000:2552:7777: 1313",
	        "1200:0000:AB00:1234:0000:2552:7777:131G",
	        "1200:0000:AB00:1234:0000:2552:77Z7:1313",
	        "1200:0000:AB00:1234:0000:2G52:7777:1313",
	        "1200:0000:AB00:1234:0O00:2552:7777:1313",
	        "1200:0000:AB00:H234:0000:2552:7777:1313",
	        "1200:0000:IB00:1234:0000:2552:7777:1313",
	        "1200:0O00:AB00:1234:0000:2552:7777:1313",
	        "12O0:0000:AB00:1234:0000:2552:7777:1313",
	};

	for(const std::string &address : invalid_addresses) {
		std::string option = "webserver.listen_address=";
		option.append(address);

		std::vector<std::string> cmdline_config_options;
		cmdline_config_options.push_back(option);

		EXPECT_ANY_THROW(falco_config.init_from_content("", cmdline_config_options));
	}
}
