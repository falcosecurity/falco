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

#include "app_action_helpers.h"

#include <filesystem>
#include <fstream>

// The linker redirects getpagesize() here, as the smallest buffer is valid for
// the page sizes of all the supported systems.
extern "C" int __real_getpagesize();
static int s_page_size = 0;
extern "C" int __wrap_getpagesize() {
	return s_page_size > 0 ? s_page_size : __real_getpagesize();
}

TEST(ActionConfigureSyscallBufferSize, failures_refer_to_the_engine_configuration) {
	const std::string filename = "buffer_size.yaml";
	std::ofstream(filename) << "engine: {kind: modern_ebpf, modern_ebpf: {buf_size_preset: 1}}\n";
	falco::app::state s;
	s.config->init_from_file(filename, {});
	std::filesystem::remove(filename);

	const auto action = falco::app::actions::configure_syscall_buffer_size;
	EXPECT_ACTION_OK(action(s));
	EXPECT_EQ(s.syscall_buffer_bytes_size, 1 << 20);

	const std::pair<int, std::string> failures[] = {{1 << 21, "is not a multiple of"},
	                                                {1 << 20, "is not greater than"}};
	for(const auto& [page_size, message] : failures) {
		SCOPED_TRACE(message);
		s.inputs.clear();
		s_page_size = page_size;
		const auto result = action(s);
		s_page_size = 0;
		EXPECT_FALSE(result.success);
		EXPECT_NE(result.errstr.find(message), std::string::npos) << result.errstr;
		ASSERT_EQ(s.inputs.size(), 1);
		EXPECT_EQ(s.inputs[0].type, "config");
		EXPECT_EQ(s.inputs[0].name, filename);
	}
}
