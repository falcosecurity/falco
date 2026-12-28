# SPDX-License-Identifier: Apache-2.0
#
# Copyright (C) 2023 The Falco Authors.
#
# Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except
# in compliance with the License. You may obtain a copy of the License at
#
# http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software distributed under the License
# is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express
# or implied. See the License for the specific language governing permissions and limitations under
# the License.
#

message(STATUS "Falco unit tests build enabled")

include(FetchContent)

FetchContent_Declare(
	googletest
	GIT_REPOSITORY https://github.com/google/googletest.git
	GIT_TAG v1.14.0
)

FetchContent_MakeAvailable(googletest)

# Create a libscap_test_var.h file with some variables used by our tests (e.g: the kmod path).
configure_file(
	${CMAKE_CURRENT_SOURCE_DIR}/falco_test_var.h.in ${CMAKE_CURRENT_BINARY_DIR}/falco_test_var.h
)

add_executable(
	falco_unit_tests
	test_falco_engine.cpp
	engine/test_add_source.cpp
	engine/test_alt_rule_loader.cpp
	engine/test_enable_rule.cpp
	engine/test_extra_output.cpp
	engine/test_falco_utils.cpp
	engine/test_filter_details_resolver.cpp
	engine/test_filter_macro_resolver.cpp
	engine/test_filter_warning_resolver.cpp
	engine/test_list_fields.cpp
	engine/test_plugin_requirements.cpp
	engine/test_rule_loader.cpp
	engine/test_rulesets.cpp
	falco/test_capture.cpp
	falco/test_metrics_snapshot.cpp
	falco/test_reload_state.cpp
	falco/test_configuration.cpp
	falco/test_configuration_rule_selection.cpp
	falco/test_configuration_config_files.cpp
	falco/test_configuration_env_vars.cpp
	falco/test_configuration_output_options.cpp
	falco/test_configuration_schema.cpp
	falco/app/actions/test_select_event_sources.cpp
	falco/app/actions/test_load_config.cpp
	falco/app/actions/test_pidfile.cpp
	falco/app/actions/test_validate_rules_files.cpp
)

if(CMAKE_SYSTEM_NAME MATCHES "Linux")
	if(NOT MINIMAL_BUILD)
		target_sources(
			falco_unit_tests PRIVATE falco/test_reload_control.cpp
									 falco/test_reload_control_runtime.cpp
		)
		target_compile_definitions(
			falco_unit_tests PRIVATE TEST_FALCO_BINARY="$<TARGET_FILE:falco>"
		)
		add_dependencies(falco_unit_tests falco)
	endif()
	# Loading plugins is not supported by musl optimized builds.
	if(NOT MINIMAL_BUILD AND NOT MUSL_OPTIMIZED_BUILD)
		add_library(test_plugin MODULE falco/test_plugin.cpp)
		add_library(test_plugin_overlapping MODULE falco/test_plugin.cpp)
		add_library(test_plugin_unused MODULE falco/test_plugin.cpp)
		target_compile_definitions(test_plugin_overlapping PRIVATE TEST_PLUGIN_OVERLAPPING)
		target_compile_definitions(test_plugin_unused PRIVATE TEST_PLUGIN_UNUSED)
		foreach(plugin test_plugin test_plugin_overlapping test_plugin_unused)
			target_include_directories(${plugin} PRIVATE ${LIBS_DIR}/userspace)
			add_dependencies(falco_unit_tests ${plugin})
		endforeach()
		target_compile_definitions(
			falco_unit_tests
			PRIVATE TEST_PLUGIN="$<TARGET_FILE:test_plugin>"
					TEST_PLUGIN_OVERLAPPING="$<TARGET_FILE:test_plugin_overlapping>"
					TEST_PLUGIN_UNUSED="$<TARGET_FILE:test_plugin_unused>"
		)
	endif()
	target_sources(
		falco_unit_tests
		PRIVATE falco/test_atomic_signal_handler.cpp
				falco/test_restart_handler.cpp
				falco/test_reload_signals.cpp
				falco/test_outputs_file.cpp
				falco/app/actions/test_configure_interesting_sets.cpp
				falco/app/actions/test_configure_syscall_buffer_num.cpp
				falco/app/actions/test_configure_syscall_buffer_size.cpp
	)
	# Let the tests change the page size.
	target_link_options(falco_unit_tests PRIVATE "LINKER:--wrap=getpagesize")
endif()

if(NOT WIN32 AND NOT EMSCRIPTEN)
	target_sources(falco_unit_tests PRIVATE falco/test_outputs_program.cpp)
endif()

target_include_directories(
	falco_unit_tests
	PRIVATE ${CMAKE_SOURCE_DIR}/userspace
			${CMAKE_BINARY_DIR}/userspace/falco # we need it to include indirectly `config_falco.h`
			# file
			${CMAKE_SOURCE_DIR}/userspace/engine # we need it to include indirectly `falco_common.h`
			# file
			${CMAKE_CURRENT_BINARY_DIR} # we need it to include `falco_test_var.h`
)

get_target_property(FALCO_APPLICATION_LIBRARIES falco_application LINK_LIBRARIES)

target_link_libraries(
	falco_unit_tests falco_application GTest::gtest GTest::gtest_main
	${FALCO_APPLICATION_LIBRARIES}
)

if(EMSCRIPTEN)
	target_compile_options(falco_unit_tests PRIVATE "-sDISABLE_EXCEPTION_CATCHING=0")
	target_link_options(falco_unit_tests PRIVATE "-sDISABLE_EXCEPTION_CATCHING=0")
	target_link_options(falco_unit_tests PRIVATE "-sALLOW_MEMORY_GROWTH=1")
	target_link_options(falco_unit_tests PRIVATE "-sEXPORTED_FUNCTIONS=['_main','_htons','_ntohs']")
endif()
