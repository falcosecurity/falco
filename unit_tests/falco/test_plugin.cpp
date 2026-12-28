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

// Minimal plugins used to test how Falco validates them. The default one is an
// event source that never produces events, and fails if its config is "fail".
// The others are rejected by Falco after being successfully initialized.

#include <plugin/plugin_api.h>

#include <unistd.h>

#include <cstring>

#if defined(TEST_PLUGIN_OVERLAPPING)
#define NAME "test_overlapping"
#define FIELD "proc.name"
#define SOURCES "[\"syscall\"]"
#elif defined(TEST_PLUGIN_UNUSED)
#define NAME "test_unused"
#define FIELD "unused.value"
#define SOURCES "[\"unknown_source\"]"
#else
#define NAME "test_plugin"
#define FIELD "test.value"
#define SOURCES "[\"test_source\"]"
#endif

static int s_plugin;
static const char* s_last_error = "";

extern "C" {

const char* plugin_get_required_api_version() {
	return "3.0.0";
}
const char* plugin_get_version() {
	return "0.1.0";
}
const char* plugin_get_name() {
	return NAME;
}
const char* plugin_get_description() {
	return "Falco unit tests plugin";
}
const char* plugin_get_contact() {
	return "github.com/falcosecurity/falco";
}
const char* plugin_get_last_error(ss_plugin_t*) {
	return s_last_error;
}

ss_plugin_t* plugin_init(const ss_plugin_init_input* input, ss_plugin_rc* rc) {
	*rc = SS_PLUGIN_SUCCESS;
	if(input->config != nullptr && std::strcmp(input->config, "fail") == 0) {
		s_last_error = "requested init failure";
		*rc = SS_PLUGIN_FAILURE;
	}
	return &s_plugin;
}
void plugin_destroy(ss_plugin_t*) {}

const char* plugin_get_fields() {
	return "[{\"type\": \"string\", \"name\": \"" FIELD "\", \"desc\": \"Test field\"}]";
}
const char* plugin_get_extract_event_sources() {
	return SOURCES;
}
ss_plugin_rc plugin_extract_fields(ss_plugin_t*,
                                   const ss_plugin_event_input*,
                                   const ss_plugin_field_extract_input*) {
	return SS_PLUGIN_FAILURE;
}

#if !defined(TEST_PLUGIN_OVERLAPPING) && !defined(TEST_PLUGIN_UNUSED)
uint32_t plugin_get_id() {
	return 999;
}
const char* plugin_get_event_source() {
	return "test_source";
}
ss_instance_t* plugin_open(ss_plugin_t*, const char*, ss_plugin_rc* rc) {
	*rc = SS_PLUGIN_SUCCESS;
	return &s_plugin;
}
void plugin_close(ss_plugin_t*, ss_instance_t*) {}
ss_plugin_rc plugin_next_batch(ss_plugin_t*, ss_instance_t*, uint32_t* nevts, ss_plugin_event***) {
	*nevts = 0;
	::usleep(10000);
	return SS_PLUGIN_TIMEOUT;
}
#endif
}
