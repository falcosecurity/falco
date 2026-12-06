// SPDX-License-Identifier: Apache-2.0
/*
Copyright (C) 2023 The Falco Authors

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

#include "outputs_http.h"
#include "logger.h"

#include <cerrno>
#include <string>
#include <system_error>

#ifndef _WIN32
#include <sys/stat.h>
#include <unistd.h>
#endif

// Set a libcurl option, sticky-recording the first real error.
// CURLE_NOT_BUILT_IN is tolerated: libcurl may return it for any option when
// the underlying feature is compiled out (e.g. the SChannel TLS backend on
// Windows does not implement CURLOPT_CAINFO / CURLOPT_CAPATH).
#define CHECK_RES(fn) res = (res == CURLE_OK || res == CURLE_NOT_BUILT_IN) ? (fn) : res

static size_t noop_write_callback(void * /*contents*/,
                                  size_t size,
                                  size_t nmemb,
                                  void * /*userp*/) {
	// We don't want to echo anything. Just return size of bytes ignored
	return size * nmemb;
}

namespace {

#ifndef _WIN32
// Check that the configured Unix domain socket path points to an existing socket.
// Syntax and platform validation happen while loading the configuration; a missing
// socket is not an error here, because the consumer may legitimately be started
// after Falco, and every failed delivery is reported by output().
bool check_unix_socket_path(const std::string &path, std::string &err) {
	struct stat buf {};
	if(stat(path.c_str(), &buf) != 0) {
		if(errno == ENOENT) {
			falco_logger::log(falco_logger::level::WARNING,
			                  "http_output: unix socket '" + path +
			                          "' does not exist yet, alerts will be dropped until it "
			                          "becomes available");
			return true;
		}
		err = "http_output: cannot access unix_socket_path '" + path +
		      "': " + std::system_category().message(errno);
		return false;
	}
	if(!S_ISSOCK(buf.st_mode)) {
		err = "http_output: unix_socket_path '" + path + "' exists but is not a socket";
		return false;
	}
	if(access(path.c_str(), W_OK) != 0) {
		falco_logger::log(
		        falco_logger::level::WARNING,
		        "http_output: unix socket '" + path + "' is not writable by the Falco process (" +
		                std::system_category().message(errno) + "), alerts will be dropped");
	}
	return true;
}
#endif

}  // namespace

bool falco::outputs::output_http::init(const config &oc,
                                       bool buffered,
                                       const std::string &hostname,
                                       bool json_output,
                                       std::string &err) {
	if(!falco::outputs::abstract_output::init(oc, buffered, hostname, json_output, err)) {
		return false;
	}

	m_curl = nullptr;
	m_http_headers = nullptr;
	m_max_consecutive_timeouts =
	        static_cast<uint8_t>(std::stoi(m_oc.options["max_consecutive_timeouts"]) & 0xFF);
	CURLcode res = CURLE_FAILED_INIT;

	m_curl = curl_easy_init();
	if(!m_curl) {
		falco_logger::log(
		        falco_logger::level::ERR,
		        "libcurl failed to initialize the handle: " + std::string(curl_easy_strerror(res)));
		return false;
	}
	if(m_json_output) {
		m_http_headers = curl_slist_append(m_http_headers, "Content-Type: application/json");
	} else {
		m_http_headers = curl_slist_append(m_http_headers, "Content-Type: text/plain");
	}
	res = curl_easy_setopt(m_curl, CURLOPT_HTTPHEADER, m_http_headers);

	// if the URL is quoted the quotes should be removed to satisfy libcurl expected format
	std::string unquotedUrl = m_oc.options["url"];
	if(!unquotedUrl.empty() && ((unquotedUrl.front() == '\"' && unquotedUrl.back() == '\"') ||
	                            (unquotedUrl.front() == '\'' && unquotedUrl.back() == '\''))) {
		unquotedUrl = libsinsp::filter::unescape_str(unquotedUrl);
	}
	CHECK_RES(curl_easy_setopt(m_curl, CURLOPT_URL, unquotedUrl.c_str()));

	const std::string &unix_socket_path = m_oc.options["unix_socket_path"];
	if(!unix_socket_path.empty()) {
#if defined(_WIN32)
		// Unix domain sockets are not supported on Windows. Configuration loading
		// already rejects this, so this is only defensive (e.g. direct use).
		err = "http_output: unix_socket_path is not supported on this platform";
		cleanup();
		return false;
#else
		if(!check_unix_socket_path(unix_socket_path, err)) {
			cleanup();
			return false;
		}
		// This option must never be tolerated as "not built in": silently ignoring it
		// would fall back to TCP, which is exactly what unix_socket_path prevents.
		CURLcode socket_res =
		        curl_easy_setopt(m_curl, CURLOPT_UNIX_SOCKET_PATH, unix_socket_path.c_str());
		if(socket_res != CURLE_OK) {
			err = "http_output: cannot use unix_socket_path '" + unix_socket_path +
			      "': " + std::string(curl_easy_strerror(socket_res)) +
			      " (this libcurl build may lack support for Unix domain sockets)";
			cleanup();
			return false;
		}
		falco_logger::log(falco_logger::level::INFO,
		                  "http_output: configured unix socket '" + unix_socket_path + "'");
#endif
	}

	CHECK_RES(curl_easy_setopt(m_curl, CURLOPT_USERAGENT, m_oc.options["user_agent"].c_str()));
	CHECK_RES(curl_easy_setopt(m_curl, CURLOPT_POSTFIELDSIZE, -1L));

	if(m_oc.options["insecure"] == std::string("true")) {
		CHECK_RES(curl_easy_setopt(m_curl, CURLOPT_SSL_VERIFYPEER, 0L));
		CHECK_RES(curl_easy_setopt(m_curl, CURLOPT_SSL_VERIFYHOST, 0L));
	}

	if(m_oc.options["mtls"] == std::string("true")) {
		CHECK_RES(curl_easy_setopt(m_curl, CURLOPT_SSLCERT, m_oc.options["client_cert"].c_str()));
		CHECK_RES(curl_easy_setopt(m_curl, CURLOPT_SSLKEY, m_oc.options["client_key"].c_str()));
	}

	if(!m_oc.options["ca_cert"].empty()) {
		CHECK_RES(curl_easy_setopt(m_curl, CURLOPT_CAINFO, m_oc.options["ca_cert"].c_str()));
	} else if(!m_oc.options["ca_bundle"].empty()) {
		CHECK_RES(curl_easy_setopt(m_curl, CURLOPT_CAINFO, m_oc.options["ca_bundle"].c_str()));
	} else {
		CHECK_RES(curl_easy_setopt(m_curl, CURLOPT_CAPATH, m_oc.options["ca_path"].c_str()));
	}

	if(m_oc.options["echo"] == std::string("false")) {
		// If echo==true, libcurl defaults to fwrite to stdout, ie: echoing
		CHECK_RES(curl_easy_setopt(m_curl, CURLOPT_WRITEFUNCTION, noop_write_callback));
	}

	if(m_oc.options["compress_uploads"] == std::string("true")) {
		CHECK_RES(curl_easy_setopt(m_curl, CURLOPT_TRANSFER_ENCODING, 1L));
	}

	if(m_oc.options["keep_alive"] == std::string("true")) {
		CHECK_RES(curl_easy_setopt(m_curl, CURLOPT_TCP_KEEPALIVE, 1L));
	}

	if(res != CURLE_OK && res != CURLE_NOT_BUILT_IN) {
		err = "libcurl error: " + std::string(curl_easy_strerror(res));
		return false;
	}
	return true;
}

void falco::outputs::output_http::output(const message *msg) {
	CURLcode res = curl_easy_setopt(m_curl, CURLOPT_POSTFIELDS, msg->msg.c_str());
	uint8_t curl_easy_platform_calls = 0;

	if(res == CURLE_OK) {
		do {
			res = curl_easy_perform(m_curl);
			curl_easy_platform_calls++;
		} while(res == CURLE_OPERATION_TIMEDOUT &&
		        curl_easy_platform_calls <= m_max_consecutive_timeouts);
	}

	if(res != CURLE_OK) {
		falco_logger::log(
		        falco_logger::level::ERR,
		        "libcurl failed to perform call: " + std::string(curl_easy_strerror(res)));
	}
}

void falco::outputs::output_http::cleanup() {
	curl_easy_cleanup(m_curl);
	m_curl = nullptr;
	curl_slist_free_all(m_http_headers);
	m_http_headers = nullptr;
}
