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
#include <falco/outputs_http.h>

#include <algorithm>
#include <cctype>
#include <memory>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#include <zlib.h>

namespace {

std::string to_lower(std::string s) {
	std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) { return std::tolower(c); });
	return s;
}

// Minimal HTTP server accepting a single request and recording its raw headers and body.
// A raw socket is used instead of an HTTP library so that the headers are observed exactly as
// sent (duplicates, case), and so that a gzip body is not rejected or decoded by the server.
class capture_server {
public:
	capture_server() {
		m_fd = socket(AF_INET, SOCK_STREAM, 0);
		sockaddr_in addr{};
		addr.sin_family = AF_INET;
		addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
		addr.sin_port = 0;
		socklen_t len = sizeof(addr);
		if(m_fd < 0 || bind(m_fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0 ||
		   listen(m_fd, 1) != 0 ||
		   getsockname(m_fd, reinterpret_cast<sockaddr*>(&addr), &len) != 0) {
			throw std::runtime_error("cannot start the capture server");
		}
		m_port = ntohs(addr.sin_port);
		m_thread = std::thread([this] { serve_one(); });
	}

	~capture_server() {
		if(m_thread.joinable()) {
			m_thread.join();
		}
		close(m_fd);
	}

	std::string url() const { return "http://127.0.0.1:" + std::to_string(m_port) + "/"; }

	// Wait for the request to be served.
	void wait() { m_thread.join(); }

	// Values of all the headers with this exact (case-sensitive) name.
	std::vector<std::string> header_values(const std::string& name) const {
		std::vector<std::string> values;
		for(const auto& h : headers) {
			if(h.first == name) {
				values.push_back(h.second);
			}
		}
		return values;
	}

	std::vector<std::pair<std::string, std::string>> headers;
	std::string body;

private:
	void serve_one() {
		pollfd pfd{m_fd, POLLIN, 0};
		if(poll(&pfd, 1, 5000) <= 0) {
			return;
		}
		int c = accept(m_fd, nullptr, nullptr);
		if(c < 0) {
			return;
		}

		std::string data;
		char buf[4096];
		size_t header_end;
		while((header_end = data.find("\r\n\r\n")) == std::string::npos) {
			ssize_t n = recv(c, buf, sizeof(buf), 0);
			if(n <= 0) {
				close(c);
				return;
			}
			data.append(buf, n);
		}

		// Skip the request line.
		size_t content_length = 0;
		size_t pos = data.find("\r\n") + 2;
		while(pos < header_end) {
			size_t eol = data.find("\r\n", pos);
			std::string line = data.substr(pos, eol - pos);
			pos = eol + 2;
			size_t colon = line.find(':');
			std::string name = line.substr(0, colon);
			std::string value = line.substr(colon + 1);
			value.erase(0, value.find_first_not_of(' '));
			if(to_lower(name) == "content-length") {
				content_length = std::stoul(value);
			}
			headers.emplace_back(name, value);
		}

		body = data.substr(header_end + 4);
		while(body.size() < content_length) {
			ssize_t n = recv(c, buf, sizeof(buf), 0);
			if(n <= 0) {
				break;
			}
			body.append(buf, n);
		}

		const std::string response =
		        "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
		send(c, response.data(), response.size(), 0);
		close(c);
	}

	int m_fd = -1;
	uint16_t m_port = 0;
	std::thread m_thread;
};

std::string gunzip(const std::string& in) {
	z_stream zs{};
	// 15 + 16: expect a gzip header.
	if(inflateInit2(&zs, 15 + 16) != Z_OK) {
		throw std::runtime_error("inflateInit2 failed");
	}
	zs.next_in = reinterpret_cast<Bytef*>(const_cast<char*>(in.data()));
	zs.avail_in = static_cast<uInt>(in.size());
	std::string out;
	char buf[4096];
	int ret;
	do {
		zs.next_out = reinterpret_cast<Bytef*>(buf);
		zs.avail_out = sizeof(buf);
		ret = inflate(&zs, Z_NO_FLUSH);
		out.append(buf, sizeof(buf) - zs.avail_out);
	} while(ret == Z_OK);
	inflateEnd(&zs);
	if(ret != Z_STREAM_END) {
		throw std::runtime_error("invalid gzip payload");
	}
	return out;
}

const std::string payload = R"({"output":"test alert","priority":"Warning"})";

falco::outputs::config base_config(const std::string& url) {
	falco::outputs::config oc;
	oc.name = "http";
	oc.options["url"] = url;
	oc.options["user_agent"] = "falcosecurity/falco";
	oc.options["insecure"] = "false";
	oc.options["echo"] = "false";
	oc.options["ca_cert"] = "";
	oc.options["ca_bundle"] = "";
	oc.options["ca_path"] = "/etc/ssl/certs";
	oc.options["mtls"] = "false";
	oc.options["client_cert"] = "";
	oc.options["client_key"] = "";
	oc.options["client_key_password"] = "";
	oc.options["compression"] = "none";
	oc.options["compress_uploads"] = "false";
	oc.options["keep_alive"] = "false";
	oc.options["max_consecutive_timeouts"] = "0";
	return oc;
}

// Send `payload` with the given configuration and wait for the server to receive it.
void send_payload(capture_server& server, const falco::outputs::config& oc) {
	std::unique_ptr<falco::outputs::abstract_output> output =
	        std::make_unique<falco::outputs::output_http>();
	std::string err;
	ASSERT_TRUE(output->init(oc, false, "test-host", true, err)) << err;
	falco::outputs::message msg{};
	msg.msg = payload;
	output->output(&msg);
	output->cleanup();
	server.wait();
}

}  // namespace

TEST(OutputsHttp, default_request) {
	capture_server server;
	send_payload(server, base_config(server.url()));

	EXPECT_EQ(server.body, payload);
	EXPECT_EQ(server.header_values("Content-Type"), std::vector<std::string>{"application/json"});
	EXPECT_TRUE(server.header_values("Content-Encoding").empty());
	EXPECT_TRUE(server.header_values("Authorization").empty());
}

TEST(OutputsHttp, gzip_compression) {
	capture_server server;
	auto oc = base_config(server.url());
	oc.options["compression"] = "gzip";
	send_payload(server, oc);

	EXPECT_EQ(server.header_values("Content-Encoding"), std::vector<std::string>{"gzip"});
	EXPECT_EQ(server.header_values("Content-Length"),
	          std::vector<std::string>{std::to_string(server.body.size())});
	EXPECT_NE(server.body, payload);
	EXPECT_EQ(gunzip(server.body), payload);
}

TEST(OutputsHttp, auth_basic) {
	// Cover the 3 base64 padding cases.
	const std::vector<std::pair<std::pair<std::string, std::string>, std::string>> cases = {
	        {{"user", "pass"}, "dXNlcjpwYXNz"},  // 9 bytes, no padding
	        {{"a", "bc"}, "YTpiYw=="},           // 4 bytes
	        {{"ab", "cd"}, "YWI6Y2Q="},          // 5 bytes
	};
	for(const auto& c : cases) {
		capture_server server;
		auto oc = base_config(server.url());
		oc.options["auth.type"] = "basic";
		oc.options["auth.basic.username"] = c.first.first;
		oc.options["auth.basic.password"] = c.first.second;
		send_payload(server, oc);

		EXPECT_EQ(server.header_values("Authorization"),
		          std::vector<std::string>{"Basic " + c.second});
	}
}

TEST(OutputsHttp, auth_bearer) {
	capture_server server;
	auto oc = base_config(server.url());
	oc.options["auth.type"] = "bearer";
	oc.options["auth.bearer.token"] = "tok";
	send_payload(server, oc);

	EXPECT_EQ(server.header_values("Authorization"), std::vector<std::string>{"Bearer tok"});
}

TEST(OutputsHttp, auth_api_key) {
	capture_server server;
	auto oc = base_config(server.url());
	oc.options["auth.type"] = "api_key";
	oc.options["auth.api_key.header"] = "X-API-Key";
	oc.options["auth.api_key.value"] = "key";
	send_payload(server, oc);

	EXPECT_EQ(server.header_values("X-API-Key"), std::vector<std::string>{"key"});
	EXPECT_TRUE(server.header_values("Authorization").empty());
}

TEST(OutputsHttp, custom_headers) {
	capture_server server;
	auto oc = base_config(server.url());
	oc.options["auth.type"] = "bearer";
	oc.options["auth.bearer.token"] = "tok";
	oc.options["header.X-Custom"] = "value";
	// Replaces the generated header with the same name.
	oc.options["header.Content-Type"] = "text/csv";
	// Names are case-insensitive: replaces the generated `Authorization` header.
	oc.options["header.authorization"] = "Custom other";
	send_payload(server, oc);

	EXPECT_EQ(server.header_values("X-Custom"), std::vector<std::string>{"value"});
	EXPECT_EQ(server.header_values("Content-Type"), std::vector<std::string>{"text/csv"});
	EXPECT_TRUE(server.header_values("Authorization").empty());
	EXPECT_EQ(server.header_values("authorization"), std::vector<std::string>{"Custom other"});
}

TEST(OutputsHttp, custom_headers_empty_value_removes_header) {
	capture_server server;
	auto oc = base_config(server.url());
	oc.options["header.content-type"] = "";
	send_payload(server, oc);

	for(const auto& h : server.headers) {
		EXPECT_NE(to_lower(h.first), "content-type");
	}
	EXPECT_EQ(server.body, payload);
}

TEST(OutputsHttp, compress_uploads_legacy_behavior) {
	// Only asks for a compressed response, the request body is not compressed.
	capture_server server;
	auto oc = base_config(server.url());
	oc.options["compress_uploads"] = "true";
	send_payload(server, oc);

	EXPECT_EQ(server.body, payload);
	EXPECT_TRUE(server.header_values("Content-Encoding").empty());
	EXPECT_FALSE(server.header_values("TE").empty());
}
