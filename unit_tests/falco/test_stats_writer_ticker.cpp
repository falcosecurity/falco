// SPDX-License-Identifier: Apache-2.0
/* Copyright (C) 2026 The Falco Authors. */

#include <gtest/gtest.h>

#include <chrono>
#include <string>
#include <thread>

#include "falco/stats_writer.h"

namespace {

bool wait_for_ticker_to_advance(stats_writer::ticker_t initial, std::chrono::milliseconds timeout) {
	const auto deadline = std::chrono::steady_clock::now() + timeout;
	while(std::chrono::steady_clock::now() < deadline) {
		if(stats_writer::get_ticker() != initial) {
			return true;
		}
		std::this_thread::sleep_for(std::chrono::milliseconds(1));
	}
	return stats_writer::get_ticker() != initial;
}

}  // namespace

TEST(stats_writer_ticker, init_ticker_starts_periodic_ticking) {
	std::string err;
	const auto initial = stats_writer::get_ticker();

	ASSERT_TRUE(stats_writer::init_ticker(20, err)) << err;
	EXPECT_TRUE(wait_for_ticker_to_advance(initial, std::chrono::seconds(2)))
	        << "the ticker did not advance after init_ticker()";

	// Park the periodic timer so it does not keep signalling subsequent tests.
	// init_ticker() replaces the timer armed by a previous call.
	std::string park_err;
	EXPECT_TRUE(stats_writer::init_ticker(60 * 60 * 1000, park_err)) << park_err;
}
