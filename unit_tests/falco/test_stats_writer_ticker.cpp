// SPDX-License-Identifier: Apache-2.0
/* Copyright (C) 2026 The Falco Authors. */

#include <gtest/gtest.h>

#include <chrono>
#include <string>
#include <thread>

#include "falco/stats_writer.h"

namespace {

using clock = std::chrono::steady_clock;

bool wait_for_ticker_change(stats_writer::ticker_t initial,
                            std::chrono::milliseconds timeout,
                            stats_writer::ticker_t& changed) {
	const auto deadline = clock::now() + timeout;
	while(clock::now() < deadline) {
		changed = stats_writer::get_ticker();
		if(changed != initial) {
			return true;
		}
		std::this_thread::sleep_for(std::chrono::milliseconds(1));
	}
	changed = stats_writer::get_ticker();
	return changed != initial;
}

class ticker_timer_guard {
public:
	~ticker_timer_guard() { stats_writer::stop_ticker(); }
};

}  // namespace

TEST(stats_writer_ticker, init_ticker_starts_periodic_ticking_at_configured_interval) {
	constexpr auto interval = std::chrono::milliseconds(100);
	std::string err;
	ticker_timer_guard guard;
	const auto initial = stats_writer::get_ticker();

	ASSERT_TRUE(stats_writer::init_ticker(interval.count(), err)) << err;

	stats_writer::ticker_t first = initial;
	ASSERT_TRUE(wait_for_ticker_change(initial, std::chrono::seconds(2), first))
	        << "the ticker did not advance after init_ticker()";
	const auto first_at = clock::now();

	stats_writer::ticker_t second = first;
	ASSERT_TRUE(wait_for_ticker_change(first, std::chrono::seconds(2), second))
	        << "the ticker did not advance a second time";
	const auto elapsed = clock::now() - first_at;

	EXPECT_GE(elapsed, interval / 2) << "ticker advanced faster than the configured interval";
	EXPECT_LE(elapsed, std::chrono::milliseconds(600))
	        << "ticker advanced slower than the configured interval";
}

TEST(stats_writer_ticker, stop_ticker_halts_periodic_ticking) {
	std::string err;
	ticker_timer_guard guard;
	ASSERT_TRUE(stats_writer::init_ticker(50, err)) << err;

	stats_writer::ticker_t tick = stats_writer::get_ticker();
	ASSERT_TRUE(wait_for_ticker_change(tick, std::chrono::seconds(2), tick))
	        << "the ticker did not start";

	stats_writer::stop_ticker();
	const auto stopped = stats_writer::get_ticker();
	std::this_thread::sleep_for(std::chrono::milliseconds(300));
	EXPECT_EQ(stats_writer::get_ticker(), stopped) << "ticker advanced after metrics shut down";
}
