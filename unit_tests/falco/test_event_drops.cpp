// SPDX-License-Identifier: Apache-2.0
/* Copyright (C) 2026 The Falco Authors. */

#include <gtest/gtest.h>

#include "falco/event_drops.h"

#include <cmath>
#include <cstdint>
#include <memory>

TEST(event_drops, simulated_drop_on_idle_engine_keeps_ratio_finite) {
	scap_stats delta{};
	// An idle engine reports no events and no drops in the stats window.
	delta.n_evts = 0;
	delta.n_drops = 0;

	count_simulated_drop(delta);

	// The simulated drop belongs to both counters, as documented for n_evts.
	EXPECT_EQ(delta.n_evts, 1u);
	EXPECT_EQ(delta.n_drops, 1u);

	// Assert the helper that process_event() uses, not a hand-computed ratio.
	const double ratio = drop_ratio(delta);
	EXPECT_TRUE(std::isfinite(ratio));
	EXPECT_DOUBLE_EQ(ratio, 1.0);
}

namespace {

class injected_stats_inspector : public sinsp {
public:
	void get_capture_stats(scap_stats *stats) const override { *stats = m_stats; }

	scap_stats m_stats{};
};

class timestamped_evt : public sinsp_evt {
public:
	explicit timestamped_evt(uint64_t ts): m_ts(ts) {}

	uint64_t get_ts() const override { return m_ts; }

private:
	uint64_t m_ts;
};

class observable_drop_mgr : public syscall_evt_drop_mgr {
public:
	uint64_t num_detected_drops() const { return m_num_syscall_evt_drops; }

	uint64_t num_actions() const { return m_num_actions; }

	double threshold() const { return m_threshold; }
};

}  // namespace

TEST(event_drops, process_event_keeps_documented_simulated_drop_behavior) {
	auto inspector = std::make_shared<injected_stats_inspector>();
	inspector->m_stats = scap_stats{};  // Idle engine: no events and no drops.

	observable_drop_mgr mgr;
	mgr.init(inspector, nullptr, {syscall_evt_drop_action::DISREGARD}, 0.0, 1000.0, 1000.0, true);
	// Simulated drops force the threshold to zero, so the configured action must
	// still be emitted on an idle engine, with a finite ratio of 1.0.
	EXPECT_DOUBLE_EQ(mgr.threshold(), 0.0);

	timestamped_evt first(ONE_SECOND_IN_NS);
	timestamped_evt second(3 * ONE_SECOND_IN_NS);
	ASSERT_TRUE(mgr.process_event(inspector, &first));
	ASSERT_TRUE(mgr.process_event(inspector, &second));

	EXPECT_EQ(mgr.num_detected_drops(), 1u);
	EXPECT_EQ(mgr.num_actions(), 1u);
}
