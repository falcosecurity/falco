# Per-Source Event Filter (Skip Events Before Rule Evaluation)

Tracking issue: [falcosecurity/falco#4100](https://github.com/falcosecurity/falco/issues/4100)

## Summary

This proposal introduces an optional, operator-owned `event_filter` setting in `falco.yaml` (also settable from `config.d/`). Each entry binds a condition to an event source. When the condition matches an event, Falco skips rule evaluation for that event. The check runs in `falco_engine::process_event()` right before `ruleset->run()`, after the inspector has already processed the event, so thread, fd, and container state tracking is unaffected.

The feature is opt-in. With no `event_filter` configured, behavior does not change.

## Motivation

Operators sometimes need to exclude a known-benign, high-throughput workload (for example a host monitoring agent, a log shipper, or a backup daemon) from every rule on a source. Today the available tools do not fit this case well:

- **Per-rule `exceptions`** must be repeated on every upstream and custom rule, and re-applied whenever rules are updated. Each matching rule also evaluates its own exception clauses separately for each event.
- **`base_syscalls`** works per syscall, not per process or container. Dropping state-critical syscalls (`clone`, `execve`, `close`, ...) risks desynchronizing the `libsinsp` state engine (see [#3822](https://github.com/falcosecurity/falco/issues/3822)).
- **Kernel-side filtering** was proposed in [libs#1557](https://github.com/falcosecurity/libs/issues/1557) and was not merged. It is out of scope here.

Skipping every rule for a workload is a deployment decision, which is why this proposal places it in the operator's configuration and not in a rules file (see "Alternatives considered").

## Goals

- Let an operator skip rule evaluation for events matching a condition, per event source.
- Keep `libsinsp` state consistent: the inspector still processes every event.
- Reuse the existing filter language, so the same fields available to rules are available here.
- Fail safely on invalid configuration, including on reload.
- Make the skipping observable (logging and a metric).

## Non-Goals

- Dropping events in the kernel or driver.
- Replacing per-rule `exceptions`. They remain the right tool when only one alert is noisy.
- Defining new filter syntax or fields.

## Design

### Configuration

The shape mirrors the existing `append_output` setting: a list of entries, each tied to a source.

```yaml
event_filter:
  - source: syscall
    # A match means "skip this event". Write it as a positive condition.
    condition: proc.exepath in (/usr/bin/node_exporter, /opt/monitoring/agent)
```

- `source` is required and must name a loaded event source.
- `condition` uses the filter language of that source, with the same fields rules can use.
- The setting is empty by default.

### Evaluation

1. At startup, `load_config` only parses and stores the entries. Source filter factories do not exist yet at that point.
2. Once sources are registered (after `init_falco_engine`), each condition is compiled with that source's `filter_factory`, the same factory used to compile rule conditions. Compile errors (unknown field, bad syntax, unknown source) are reported in the same way as rule errors.
3. In `falco_engine::process_event()`, after the source is resolved and before `ruleset->run()`, a compiled filter that matches causes the event to be skipped (the function returns without evaluating rules).

Because the check happens after `inspector->next()`, process, thread, fd, and container tables keep updating normally.

### Invalid configuration and reload

- **At startup:** an invalid `event_filter` entry is a fatal configuration error. Falco does not start in an unfiltered or partially filtered state.
- **On reload:** Falco already validates a reload with a dry run of the new configuration and rules before restarting (`restart_handler`). The `event_filter` entries are compiled as part of that dry run, so an invalid filter fails the dry run. No restart happens, and the running instance keeps its last valid configuration. The error is logged.

### Observability

Silent skipping is a risk, so the proposal includes:

- Logging the active filters, per source, at startup.
- A counter of events skipped by `event_filter`, per source, exposed through the existing metrics output (exact name to be agreed).

### Events never affected

The inspector processes every event before the filter runs, so state-building events (`clone`, `execve`, `procexit`, `close`, and so on) always update `libsinsp` state. Only rule evaluation and output are skipped.

## Trade-offs

1. **Blast radius.** A match silences every rule on that source: upstream rules, third-party bundles, and rules added later. This is the main reason the setting belongs to the operator and not to a rules file.
2. **Evasion.** If an excluded workload is compromised, or an attacker can imitate the attribute the filter matches on, all detections are bypassed for that activity. Filters should use hard-to-forge attributes (for example `proc.exepath` of a root-owned binary, or a container identity), not easily changed ones such as `proc.name`. The documentation should say this explicitly.
3. **Reduced visibility.** Operators lose alerts for matching events with no per-rule trace. Startup logging and the skipped-events counter are meant to keep this auditable.
4. **Cost for events that do not match.** Every event of the configured source pays for one extra filter evaluation. The benefit exists only when the filter matches often enough. The benchmark plan measures this cost directly.
5. **Interaction with other features.** The filter runs before `rule_matching` and before per-rule `exceptions`. A skipped event is never seen by either.

## Alternatives considered

- **A rules-file construct (a "global exception").** Rejected. A rules file can come from a third-party bundle in `rules.d/`, and it could silence every rule on a source without the operator choosing that.
- **Per-rule `exceptions` only.** Still recommended when a single alert is noisy. It does not scale to excluding a workload from hundreds of rules.
- **Kernel-side filtering.** Higher potential savings, but it needs driver changes, an agreed state-safety model, and kernel-compatibility work. See [libs#1557](https://github.com/falcosecurity/libs/issues/1557).
- **`base_syscalls`.** Coarse (whole syscalls) and unsafe for state-critical events.

## Benchmark plan

The goal is to measure both the benefit and the cost of the extra check.

**Workloads**

- **W1, filter rarely matches:** a steady, syscall-heavy workload where the filter condition never (or almost never) matches. This isolates the per-event cost of the added check.
- **W2, filter often matches:** a workload dominated by events the filter skips. This shows the maximum benefit.
- **W3, idle baseline.**

**Configurations**, each run with `rule_matching: first` and `rule_matching: all`:

- No filter (baseline).
- Equivalent per-rule `exceptions` on the loaded rules.
- The global `event_filter`.

**Method and metrics**

- Replay a fixed `.scap` capture for repeatable runs, and repeat on a live system.
- Record Falco CPU usage, events per second, kernel and userspace drops, and rule evaluations (using the existing metrics options such as `rules_counters_enabled`).
- Run each case multiple times and report the median and the spread, together with the kernel, hardware, and Falco commit.

## Implementation sketch

- `userspace/falco/configuration.{h,cpp}`: parse and store `event_filter` entries.
- `userspace/engine/falco_source.h` / `falco_engine.{h,cpp}`: hold a compiled filter per source, and check it in `process_event()` before `ruleset->run()`.
- `userspace/falco/app/actions/`: compile the filters once sources are registered, and report errors.
- `falco.yaml`: document the new option.
- Metrics: add the skipped-events counter.

## Test plan

- Unit tests in `unit_tests/engine/`: a matching event is skipped, a non-matching event is evaluated, and the behavior is correct under both `rule_matching` values.
- Config tests: valid and invalid entries, unknown source, unknown field, and `config.d/` override.
- Reload: an invalid filter fails the dry run and does not restart.
- State safety: the inspector state is updated for skipped events (a rule on a later event sees the correct process tree).

## Open questions

1. When the same source appears in several entries (for example across `config.d/` files), should the conditions be OR-combined, or should the last definition win?
2. If an entry names a source that is not enabled in the current run (for example a plugin source that is not loaded), should this be an error or a warning?
3. Naming of the setting and of the metric.
4. Which stage of the features adoption policy this feature should start in.
