# CLI parity fixtures

Expected files under each case's `expected/` directory are the output of the Explorer at tag
`v0.6.2` on the command line, fixture inputs, and test-only injections recorded here. They are not
produced by a later tree.

Run one case with:

```text
python tests/cli_parity_replay.py <source-root> <fixture-root> <case-id> <result-root>
```

`<fixture-root>` is this directory. The helper copies it to a private work directory for the case
and deletes only output files that case creates there. It prepends `<source-root>/src` to
`sys.path` and imports Explorer from that tree. The run stops when the source root has no Explorer
package, or when the imported module file is outside that source root. It then calls that tree's
`cli.app` through Typer's `CliRunner` with `color=False`. The process environment is
`COLUMNS=100000`, `TERMINAL_WIDTH=80`, `TERM=dumb`, and `NO_COLOR=1`. `COLUMNS` is wider than any
filesystem path, so no path wraps. `TERMINAL_WIDTH` keeps Typer's help panels 80 columns wide.
Relative paths below are relative to this directory.

Before a byte comparison, only exact recorded strings are replaced: the resolved `scan/out`
directory becomes `scan/out` and the resolved fixture directory becomes `.`. The resolved
`replay-trace` input stored in `meta.replay_trace.source_path` (and the same absolute string in the
HTML report) becomes `replay-trace/input.trace`. On `scan` standard error, the wall-clock `Started`
value becomes `1970-01-01 00:00:00Z`. No line is joined. The `replay-trace` `--output` path is not
rewritten. `schema_version` is not rewritten.

## Observed differences

`expected/` is the released output. The current tree matches that output for every case except
`scan`, `replay-trace`, and `browse`. Those three keep the released files unchanged and commit the
unified diff under `recorded-difference/`. That diff is not a replacement expected file. The parity
test is an expected failure while the diff is unchanged, and a failure when the diff changes. JSON
and standard error diffs are stored as text. HTML diffs are stored as
`diff_lines` JSON because the report text contains trailing spaces; the test joins those lines with
newlines before comparing.

`scan` `artifact.json`: `schema_version` is `2.3` in the released file and `2.5` on the current
tree, and the bundled profile gains `api_revision_raw` `"1"` and `api_version_raw` `"1"`.
`scan` `artifact.html` carries those artifact fields, adds a `.status-only` style, and uses the
current report script.
`scan` standard error: the first line is `helianthus-vrc-explorer v0.6.2` in the released file and
`helianthus-vrc-explorer v0.7.0` on the current tree. No other line differs.

`replay-trace` `artifact.json`: `meta.replay_trace.source_path` is `replay-trace/input.trace` on
both sides. `schema_version` is `2.3` in the released file and `2.5` on the current tree.
`myvaillant_name` `circuit_circuit_type` on the released file is `register_name`
`circuit_circuit_type` on the current tree. `artifact.html` carries those fields, the
`.status-only` style, and the current report script.

`browse` `handoff.json`: `schema_version` is `2.3` in the released file and `2.5` on the current
tree. Register `0x0035` changes type `HTI` to `TIME_HMS_U8X3` and gains `codec_migration`.
Register `0x00da` changes type `HDA:3` to `DATE_DMY_U8X3` and gains `codec_migration`. Exit status
and standard output match for all three cases. Standard error matches for `replay-trace` and
`browse`.

## `scan`

```text
scan
```

Injection: replace `cli._collect_scan_setup` with a function that returns
`ScanSetup(preset="recommended", planner_ui="disabled", dry_run=True, output_dir=Path("scan/out"))`.
No `--transport` value is passed. Compared files: exit status, standard output, standard error,
`artifact.json`, and `artifact.html`.

## `replay-trace`

```text
replay-trace replay-trace/input.trace --output replay-trace/replay.json
```

Input: `replay-trace/input.trace`. Compared files: exit status, standard output, standard error,
`artifact.json`, and `artifact.html`.

## `discover`

```text
discover
```

Injection: replace `cli.EbusdTcpTransport` with the fixture transport in `discover/transport.json`.
Its `session` is a context manager. `command_lines` returns the recorded info lines after `{role}`
is replaced with the ASCII decoding of `role_hex`. `send_proto` honors `expect_response` and
returns the recorded identification payload or `b509` chunk. `send` returns the recorded response
bytes or raises `TransportTimeout` when the outcome says so. A request with no recorded outcome is
logged as unmatched and raises `TransportTimeout`. Compared files: exit status, standard output,
standard error, and `request_log.json`.

## `browse`

```text
browse
```

Input: `browse/demo_browse.json`. Injection: construct `cli.Console` with `force_terminal=True`,
replace `run_artifact_open_modal` so it returns `Path("browse/demo_browse.json")`, and replace
`run_browse_from_artifact` so it records the artifact, `allow_write`, and `artifact_path`.
Compared files: exit status, standard output, standard error, and `handoff.json`.

## `b524`

```text
b524 --help
```

No transport. Compared files: exit status, standard output, and standard error.

## `b524-apply-operation`

```text
b524 apply-operation --plan apply-operation/timer_edit.json
```

Input: `apply-operation/timer_edit.json`. `--execute` is not passed. Injection:
`commands.b524._make_transport` raises if called. Compared files: exit status, standard output,
and standard error.

## `b524-read-timer`

```text
b524 read-timer --channel dhw --weekday 0
```

Injection: `commands.b524._make_transport` returns the fake in `b524-read-timer/transport.json`.
The fake's `send_proto` answers the `0704` identification from `device_id`, and
`send_with_attempt_hook` returns `reply_hex`. Compared files: exit status, standard output, and
standard error.

## `b524-read-event`

```text
b524 read-event --profile zone --instance 2 --address 1 --weekday-code 0xff
```

Injection: `b524-read-event/transport.json`, same fake as `b524-read-timer`. Compared files: exit
status, standard output, and standard error.

## `b524-read-event-setpoint`

```text
b524 read-event-setpoint --profile dhw --address 1 --weekday-code 0
```

Injection: `b524-read-event-setpoint/transport.json`, same fake as `b524-read-timer`. Compared
files: exit status, standard output, and standard error.

## `b524-read-vr91`

```text
b524 read-vr91
```

Injection: `b524-read-vr91/transport.json`, same fake as `b524-read-timer`. Compared files: exit
status, standard output, and standard error.

## `b524-preview-write-timer`

```text
b524 preview-write-timer --channel dhw
```

Injection: `commands.b524._make_transport` raises if called. Compared files: exit status, standard
output, and standard error.

## `b524-preview-set-event`

```text
b524 preview-set-event --profile system --instance 0 --address 1 --weekday-code 0 --value 0xff --value 1 --value 2 --value 3 --value 4 --value 5 --value 6
```

Injection: `commands.b524._make_transport` raises if called. Compared files: exit status, standard
output, and standard error.

## `b524-preview-set-event-setpoint`

```text
b524 preview-set-event-setpoint --profile system --instance 0 --address 1 --weekday-code 0 --value 0xff --value 1 --value 2 --value 3 --value 4 --value 5 --value 6
```

Injection: `commands.b524._make_transport` raises if called. Compared files: exit status, standard
output, and standard error.
