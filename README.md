# helianthus-vrc-explorer

[![CI](https://github.com/Project-Helianthus/helianthus-vrc-explorer/actions/workflows/ci.yml/badge.svg)](https://github.com/Project-Helianthus/helianthus-vrc-explorer/actions/workflows/ci.yml)

Helianthus VRC Explorer is a professional CLI tool for scanning **Vaillant VRC-series heating regulators/controllers** (e.g. VRC 700/720) via eBUS (B5 24 / B524 GetExtendedRegisters). It focuses on safe, read-oriented discovery and produces a high-quality JSON artifact.

This repository has **no relation to VRChat**.

## Goals
- Scan VRC regulators using the B524 protocol family (groups, instances, registers).
- Provide a polished terminal experience (rich formatting, progress, summaries).
- Produce complete JSON artifacts with metadata.
- Keep non-code assets (CSV/JSON fixtures, schemas) as editable data files, not hardcoded into Python.
- CI-gated development: lint + format + tests for every PR.

## Non-goals (for now)
- Shipping a full Home Assistant integration from this repository.
- Writing to devices by default. Any write/control functionality must be explicit and reviewed.

## Prerequisites
You need a working eBUS stack before this tool can talk to a regulator:

`Vaillant VRC regulator on eBUS` -> `eBUS adapter` -> `ebusd daemon` -> `helianthus-vrc-explorer`

Minimum setup:
- A supported eBUS-to-host adapter (hardware), wired to your eBUS.
- `ebusd` installed, running, and reachable over TCP (defaults to `127.0.0.1:8888`).
- `ebusd` must have the `hex` command enabled (`--enablehex`), since this tool uses raw telegram exchange.
- Network reachability from the machine running this tool to the `ebusd` TCP endpoint.

## Who Is This For?
- Home automation users and integrators who already have `ebusd` working and want a **safe, read-first** register explorer.
- Contributors reverse-engineering Vaillant VRC-series behavior and building mappings/decoders from real scans.

## Quick start
```bash
python -m helianthus_vrc_explorer scan --preset recommended
```

`--preset` is optional. In an interactive terminal, omitting it opens the scan
setup modal, where the user selects a preset and reviews destination, output,
fixture, trace, dump, enrichment, planner, privacy, and other scan settings.
In a non-interactive terminal, supply an explicit preset to use the default
setup. The scan command keeps only adapter connection options
(`--transport`, `--host`, `--port`, and `--source-address`) plus `--preset`.

Key scan UX flags:
- `--transport`: adapter protocol (`tcp`, `ens`, or `enh`).
- `--host` and `--port`: connection endpoint.
- `--source-address`: enhanced adapter initiator address.
- `--preset`: optional startup preset; omitted values are selected visually.

Contributors can verify the installed CLI, packaged data, and sanitized B524 replay inputs without
hardware by following the [offline acceptance card](docs/offline-acceptance.md).
Command-by-command comparisons with the released Explorer are listed under
[CLI parity on replay fixtures](docs/offline-acceptance.md#cli-parity-on-replay-fixtures).

Namespace contract for implementers:
- [Shared evidence contract for 0.7](docs/shared-evidence-contract.md)
- [Reading evidence grades in Explorer](docs/evidence-grades.md): distinguish Proven, Hypothesis and Unknown from codec qualification, profile matching and acquisition state.
- Stable B524 namespace invariants (identity, discovery authority, constraint scope, artifact keys, fixture compatibility): [public B524 namespace invariants](https://github.com/Project-Helianthus/helianthus-docs-ebus/blob/main/architecture/b524-namespace-invariants.md)
- VRC Explorer's BASV0 profile, codec-provenance rules and sanitized fixture layout: [BASV0 metadata in VRC Explorer 0.6.2](docs/basv0-metadata.md)
- This README remains user-facing; invariant-level semantics are documented in the public eBUS documentation once implementation behavior is stable.

The scan setup modal owns movable scan and browse choices. It shows preset
descriptions before starting, records the selected scope and actual requests,
and keeps custom scope in the visual planner. `browse` has no public arguments:
it opens a visual artifact picker, and a live connection remains an explicit
Browser action.

If transport setup fails, scan reports a concise error and exits nonzero without a traceback. In an interactive TTY, the retry dialog applies to explicit Enhanced/ENS and custom endpoints as well as the default endpoint; you can adjust protocol/host/port or cancel. Once scanning starts, transport failure does not reopen this setup dialog or restart the scan.

Transport note:
- Default discovery reads the bounded OP00 `ReadSystemInformation` identifiers `0x0000..0x0011`. These are system-information identifiers, not group numbers. The artifact preserves `identifier`, snake-case `name`, finite `value` or `null`, and `raw_hex` for each response.
- OP00 `0x0000` (`circuit_count`) reports supported circuit capacity; OP00 `0x0001` (`zone_count`) reports supported zone capacity. These wire names are retained, but the values are not configured-instance counts or II allocations. Every candidate slot requires its own presence predicate, and positive capacity does not stop discovery after a quota of successful probes. Virtual native hot water at OP02/GG02/II09 is independent of heating-circuit capacity. Missing or invalid capacity retains the bounded profile fallback rather than claiming completeness.
- On `ebusd-tcp`, `ERR: timeout`, `ERR: arbitration lost`, `ERR: SYN received`, and `ERR: wrong symbol received` now trigger a fixed 5-second quiet backoff before retry so the bus can settle.
- On `ebusd-tcp`, `ERR: no signal` now triggers a fixed 15-second quiet backoff before retry so the eBUS side can recover instead of being polled aggressively.
- These backoffs stay fixed. Only a final wait that would outlast the operation's elapsed budget (below) is shortened to the time that remains; when that wait ends, the operation stops without another attempt.
- Each logical transport operation has one finite elapsed budget, `max_command_s`: 30 seconds by default for both `ebusd-tcp` and Enhanced TCP. It is a transport configuration field, not a CLI flag, and it has no unlimited setting. One B524 read, protocol telegram, ebusd command, or Enhanced INFO request is one operation. Its budget starts on entry, including any wait for the Enhanced transport lock. Its attempts, reconnects, backoff, arbitration, framing, and response reads share that budget; a retry or reconnect never renews it, and the next independent operation starts a new one. The budget is spent when the remaining time reaches zero. From then on no request, retry, or reconnect begins, and a reply that completes at the deadline is discarded instead of recorded. Opening a persistent session (connect, plus INIT on Enhanced TCP) has its own budget and does not use up a later request's budget.
- Four limits stay separate. The elapsed budget applies per operation. Shorter phase limits such as `timeout_s` still apply and can only be shortened by the remaining budget. Retry and reconnect counts stay finite, and their retry-safety checks still decide whether an attempt may be repeated. The optional scan request budget counts admitted request attempts across the scan; it is not a duration. An operation ends at whichever comes first, its elapsed budget or its attempt-count limit. A new operation's fresh budget does not reset the scan request budget, and there is no scan-wide deadline.
- The elapsed budget covers waits that the transport controls. It cannot interrupt DNS resolution, caller hooks, trace-file I/O, OS scheduling, or libraries that ignore timeouts. The transport checks expiry before and after such calls, so a call that returns late cannot start another phase or become accepted evidence. The public [Explorer request-deadline contract](https://github.com/Project-Helianthus/helianthus-docs-ebus/blob/main/development/vrc-explorer-request-deadlines.md) documents this behavior and its limits. It is a software budget, not a native, physical, or real-time timing guarantee.
- On Enhanced TCP, recoverable socket/session failures reconnect and retry the same recognized read. Automatic retransmission is restricted to recognized reads; ambiguous writes and adapter host errors are not retried. Per-transaction retry/reconnect limits remain bounded and independent of optional scan budgets.
- Enhanced TCP also applies its transport retry and recovery policy to the exact read-only B509 identity selectors `24h`–`27h`. Arbitration loss retries the affected fragment; the application does not resend the complete identity sequence. A definitive NACK leaves optional model/serial enrichment unavailable while retaining valid `07/04` device and firmware identity, so scanning can continue. Neighboring selectors and payload shapes are not admitted by this read allowlist.
- Exhausted socket, connection, or INIT recovery saves an incomplete artifact with `incomplete_reason="transport_recovery_exhausted"`, the pending selector, sanitized cause/phase/retry/reconnect counts, and recent request evidence. An exhausted elapsed budget uses the same path with cause `timeout` and phase `transaction`; its counts are the request attempts actually admitted (possibly zero) and the reconnects actually begun. Completed observations remain available; remaining selectors are not converted into generic errors. The pending selector stays unknown: a timeout does not prove absence, unsupported capability, or whether a write took effect, and recognized writes are never resent. A failure tag in HTML is concise; detailed diagnostics remain in JSON and the trace.
- On Enhanced TCP, SYN (`0xAA`) before command ACK is reported as `command_not_acknowledged_before_syn`. Recognized reads receive one retry with fresh arbitration on the same connection; this outcome alone does not trigger TCP reconnect or prove arbitration loss, selector absence, or unsupported capability. Exhaustion preserves the responsive session and records the attempts and unexpected symbol. The [Enhanced adapter contract](https://github.com/Project-Helianthus/helianthus-docs-ebus/blob/main/protocols/enh.md) defines raw SYN separately from escaped payload data.
- Enhanced TCP sends and receives raw eBUS wire symbols. The client expands logical `0xA9` and `0xAA` bytes inside telegram data or CRC fields to `A9 00` and `A9 01`, decodes those pairs in responses, and keeps ACK, NACK, and the final SYN as raw structural symbols.
- A malformed command ACK that persists after bounded retries and successful session reconnection is a per-read protocol failure. Discovery continues to later selectors and the planner. JSON retains the unexpected byte and attempt counts; failed availability probes have `present=null` and `availability_qualification="unknown"`. Unknown instances are excluded from the scan plan, and coverage reports incomplete instance qualification. This failure does not establish that an instance is absent or unsupported.
- Legacy group-directory artifacts and old TT constraint interpretations remain viewable but are explicitly unqualified. They do not define group semantics, value codecs, or a complete parameter-description contract.
- Discovery probes and coverage rows are ordered by operation, then ascending GG: OP02 first, OP06 second. Each row reports its own operation-specific RR limit. OP02/GG00 has RR_max=0x00FF in built-in presets; OP02/GG08 is labelled DeltaT.
- The Browser tree follows the final planner selection and shows confirmed-present instances only; deselected groups are omitted and absent/unknown probes remain in the artifact. OP06 device selectors use II01..08. OP02 circuits use II01..09, with virtual native hot water at II09 after the eight heating circuits.
- Replay JSON retains observed registers above a current scheduling ceiling. Browser and HTML apply current System RR bounds, so historical System RR above `0x00FF` remains in JSON and trace evidence only.
- Both planners show informational OP00 values for groups with matching system information, with `capacity=N` for circuits and zones. Local and remote headings identify the namespace; obsolete type and duplicate namespace columns are omitted. Zero values remain visible, missing or invalid values render `—`, and aggregate information stays in the top summary. These display values leave instance discovery and selection unchanged.
- Both planners expose the native OP02 group inventory and all named OP06 families, including groups with no detected instances. `unprobed` is distinct from a completed probe with zero present slots. Unknown RR windows require an explicit ceiling or register list/range; use the II editor to select exploratory slots. OP02/GG0A remains `Unknown`.
- Discovery output and both planners show inclusive II_min/II_max per operation/group, independently of observed present instances. Artifacts retain both bounds. Local circuit discovery retains an active visible zero-valued RR0002 response instead of treating the numeric zero alone as absence; hidden zero-valued slots remain outside the present-instance view.
- Instance availability is namespace-specific. Dual-namespace radio groups (`0x09`, `0x0A`) are discovered independently per opcode namespace instead of sharing remote results across local and remote.
- Artifacts retain the availability contract plus raw per-slot probe evidence under `availability_contract` and `availability_probes`, including the opcode `0x06` generic header block (`RR=0x0001..0x0004`) used for remote namespace occupancy.
- Empty ACK / 0-byte B524 register replies are preserved as `response_state="empty_reply"` (rendered as “empty reply / dormant”), not as transport errors.
- B524 register replies expose profile-scoped attribute hints: bit 0 hints visibility, bit 1 hints writability. They do not establish User/Installer roles or persistence. Older artifacts retain their historical labels, displayed as unqualified interpretations.
- OP `0x06` register-map fallbacks include a generic device header for `RR=0x0001..0x0004`, but BASV2 heat-source inventory is 1-indexed on `GG=0x01` (primary / type 1) and `GG=0x02` (secondary / type 2). `GG=0x00` is local-only on BASV2.
- GG `0x09` is intentionally dual-use: local/control semantics on `0x02`, remote radio-device semantics on `0x06`.
- Scanner annotations include the integer sentinel `0x7FFFFFFF` as `value_display="sentinel_invalid_i32 (0x7FFFFFFF)"` when decoded in integer contexts.
- Unknown groups are namespace-classified from live opcode responsiveness evidence. There is no implicit unknown-group `[0x02, 0x06]` fallback.
- Contextual enum annotations are local-namespace scoped: group `0x02` local (`0x02`) register context never relabels remote (`0x06`) entries.
- Canonical namespace identity is always an opcode hex key (`0x02`, `0x06`, ...). Labels like `local`/`remote` are presentation metadata only.
- Browse UI, CLI summary, and HTML report derive namespace labels from opcode identity and render them as qualified displays (for example `Local (0x02)`, `Remote (0x06)`).
- Legacy artifacts that still carry mixed opcodes inside a single non-dual group are rendered per-namespace in browse/report surfaces to prevent local/remote intermixing and override bleed.
- Persisted per-operation namespace topology is authoritative for consumers. Do not infer or rewrite namespace shape from descriptors.
- B524 browse/report row identity is namespace-aware even for single-namespace groups: dedupe key `<group>:<namespace>:<instance>:<register>` and path format `B524/<section>/<operation>/<group-name>/<namespace-display>/<instance>/<register-name>` are round-trip stable.
- Artifact schema contract is versioned (`schema_version: "2.5"` current, operations-first layout). Older scans containing the withdrawn `myvaillant_name` key require their older reader or must be recreated; no migration or alias is provided.
- CI enforces these rules with `python scripts/check_b524_namespace_guardrails.py`.

Coverage and parameter-description note:

- Send accounting includes each ebusd command attempt and Enhanced request attempt, including internal retransmissions. Connection/arbitration failure may consume an attempt; these counters do not prove physical bus delivery. Description coverage counts candidates separately from `request_attempts` and `retries`.
- `recommended` uses OP00 circuit/zone capacities as candidate context and selects instances confirmed by their presence predicates. Zero capacity skips ordinary candidates; virtual native hot water at II09 remains independent. Other OP00 count families retain their qualified population-count rules. Unavailable or invalid capacity retains bounded profile discovery. The characterized OP02 groups `00..05,08,09` and OP06 groups `01,02,08,09,0A,0C,0E,0F` use the same policy through CLI and interactive planners. An exact profile may also bundle installation observations from a reference Full scan (the BASV2/SW0507/HW1704/API1 catalog entry does): per-group instance capacities and observed counts for OP02 and OP06, and the class and firmware of the present remote devices. They are observations, never profile limits; the RR bounds stay with the profile tables. A bundled number never sets, bounds, widens or shrinks the probe window, because it documents one installation and not a slot layout every installation shares: `recommended` keeps the profile default (every declared slot) for circuits and zones, a live zero still skips them, and each slot still needs its own presence predicate. A bundled population is context only and never limits probing of a local count group, since another installation may carry more devices. `full` audits all declared slots regardless.
- `full` audits every declared II slot in those characterized profile families independently of OP00 values, using normal RR bounds. For circuits and zones, fewer confirmed instances than capacity is normal; only an observed population above capacity sets `capacity_exceeded`. Other count families retain their population-mismatch reporting. Configured profile coverage is not universal wire-space completeness.
- `research` expands groups and RR bounds with multiple bounded discovery selectors. A failed first `II=00/RR=0000` probe does not veto later probes. It is non-exhaustive; an interrupted scan remains incomplete. Legacy aliases remain `aggressive` -> `full`, `exhaustive` -> `research`, and `conservative` -> `recommended`.
- The selected description policy is visible in the planner. The exact BASV2/SW0507/HW1704/API1 and BASV0/SW0217/HW8803/API1 local profiles start with profile metadata and no implicit description acquisition; `full`, `research`, unknown profiles, and explicit class overrides acquire eligible writable descriptions. Any observed writable format is eligible for raw acquisition. Only an independently selector-qualified codec can make its limits reusable or usable for edit validation; payload-length inference stays raw and unqualified. Artifacts report eligible, planned, attempted, received, interpreted, unavailable, unqualified and omitted coverage.
- System Information acquisition uses one progress row. Both planners show readable count and context labels. A configured trace file suppresses the trace-file tip; ordinary arbitration retries remain in diagnostics without warning scrollback.
- OP06 group-family labels GG01..GG0F are supplied by the packaged `b524_remote_group_names.json` display map, consistently across the planner, scan output, summary, browser, HTML and classic viewer, including previously saved artifacts. These labels do not change scan targets, bounds, remote-header predicates or OP02 names. `unused` is a display designation; it does not suppress a probe or establish universal absence.
- Browser parent selections show navigation without aggregating descendant registers. Select a leaf to inspect its registers. HTML uses compact descriptions and access/visibility tags, and shows transport failures without duplicate exception text.
- Config/State tabs apply to OP02/OP06 registers; OP00 system information is displayed directly. The recommended profile uses supported capacities for circuits and zones, and qualified population counts for solar circuits, cylinders and DeltaT. Empty replies and hidden default solar temperatures do not establish instance presence.
- The `b524` command group provides Event/EventSetPoint reads (OP09/0B), VRC700 timer and VR91 reads (OP03/08), and offline payload previews for OP04/0A/0C. Timer/VR91 reads require manufacturer B5 and controller identity `70000` or `B7S00`. Event decoding remains experimental (`schema_unqualified`); an expected-length response does not establish native support. Event commands require an explicit `--weekday-code`. See the [CLI reference](docs/cli-reference.md) and [public operation specification](https://github.com/Project-Helianthus/helianthus-docs-ebus/blob/main/protocols/vaillant/ebus-vaillant-b524.md).
- Bundled descriptions remain prior observations. Every entry keeps the native read opcode, GG, II and RR selector, so OP02 and OP06 never share same-numbered group limits. BASV0 reuse requires the exact controller identity; remote reuse additionally requires the independently observed remote group/address/firmware tuple. Compatible qualified live descriptions are compared by codec, width, min, max and step. Missing required identity or codec provenance remains unqualified. Known profile contradictions and actual description differences remain distinct from unavailable evidence. Sanitized baseline updates can be merged with `scripts/import_b524_descriptions.py ARTIFACT OUTPUT --merge` without erasing other observations. Adding `--catalog CATALOG` also merges the scan's instance capacities, observed counts and present remote device identities into the matching description-profile catalog entry; the catalog and baseline keep no serial, ESN, clock, free text or raw reply bytes. A remote device whose group, class and firmware are in the catalog entry is `exact`; a slot whose presence probe found no connected device is `absent`, stored with the other rows but not counted in `remote descriptions: N of M exact`, and never named in the description-profile reminder.
- OP00 API version/revision and other count classes remain profile context. Ventilation hints can annotate known candidates; they do not establish a same-numbered GG route or prove absence.

Custom scans use the visual planner. It validates OP02/OP06 selectors before
transport I/O, preserves exact RR selections, validates OP06 II01..08 and the
BASV2 OP02/GG02 II00..09 domain, and adds the independent II09 virtual-DHW
probe where applicable. Planner configuration owns finite scope, retry limits,
and incomplete-result accounting.
- Browser editing uses a qualified live or exact-profile description for encoding,
  width, min/max and step. Known limit violations are rejected. An absent or
  incomplete limit requires an extra explicit exception for a live write.
  Offline edits preserve the observed value and save a separate local preview.
- The BASV0 fixtures retain 2,093 Describe candidates and all 6,585 scalar selector
  observations without current values. They distinguish echoed FLAGS `00` payloads
  from status-only `00`, keep unknown names as `null`, and reference missing
  descriptions explicitly. These evidence fixtures do not assert installed topology.
- `DATE_DMY_U8X3` and `TIME_HMS_U8X3` name the plain-byte `DD MM YY` and `HH MM SS` candidates (year 2000–2099). They are distinct from packed-BCD `HDA:3`/`HTI`. Python, offline editing and HTML overrides use the neutral names. Known legacy Explorer inputs migrate on a copy with provenance; stored values and raw bytes remain historical. Replay or an explicit override creates a separate interpretation.

Output:
- JSON artifact: `b524_scan_0x??_<timestamp>.json`
- HTML report: `b524_scan_0x??_<timestamp>.html`
- Interactive terminals: after scan, the new fullscreen browse UI opens automatically (`q` to exit back to summary).

Replay an ENH/ENS trace (no live bus I/O) into a fresh schema-2.5 JSON artifact plus matching HTML:
```bash
python -m helianthus_vrc_explorer replay-trace /path/to/captured.trace --output-dir .
```

Replay limitations (v1):
- Only current `EnhancedTcpTransport` ENH/ENS trace format is supported.
- Reconstruction is deterministic and only for fields derivable from captured request/response bytes.
- Metadata requiring live probing (for example runtime identity enrichment) is not replayed.
- A replay artifact represents the first B524 destination in the trace. Exchanges for other destinations are excluded and counted in its limitations.

Input limits: input files are read in full and are therefore size-bounded. `replay-trace` accepts traces up to 100 MB, an ebusd CSV up to 10 MB and a myVaillant register map up to 50 MB. Larger files, and files containing NUL bytes, are rejected with a one-line error and exit status 2 before any parsing; malformed trace text (invalid UTF-8 or timestamps) is reported as an unsupported trace format. These limits guard against accidental or malformed input only; paths are used exactly as given.

Browse opens a visual artifact picker in fullscreen Textual UI:
```bash
python -m helianthus_vrc_explorer browse
```

### Write Safety
By default the tool is **read-only**.

The scan phase is read-only. After the scan connection closes, its Browser
automatically reconnects to the same adapter and verifies native identity.
The connection banner shows connecting, live or offline state. Every device
change requires a separate concrete confirmation (old value -> new value -> confirm).

Opening JSON starts offline. Local edits are saved separately from observations.
Select **Connect** to verify native identity, then edit a writable Config row.
The application refreshes identity, profile, access and baseline, shows the exact
target and old → new value, sends at most one native write after confirmation,
and reports success only on desired-value readback. An uncertain result offers
read-only **Recheck**, never automatic write retransmission. ENUMs use labelled
numeric dropdowns; disabled gates/range choices retain their reason.
Press `e` or Enter on a Config row to open its editor. Submitting a numeric
value opens the confirmation; it does not itself send a device write.

See the AGPL [Browser write contract](https://github.com/Project-Helianthus/helianthus-docs-ebus/blob/main/development/ebus-vaillant-b524-browser-writes.md)
for validation, missing-limit exceptions and evidence boundaries.

### Static constraint hints

The bundled static catalog uses explicit `(opcode, group, register)` keys, with
OP=0x02 only and native little-endian register numbers (`RRlo | RRhi<<8`). OP06
never inherits these ranges. Browser detail and help map historical
`legacy_unqualified` annotations to **unscoped_catalog (unqualified)**: historical
short-probe hints, not profile-scoped bounds or write-validation authority.
New static-catalog annotations emit `constraint_qualified=false` and
`constraint_scope="unscoped_catalog"`; archived artifacts remain viewable. Static
hints do not enter reusable description baselines or validate edits.

DHW bivalence (`OP02/GG00/RR0001`) is absent from both static catalog copies.
Its `-20..20` step 1 bound comes only from the existing exact-description profile
for EID `BASV0`, SW `0217`, HW `8803`, API version 1 and revision 1, at II00,
with EXP codec and access FLAGS `03`. Retained description bytes are **Proven**;
the EXP decoding is a **Hypothesis**. The historical BASV2 `-20..50` hint is
unqualified **Hypothesis**, not a default bound. Unknown identities or missing
exact description selectors have **Unknown** bounds; no static fallback fills
them. See [BASV0 metadata](docs/basv0-metadata.md).

Publish family-scoped protocol claims, not model-wide guarantees. Native identity
strings may identify evidence; they do not establish a product model or installed
topology. Keep **Proven**, **Hypothesis**, and **Unknown** grades distinct.


## Features
- Session preface with regulator identity and transport endpoint.
- Phased scanner progress: Group Discovery, Instance Discovery, Register Scan.
- Bounded OP00 system-information discovery with raw response evidence and count-guided instance coverage.
- Targeted OP01/OP07 parameter descriptions for observed writable values, including offline range and step validation.
- Interactive planner (`textual` or classic) with presets and per-group overrides.
- Register decoding with raw payload retention and TT/metadata annotations in JSON.
- Auto-generated HTML report alongside JSON scan output.
- Fullscreen register browser with B524 operation-first sections:
  - OP00 ReadSystemInformation
  - OP02 GetParameter
  - OP03 ReadTimer
  - OP06 GetDeviceParameter
  - OP0B GetEventSetPoint
  - Legacy unqualified group-directory and constraint views, when present
- Tabbed register views: `Config`, `State`. Writable OP02 and OP06 parameters and their limit records belong in Config.
- Watch/pin/rate controls and safe write workflow: select **Connect** in the
  Browser, then confirm each concrete value change.
- Register list limited to `Register` and `Value` (the change/write marker
  folds into the Value cell); every other field -- eBUSd name, raw bytes,
  unit, FLAGS access, described limits, write-admission gates, the Explorer
  display name, labelled docs-ebus catalog/previous names, observed
  Vaillant/myVaillant family names, eBUSd annotations, ENUM candidate labels
  and raw evidence -- moves to a read-only
  detail panel for the highlighted row. Toggle it with `d`; below 110
  columns it is hidden by default and swaps with the tree pane instead of
  stacking. The panel never writes to the artifact and does not change the
  existing edit-confirmation flow (`e` still opens the same modal). Unit is
  shown as `not recorded` for every B524 register today -- no per-register
  unit is tracked yet.

### Scan and browse configuration

`scan` and `browse` keep user-facing configuration in their visual UI. Public
`scan` arguments are limited to adapter connection (`--transport`, `--host`,
`--port`, `--source-address`) and optional `--preset`; the startup modal owns
the destination, output, fixture, trace, dump, enrichment, planner, privacy,
and custom-scope choices. `browse` opens an artifact picker and connects only
when the user selects **Connect**. Technical commands such as `replay-trace`
and the `b524` command group remain scriptable.

The scan resolves the output directory to an absolute path and checks that it
can create files there before opening transport. If the shell's current directory
has been removed, choose an absolute output path or change to an existing directory.

## Events and schedules in the planner

Normal scans offer Event programs automatically for discovered System, admitted
native DHW, and present zones. No extra option or JSON file is needed. Each
program includes OP09 `GetEvent` and conditional OP0B `GetEventSetPoint` reads
for the same selector. Setpoints are requested only after a usable Event reply.
Reads run after scalar registers and descriptions, sharing progress and the
optional caller budget, including transport retries.

In the visual planner, **Tab / Shift+Tab** changes panes, **Space** selects a
complete program, and **Enter** or **d** edits its raw-code range. Programs are
grouped rather than showing a separate row for every wire request. The initial
raw window is **00..07**; it is not a qualified weekday mapping or a protocol
maximum. The editor accepts raw codes up to FF. Empty replies do not stop later
codes and do not establish that a family is absent. The classic planner also
accepts `codes N <raw range>` for an automatic program.

The visual planner configures exact OP03/08/09/0B selections. Historical JSON
operation plans remain readable by internal/replay tooling. Separate examples
are available for [experimental Events](fixtures/b524_event_read_plan.json) and
[VRC700 timers](fixtures/b524_vrc700_read_plan.json).

Artifacts and replay preserve each operation's selector, raw response, decoded
candidate fields, qualification and attempts. Browser and HTML show a leaf for
each selector, independently of scalar Config/State tabs. Missing paired Event
or setpoint data remains incomplete; it is not synthesized from the other half.

The operation editors export local edit plans and show payload diffs. They do
not send native writes. Preview an exported edit without connecting:

```bash
python -m helianthus_vrc_explorer b524 apply-operation --plan edit.json
```

OP04 execution requires an external selector-specific native qualification and
the exact confirmation text from the preview. It verifies live EID/SW and the
baseline, sends once, and reads back. OP0A/0C native execution remains disabled
until a native Event contract is qualified. Neither a preview nor a successful
synthetic test establishes live behavior. The
[operation contract](https://github.com/Project-Helianthus/helianthus-docs-ebus/blob/main/development/ebus-vaillant-b524-operation-reads.md)
defines the plan and qualification schemas.

## Canonical B524 Register Names

### Regulator identity

The packaged [EID/SPN catalog](data/regulator_eid_spn.csv) assigns a model and
the `VRC720` or `VRC700` protocol family by an exact pair. The same EID can belong
to different models, so EID-only names do not select this catalog profile.
SPN comes from the `07/04` hardware PIN, byte-swapped and read as BCD: raw
bytes `17 04` (hardware field `1704`) swap to `0417`, decoding to decimal
417, represented as hexadecimal `01A1` in the catalog. Raw SW/HW and
product-number identity remain available. Missing, invalid or unlisted
pairs remain unknown.

Scan, Browser and HTML identity headers show a matched catalog profile. A model
assignment does not prove support for an opcode or permit a device write. See
the [regulator introduction](https://github.com/Project-Helianthus/helianthus-docs-ebus/blob/main/protocols/vaillant/ebus-vaillant-regulators.md)
for the identity catalog and the B524/B555 protocol entry points.

Bundled OP02 semantic names are keyed by `(opcode, group, register)` in
`data/b524_register_names.csv`. They take precedence over historical leaf-name
annotations in scan, replay, Browser and HTML output. OP06 uses the common names
`device_connected`, `device_class_address`, `device_error_code` and
`device_firmware_version` at RR0001..RR0004 for every GG.

These naming annotations do not change codecs, attribute bytes, enrichment
aliases, discovery limits or transport behavior. Browser and HTML apply them to
a working copy of a saved artifact; the input file remains unchanged.

`register_name` stores the canonical register name, adopting the docs-owned
name for exact settled selectors. Source map leaves never supply this field.
Observed app names live only in the correspondence columns
`myvaillant_name_vrc720` and `myvaillant_name_vrc700` (VRC720/VRC700 families).
All observed-name identifications are **Hypothesis**: their source is not
published with the docs fixture; names establish neither codec, value range
nor write access.

Browser details and HTML show **docs-ebus catalog name** and, where present,
**docs-ebus previous name** separately from the Explorer name. Provisional
docs names retain their open question: `unknown_11` and previous name
`system_off` are correspondence, not a correction to Explorer `system_off`.
The docs catalog has no instance column. Its instance-independent naming
templates are bound at render time to each full `(OP, GG, II, RR)` selector;
instances and operation namespaces remain distinct. Schema 2.5 intentionally
renames the canonical artifact key to `register_name`.
Browser details use the migrated operation namespace for legacy rows without
an explicit read opcode, preserving their docs catalog and observed-name
annotations. The edit action uses the same namespace fallback, so writable, typed legacy rows can
open the offline preview editor. Live edits require an explicit read opcode
on the row; an inferred namespace does not admit a live write target.
Regenerate the packaged catalog from a docs-ebus checkout with:

```bash
python3 scripts/generate_b524_docs_catalog_names.py /path/to/docs-ebus
```

The source is `protocols/vaillant/fixtures/b524-op02-register-names.csv`,
under helianthus-docs `architecture/naming.md`. The initial bridge uses docs-ebus
`e32ad6761bbee990f7ff7ae2f4c12e055b425927`.

## Data Enrichment Sources (Optional)
This tool can enrich raw scan output with human-readable names:
- **myVaillant map** (`--myvaillant-map-path`): a small curated CSV mapping `(GG,II,RR)` to myVaillant-style leaf names.
  - Default: packaged at `src/helianthus_vrc_explorer/data/myvaillant_register_map.csv`.
  - Opcode-aware namespace policy: `0x06` mappings must be explicit; generic opcode-less fallback rows are local `0x02` defaults only.
- **eBUSd CSV schema** (`--ebusd-csv-path`): adds register names from an eBUSd configuration CSV (e.g. `15.720.csv`).
  - Source: typically taken from an `ebusd-configuration` checkout (not bundled here).

## Scan UI Preview
<picture>
  <source srcset="artifacts/readme/preview.gif" type="image/gif">
  <img src="artifacts/readme/preview.png" alt="helianthus-vrc-explorer scan UI preview">
</picture>

Capture first 5 minutes of autorun, sped up 10x (300s -> 30s):

```bash
./scripts/capture_tui_preview.sh --capture-seconds 300 --speedup 10
```

## Planner UI Preview
<picture>
  <source srcset="artifacts/readme/planner.gif" type="image/gif">
  <img src="artifacts/readme/planner.png" alt="helianthus-vrc-explorer planner UI preview">
</picture>

```bash
./scripts/capture_planner_preview.sh
```

## Browse UI Preview
<picture>
  <source srcset="artifacts/readme/browse.gif" type="image/gif">
  <img src="artifacts/readme/browse.png" alt="helianthus-vrc-explorer browse UI preview">
</picture>

```bash
./scripts/capture_browse_preview.sh
```

Preview script options (all three capture scripts):
- `--output-seconds 45` override final animation duration.
- `--cols 132 --rows 40` tune terminal geometry.
- `--font-size 18` control render font size (pixels).
- `--poster-percent 40` choose which moment becomes `<name>.png`.
- `--command "python -m helianthus_vrc_explorer ..."` capture a different run.
- `--font-path "/path/to/Anonymous Pro.ttf"` force font selection.

Dependencies for preview generation:
- `asciinema`
- `agg`
- `expect`
- `Pillow` (available in project dev environment)

## Development
Requirements: Python 3.12+

```bash
python -m venv venv
source venv/bin/activate

pip install -e ".[dev]"
ruff check .
ruff format .
pytest
```

## Data files
If you need to add or update non-code data (schemas, fixtures, CSV/JSON dumps), keep it as data under `data/` so non-programmers can review and edit it via PRs.

## License
GPL-3.0-or-later. See `LICENSE`.

### Profile-scoped discovery and offline descriptions

- Characterized OP06 device headers use numeric-byte firmware triplets (`FWU`): raw `02 11 00` displays `02.17.00`; `FF FF FF` remains unavailable. Raw components qualify the firmware profile and do not establish SemVer. Generic legacy `FW` decoding remains available for older/unrelated artifacts.

- Local circuit scans always include `GG02/II09` (`virtual_dhw` designation), independently of `circuit_count`. Acquisition does not confirm an active physical circuit; protocol role remains unknown.
- OP06 connected-device discovery begins at II01. Known per-class OP00 counts guide candidates; only a correlated concrete RR0001 `device_connected` Boolean establishes a connected slot. With a positive count, recommended continues past disconnected slots until the positive quota or II08 bound is reached. A qualified zero mapped count omits ordinary candidates; when no usable count is available, recommended stops at the first qualified not-connected Boolean. Full/research audit the configured bound. Transport/decode unknowns and retained inventory remain separate.
- Bundled parameter descriptions are displayed offline in HTML and browse, with exact native family identity, software/hardware, independent API version/revision, namespace and instance qualification. Rechecks report `matches`, `differs`, `unavailable`, or `profile_mismatch`. Bundled metadata never substitutes for current-target validation.
- Observed OP06 scan windows now reach RR002F in GG01/02/03/05/06/07/08/0B/0C and RR0033 in GG0E/0F. They are scheduling ceilings, not exhaustive terminal maxima; readonly registers may extend beyond Describe coverage. These characterized class windows participate in recommended/full candidate admission. Recommended schedules scalar work only for concrete connected slots, while full audits II01..II08. Generic IIFF descriptions do not establish a concrete device. GG0D retains the common availability probe; its unknown RR maximum requires an explicit scope for scalar expansion.
- The separate `b524_generic_parameter_descriptions.json` catalog retains 223 decoded class observations requested with II=FF. These observations have no verified slot/device identity and cannot validate an edit or fill a concrete instance baseline. Raw descriptions without a qualified codec remain excluded.
- Numeric descriptions retain decoded min/max/step. Calendar/clock candidate ranges are display-only and STEP remains unknown. Syntactically valid dates/times outside those candidate bounds remain semantically unvalidated; incomplete live-write validation still requires the existing explicit exception. Unsupported formats retain raw evidence.
- FLAGS provide profile-scoped visibility/writability hints. They establish no user/installer role, volatility, persistence or physical connected-device state. Old artifact labels remain historical, unqualified interpretations.

See the [AGPL application reuse contract](https://github.com/Project-Helianthus/helianthus-docs-ebus/blob/main/development/ebus-vaillant-b524-basv0-profile-reuse.md) for application behavior, overlay policy and current-presence requirements.

Description acquisition displays a Describe progress bar with scheduled requests
and adds actual retries to the count. Only active writable parameters generate
OP01/OP07 probes. Interrupted acquisition keeps partial evidence and is not
marked complete. The CLI Browser shows `name (0xNNNN)`, or `0xNNNN` for unnamed
registers, while keeping full native addresses in artifacts.

For OP06/GG08 (auroSTEP), `device_connected` at RR0001 controls connection
presence. A Boolean false is not overridden by readable header registers;
invalid or non-Boolean responses remain unknown.

### Sanitized evidence export

Three version domains are independent: scans emit string `2.5`; application
baselines emit integer `2` (readers accept `1` and `2`); native evidence retains
its `b524-basv0-…/v1` schemas. API `api_version_raw` and `api_revision_raw` are
independent identity strings. An `API1` display label cannot supply either field.

Export the retained sanitized BASV0 source pair with the independent identity
manifest, without a device or docs checkout:

```sh
PYTHONPATH=src python3 scripts/export_b524_evidence.py \
  --allow-legacy-interpretation --output-dir /path/to/new-native-export
```

The explicit flag publishes the known legacy Explorer plain-byte interpretation.
The export retains every candidate, omits current values/native read headers/read
payloads, and writes a separate selector-keyed application overlay. CC0 native
descriptions contain no `validation_scope`. The AGPL overlay classifies the
source installation; applications recompute applicability using current identity
and presence. The application baseline retains scope as application policy.
The small baseline alone cannot reconstruct the full native observation set.

Evidence grades are separate from acquisition state and codec qualification:
**Proven** covers retained byte structure; **Hypothesis** covers candidate codecs,
decoded limits, derived widths and presence interpretation; **Unknown** covers
missing request context and calendar STEP. A selector-qualified codec does not
become Proven. Publication describes families; BASV0/BASV2 strings identify exact
evidence contexts and do not establish model-wide support or write authority.

Run the optional external gate with `DOCS_EBUS_ROOT=/path/to/docs-ebus` and
`python3 -m pytest tests/test_b524_evidence_export.py`. The dev dependencies
include JSON Schema validation. `bash scripts/pi_acceptance_297.sh /path/to/trace`
replays stored evidence and retains its output; set `DOCS_EBUS_ROOT` to also
validate and compare all three exported files. Committed native fixtures remain
legacy inputs until the coordinated #299 refresh.
