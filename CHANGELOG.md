# Changelog

## Unreleased

- Coded B524 values show their documented meaning beside the number, per
  controller family (`b524_value_labels.csv` now has `family` and `width`
  columns and holds the documented value tables of the register matrix). The
  labels are candidates (`candidate_unqualified`). A label is shown only for a
  stored number of the documented width. When the artifact names no controller
  family, a label is shown only where both families have the same row, so
  meanings known for one family only (for example the ventilation modes) are no
  longer shown for such artifacts, including every replayed trace. The Browser
  offers a value picker only for a list that is complete for the artifact. The
  five registers whose value width is documented as unresolved stay numbers.
- The Browser detail panel and the HTML report show the unit of a B524 register
  from a packaged table per controller family (`b524_register_units.csv`, with
  scale, offset, expected width, codec and qualification). The units are
  candidates (`candidate_unqualified`). A unit is shown only for a stored value
  with the table's codec and width. When the artifact names no controller
  family, a unit is shown only where both families have the same row. The unit
  is read when the view is built; the artifact schema and stored artifacts do
  not change.
- Test only: the ENH parser, the escape decoder, the B524 value parser and the
  trace loader are tested with generated input (fixed seed, fixed number of
  cases). The headless browser test waits for the tabs to be hidden, for a
  limited number of steps. Explorer behaviour is unchanged.
- Test only: the CLI parity replay runs at a terminal width at which no path
  wraps and replaces only the exact recorded paths. It no longer rejoins wrapped
  lines. The released recordings differ from the earlier ones only in unwrapped
  lines. Explorer behaviour is unchanged.

## 0.7.0

- Document the AdapterMux certification run for Explorer as the external client
  of the coexistence cells. The procedure records a row for broadcast
  reception, START/SEND, per-symbol echo, and raw escape pairs, keeps evidence
  grades separate from qualification, and records UDP, TCP, and UART-direct
  rows as not run. The published record includes the controller protocol
  family, or Unknown when the exact EID/SPN pair is unmatched, and a sanitized
  transport-refusal indicator taken from the scan artifact before that artifact
  is deleted. Explorer runs its enhanced transport against the AdapterMux
  listener with the initiator the session assigns to it. The retained session
  log is sanitized before retention. The JSON artifact and the HTML report are
  not retained. It authorizes no device write. See
  [the certification run](docs/adaptermux-certification-run.md).

- Reading an artifact whose availability probe recorded only a one-byte status
  reply (`00` or `ff`) now keeps that probe status-only and leaves presence
  unknown: the probe's `present` becomes `null` with
  `availability_qualification: unknown`, a recorded `connection_state` becomes
  `unknown`, and the instance is no longer marked present. The derived instance
  count, aggregate device count and remote device discovery rows no longer count
  that slot as confirmed. As in a fresh scan, the scan coverage lists the slot
  among its unknown instance probes and no longer reports instance discovery as
  complete; device discovery loses its completion only for remote device groups.
  Probes with an active reply are unchanged.

- `fixtures/b524-basv2-observation-inventory-v1.json` publishes the BASV2
  selector inventory and decoded description observations (1,570 selectors,
  VRC720 family only) as the observation exporter's output over committed data.
  Every observation is Hypothesis and every raw description Unknown; it is not a
  native description profile. `docs/basv2-observations.md` states its limits.
  Scanner behaviour is unchanged.

- The public and packaged BASV0 description and register-observation fixtures
  now equal the vendored public native pair byte for byte and match its two
  pinned SHA-256 digests. The observation file marks `native_headers` and
  `response_payloads` as `omitted`; the description file carries the separate
  `api_version_raw`/`api_revision_raw` identity, the neutral `DATE_DMY_U8X3` and
  `TIME_HMS_U8X3` codec names, no `validation_scope` and the instance nonclaim.
  `scripts/check_shared_b524_fixtures.py` also checks both copies and, with
  `--publish-copies`, copies the validated vendored pair to them. Tests run the
  shared schema and semantic checks over both copies. Agreement between the two
  files is not proof of a request that was never retained. Scanner behaviour is
  unchanged.

- The B524 scan now runs as five phase functions (plan, discovery, availability,
  scan and completion) over one typed scan context, and `run_b524_scan` only calls
  them in order. `run_b524_scan` and every phase function fit the readability
  budget, so their readability baseline records are removed. Scan artifacts, the
  HTML report, the command line and operator output are unchanged.

- Rows without a canonical name show the register key (31 rows at this change).
  The map-leaf display fallback is removed; map leaves remain in their own
  correspondence columns and never supply `register_name`.

- Breaking scan contract: schema 2.5 replaces `myvaillant_name` with
  `register_name` across scanner, replay, Browser and HTML. Older scans need
  their older reader or must be recreated; no migration, alias or dual key is
  provided. Old/new ambiguous keys are rejected without rewriting source files.
- Adopt settled docs-owned names by exact selector. Open-question rows retain
  provisional spellings and questions, including GG02 RR001D. Source annotation
  columns remain separate. This artifact-changing contract requires renewed
  affected security, hardware and candidate evidence before release.

Current scan artifact schema: `2.5`.

- Use the catalog spelling consistently in parameter-description documentation,
  internal names and tests. The installation-observation export error now says
  "exact cataloged controller profile". Bundled data, artifact keys and admission
  behavior are unchanged.

- Document the existing scan schema `2.4`: it retains the `2.3` operations-first
  layout, uses neutral `DATE_DMY_U8X3` and `TIME_HMS_U8X3` codec names, and keeps
  `api_version_raw` and `api_revision_raw` independent. These interpretations
  remain Hypothesis; the schema version does not establish device qualification.
- Readers migrate unversioned and `2.0`–`2.3` scans in memory. Known legacy
  Explorer codec interpretations migrate on a copy with provenance, preserving
  raw bytes and stored values without rewriting source files. Historical
  fixtures retain their original versions. See the [fixture guide](fixtures/README.md)
  for migration and native-export boundaries. This records existing behavior;
  it does not announce a release or deployed qualification.

## 0.6.2

- Add an exact `BASV0` / SW `0217` / HW `8803` / API 1 description profile. Its qualified local description rows preserve the observed raw description and supported min/max/step metadata, including the DHW bivalence maximum of 20 rather than the BASV2 profile's maximum of 50. The profile makes no circuit-index, installed-slot, or remote-device assumption.
- Preserve scalar codec provenance through Describe acquisition. Payload-length inference remains raw, displayable evidence and cannot become a range/step validator or a reusable profile row. This quarantines the ambiguous solar II01 metadata and empty installer name/phone fields while retaining their raw descriptions.
- Decode the BASV0 ventilation RR0001 presence probe as the observed two-byte `UIN` shape. A decoded zero remains unknown availability, and transport failures, status-only absence, and active presence remain distinct.
- Add sanitized BASV0 description and scalar-observation fixtures. They retain every observed selector, access FLAGS, payload width, unknown name, description gap, and response class without current values, installation identity, endpoint, serial, contributor, or acquisition timestamp.

Artifacts remain schema 2.3. Historical BASV2 bundled rows remain usable through their trusted exact-profile catalog provenance; imported legacy rows without codec provenance require same-profile selector support before they can validate an edit.

## 0.6.1

- Correct the B516 energy read: yearly requests now carry the real calendar reference year, derived from the regulator's own echoed date on the total replies (or an injectable host clock when no plausible echo is available), instead of a fixed current/previous selector. A non-OK reply is a valid device answer, not a transport error; it is no longer shown as zero, and no longer counts toward error totals.
- Swap the VRC700 ventilation and noise-reduction timer channels to match observed Vaillant addressing (0x01 = noise reduction, 0x02 = ventilation). Timer artifacts and offline edit plans produced by 0.6.0 for these two channels carry the swapped label on disk; the browser, HTML report and offline edit plans now label a stored timer read from its request bytes rather than the stored name, so a 0.6.0 artifact opened in 0.6.1 shows the channel that was actually addressed, and an edit plan built from it stays address-consistent. ENH/ENS trace replay already derived the displayed channel from the raw request bytes, so replayed 0.6.0 traces were already labelled correctly.
- Correct catalog type hints, value-label placement and register names: clear the OP02 GG00 RR0006/RR0016 width hints that turned a two-byte VRC700 reply into a parse error; add HDA:3/HTI hints for the observed holiday date/time registers; move the STANDBY/HEATING/COOLING value labels to the register they actually describe and add DHW and POOL; add 5 missing OP02 GG00 register names (including the boiler max-flow setpoint). Add candidate labels AUTO/DAY/SET_BACK for OP02 GG00 RR0016 (the system ventilation operating mode); other observed codes stay raw. Correct two misattributed eBUSd names: `HwcParallelLoading` belongs to GG00 RR000A only (GG00 RR0015 is `automatic_daylight_saving_time` and carries no native eBUSd name), and `Hc{hc}CircuitType` belongs to GG02 RR0002 only (GG02 RR0001 carries no native eBUSd name). Align the secondary annotations of the ventilation holiday registers (OP02 GG09 RR0007–RR000A) with their canonical start and end.
- Expose the B555 A3/A4 reply fields under their correct names (setpoint step/unit/count, time-program mode, 24-hour slot count) instead of the previous placeholder names. The previous field names stay available for one release so existing readers do not break; they will be removed in a future release.
- Add a register-name correspondence table cross-referencing the canonical Explorer name with observed Vaillant and eBUSd names, shown as secondary information in the HTML report and in the Browser detail panel. A register lists more than one name in a column only when each is an observed name of that same register; names of values merely derived from it (activity or visibility flags, aggregates, composite fields) are not listed.
- Correct the regulator identity SPN: it is derived from the hardware field of the `07/04` identification reply (byte-swapped BCD), not the software field. Regulators such as BASV2 reporting hardware `1704`, previously unmatched, are now recognised; some identities 0.6.0 showed as unmatched may now match a different catalog model than before. The stale `CTLX0/007F` catalog row, an artifact of the old software-based rule, is removed; `CTLX0` with hardware `0404` now correctly resolves to `0194` (VR940). Displaying a 0.6.0 artifact recomputes the SPN from its stored raw hardware field rather than trusting the stored (software-derived) value. An SPN that 0.6.0 stored from the software field is never trusted, with or without the raw hardware field.
- Add a read-only register detail panel to the Textual Browser (`d` to toggle; hidden by default and swapped with the tree below 110 columns). Selecting a register shows its value (interpreted and raw), codec shape, described limits, FLAGS, write-admission gates, every observed name (Explorer, Vaillant friendly/VRC720/VRC700, myVaillant, eBUSd), unit (`not recorded` for B524 registers today), candidate ENUM labels and raw evidence, without duplicating or weakening the existing edit-confirmation flow. The list itself shrinks to `Register` and `Value`; the removed columns (eBUSd name, raw bytes, unit, FLAGS access, descriptions, last update, age) move to the panel, and the change/write marker folds into the Value cell. Nothing in this feature writes to the artifact; schema stays 2.3 and 0.6.0 artifacts open unchanged.

Artifacts remain schema 2.3 and 0.6.0 artifacts (including the older B516 shape) continue to load, replay and render.

## 0.6.0

- Add live scalar Config editing in Browser, including the Browser opened after scan: refresh native identity, profile, access and baseline; validate qualified limits; confirm the concrete target and old/new value; send once and report success only on matching readback. Uncertain outcomes offer read-only recheck instead of automatic write retransmission.
- Keep offline JSON edits separate from device writes. Decode ENUM values and offer labelled dropdowns with qualified disabled-choice reasons.
- Move scan and browse configuration into the visual UI. Select an optional preset in the startup modal, keep adapter arguments scriptable, and remove public plan and global budget arguments.
- Reuse exact native-profile descriptions without implicit Describe on known recommended profiles. Qualify remote class/firmware separately; request descriptions only for writable parameters under explicit planner override, acquisition presets or unknown profiles. Keep missing descriptions explicit.
- Add automatic Event/EventSetPoint exploration for discovered topology, conditional paired SetPoint reads, planner navigation and shared progress. Preserve raw evidence and experimental schema status. Technical OP03/08/09/0B reads remain scriptable.
- Add timer and paired Event offline edit plans, payload diffs and export. Qualified OP04 execution checks identity and baseline, sends once and reads back; native OP0A/0C execution remains unavailable pending qualification.
- Classify 39 exact regulator EID/software-PIN pairs, including CTLX0/raw SW0127/HW0404 as VRC720. Preserve raw identity and unknown pairs; model identification does not transfer another profile's limits.
- Separate OP02 controller registers from OP06 device slots throughout discovery, planner, Browser, HTML and summaries. Update group/register names in snake_case, universal remote headers, ventilation ENUMs and characterized register windows.
- Treat OP00 circuit and zone fields as supported capacities, with independent presence evidence. Keep native BASV2 circuit indexing and virtual-DHW II09 distinct; recommended selection uses mapped counts, presence gates and mandatory System/native-DHW scope.
- Hide deselected groups and absent instances in Browser/HTML. Parent nodes provide navigation without aggregating descendant registers; Config/State tabs apply only to OP02/OP06. Compact description/access displays and current access-category defaults reduce output noise.
- Correct Enhanced transport escaping, including reserved command CRC bytes, and use shared read recovery for identity and register operations. Preserve incomplete artifacts and detailed transport evidence without duplicate retry warnings.
- Restore automatic postscan Browser reconnection and distinct numeric edit confirmation. Resolve and check output directories before transport so an invalid destination fails before scanning.
- Correct HTI numeric HH/MM/SS encoding and characterized OP06 FWU numeric-byte firmware decoding. Keep opaque date/time STEP and unsupported description codecs explicitly unvalidated.

Artifacts remain schema 2.3. Older artifacts retain raw observations and historical values; replay raw traces or apply explicit type overrides when recomputation is needed. Profile windows are scheduling ceilings, not proof of exhaustive wire-space coverage. Generic IIFF descriptions cannot validate concrete devices. VRC700 paths and Event schemas retain their stated qualification limits; this release does not claim hardware validation across all models or native Event-write support.
