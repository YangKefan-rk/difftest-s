# Incremental Nanhu RVWMO checking

The generated DPI events enter `Runtime`, which keeps instruction identity,
independent per-hart reference execution and memory-order validation separate.
`Checker` owns LocalMem, timed memory snapshots and PPO summaries over shared,
independently initialized GlobalMem. Accepted input or successful reference
execution is not a final verification result. The separate typed-event session,
public wire ABI and external-core adapters are not part of this checkout.

## Retired stores and early load checking

An ordinary store may retire before it publishes. After its address, byte mask
and data pass independent reference audit, `Checker` can retire its PPO metadata
through `PpoChecker::retire_deferred`. The pending store keeps its publication
obligation and the lower/upper bounds required by subsequent PPO rules. Its
later `observe_store` resolves those bounds without replaying retired
instructions. Atomic, acquire/release and LR/SC operations retain the complete
timestamp path.

Known timestamps use a fast path when the current effect is strictly later
than every preceding memory effect and no predecessor store time is unresolved.
Address, read-source, fence and register-dependency summaries still advance.
Otherwise the checker evaluates the applicable summaries and retains unresolved
constraints. A missing timestamp alone does not establish an inversion.

Load acceptance still requires independent source-store audit and PPO/value
checks. Direct Checker and Memory calls cannot infer a complete source prefix
merely from not having received a publication. DUT load results never initialize
expected reference bytes.

On the direct Nanhu Runtime path, `DiffStoreLocalEvent` stages a scalar RAM
store's identity and DUT bytes for comparison only. At retirement the matching
Spike `difftest_exec_store_v1` single step returns its own physical address,
data, and byte mask. Only a matching trace supplies LocalMem bytes. The
Sbuffer completion publishes the matching store group without consuming
another Spike trace. Global publication follows the ordered DUT effect, including when
it precedes the REF audit; such a store cannot certify a load until audited.
The existing per-frame architectural state comparison is unchanged.

The synchronous Nanhu simulation advances cached memory effects after all of
the frame's DPI callbacks. The NoC observation clock labels the frame and its
memory events. Runtime rejects missing frames and misaligned timestamps and
still requires arbitration evidence for overlapping cross-hart effects in one
cycle. The retiring instruction uses its saved data-load snapshot. Fetch and
page-table reads use a four-cycle byte history and the hart's audited local
stores to preserve the earlier reference view while GlobalMem advances.

## Store-buffer publication groups

Nanhu Runtime retains the group/member/byte-writer path from its generated
Sbuffer events. Logical stores keep independent REF audit and PPO obligations;
a physical publication is validated against its complete member identities and
byte writers. Missing members or unresolved publication obligations cannot be
discarded to obtain a passing result.

## Retention and finalization

Resolved history is represented by address, dependency and ordering summaries.
Completed load snapshots and unreferenced store records are released. Unresolved
stores retain rule bounds and relations to other pending stores, with explicit
capacity limits. Pending-store relations can still grow quadratically up to
that limit; address summaries grow with the accessed address set. This is not
a constant-space guarantee for arbitrary unbounded programs.

Resource limits must never discard unresolved obligations to obtain Pass.
Only an explicit unaccepted Pending permits retry after progress. Capacity
exhaustion reported as Incomplete, or failure after partial consumption, is
terminal; never replay an accepted operation.
Final success requires all relevant store publications, reference audits,
retirements and source drain evidence. Instruction-class support and trustworthy
hardware order observations remain adapter-specific requirements; these
optimizations do not establish full-ISA or full-RVWMO completeness.

## Explicit observed-prefix verdict

`DIFFTEST_S_OBSERVED_PREFIX=1` enables a **limited** final marker only for
four-hart builds with `CONFIG_DIFFTEST_SOURCEPREFIXEVENT`. The default run is
unchanged. After the usual `Runtime::finish()` has passed architecture,
read-value and PPO checks, closed every required observed source prefix and
found no pending semantic events/stores/atomics, the runtime emits exactly one
`RVWMO_PREFIX_FINAL_V1 ` JSON line. Its `verdict` is `PassObserved`, its `scope`
is `observed_prefix_only`, and `physical_drain_certified` is always `false`.
The line also includes four independently compared hart counts, the closed and
last-effect source cycles, and zero pending counters.

This does **not** ignore any already observed operation or turn an unsupported
instruction into success. It deliberately does not claim that every L1/L2,
store-buffer, CHI or transport producer has become physically idle, so a later
producer event remains outside the checked prefix. A caller must expose this
scope explicitly and must not interpret it as full physical-drain
certification. No absent physical-idle evidence is invented by the Runtime.

## Optional LinkNan observed-prefix semantic sidecar

`Runtime` owns an independent, read-only export after
`DIFFTEST_S_OBSERVED_PREFIX=1` produces `RVWMO_PREFIX_FINAL_V1`. Set
`DIFFTEST_S_SEMANTIC_OUTPUT` to an absolute per-case file path; the writer
exclusively creates it without replacing any existing case artifact. Set
`DIFFTEST_S_SEMANTIC_CASE_ID`, `_RUN_ID`, `_ELF_SHA256`, `_BACKEND_SHA256`, and
`_LAYOUT_SHA256` for case identity. Missing or invalid identity skips export
without changing REF, Checker, or the observed-prefix verdict.

The `difftest-s-observed-prefix.v1` JSON carries original producer
`sourceId`/`sourceSequence`, sampled source cycles, post-TLB physical byte
masks, and every required hart/source producer's actual closure watermark.
Only the final retired scalar load attempt and fully retired, REF-audited
coalesced store publication group enter `events`. `operation_scope` is
`scalar_load_store_only` in both this sidecar and the pinned immutable layout.
Atomic, LR, and successful SC effects remain independently checked by the
runtime but are deliberately excluded from scalar interaction scoring; each
accepted atomic observation contributes once to `excluded_atomic_effect_count`.
A same-source-cycle enabled-byte overlap between an excluded atomic and scalar
effect makes scalar completeness unavailable, since its within-cycle phase is
unverified. Source positions are never
replaced with checker ranks or host callback order. The source reset observer
must see assert then deassert on all four harts before labeling epoch 1.
Any omitted or unverifiable **scalar** effect yields `complete:false` and
diagnostic `incomplete_reasons`; no inferred load source, within-cycle order,
or physical-drain certificate is included. A retired store outside initialized
GlobalMem is **not** automatically a device store: it may target an unmodeled
RAM address. Such stores remain `complete:false` and appear separately as
`excluded_device_stores` with hart, architectural/store UIDs, PC, instruction,
physical address, local source cycle and byte mask. The attested marker and
sidecar both report `excluded_device_store_count`. A DUT-specific adapter may
certify a narrower coherent-RAM scoring scope against its pinned RTL address
decode and boot image; the generic runtime never upgrades the raw sidecar or
checker verdict on that basis. The scalar-only scope never claims
a complete all-memory interaction stream or an atomic read-from relation. The separate static layout must pin the shared NoC observation
cycle and its coarse, **unordered** same-cycle interpretation.

After writing, fsyncing, and reading the exact bytes back, the runtime emits
one `RVWMO_SEMANTIC_EXPORT_V1` marker with the sidecar's SHA-256, layout hash,
run ID, completeness, and closed-through cycle. Consumers must match this
checker-issued attestation to the real file and pinned build/layout provenance;
a self-declared `complete:true` sidecar alone is not trusted.

## Clean Sbuffer refill bytes and simultaneous-access coverage

A physical Sbuffer publication may include clean refill bytes in its mask.
Those bytes have no store writer UID and are excluded from simultaneous
cross-hart access conflicts. The original physical mask and all member/writer
identities are retained for publication validation: a byte required by a local
store must still have the matching group writer, and each local store must
still be completely published before finalization. Real overlapping writes,
loads and LR effects still require qualified hardware arbitration order.
