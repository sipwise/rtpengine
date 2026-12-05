# Noise Suppression Plugin Modules Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make noise suppression a generic rtpengine hook with engines (Alkove first) loaded at runtime as `.so` plugins from `noise-suppress/`.

**Architecture:** `noise-suppress/ns_plugin.h` defines a versioned C ABI (`ns_module_v1`). `daemon/noise_suppress.c` dlopens configured modules at startup (pattern: `lib/cchain.c`). `codec.c` calls the chosen module on decoded frames (int16 mono, in place). Direction/module/opts come from ng-flags; engine settings from config.

**Tech Stack:** C (glib, libav), dlopen, Alkove Rust static lib (C FFI `alkove.h`) inside the Alkove plugin.

**Spec:** `docs/superpowers/specs/2026-12-05-noise-suppress-plugin-design.md`

**Reference:** the reverted PoC (`git show 2bad981f dbe24267 c3fadd3a d7b3faed`) holds working Alkove code and the codec.c direction logic; port from it.

## Global Constraints

- No engine names in core code (daemon/, include/, lib/, main Makefiles).
- Plugins must not link FFmpeg or rtpengine internals; ABI = in-place mono int16 PCM; samples out == samples in.
- Module symbol: `ns_module_v1`; loader rejects `abi_version` mismatch.
- Config names: `noise-suppress-module-dir`, `noise-suppress-modules`, `noise-suppress-default`, `noise-suppress-module-opt` (repeatable, `module.key=value`).
- ng-flags: `noise-suppress`, `noise-suppress-caller`, `noise-suppress-callee`, `noise-suppress-module=<name>`, `noise-suppress-opt=key=value` (repeatable).
- Alkove built with unwinding panics: `cargo build --profile python -p alkove-ios`.
- Built only with `with_transcoding=yes`; without it hooks compile to no-ops.

## Review Focus

- No module configured/loadable but flag sent: call proceeds un-suppressed, one rate-limited error log.
- `noise-suppress-module=` names a module not loaded: fall back to default, log.
- Unsupported `noise-suppress-opt` key: ignored, warning logged, call unaffected.
- Plugin `open` returns NULL: frames pass through unchanged.
- Frame not mono/s16/odd sample rate: converted correctly or passed through, never corrupted.
- Handler freed without ever processing a frame: no leak/crash.

## File Structure

- Create `noise-suppress/ns_plugin.h` — public ABI.
- Create `include/noise_suppress.h`, `daemon/noise_suppress.c` — loader, registry, per-stream wrapper.
- Create `noise-suppress/alkove/{ns_alkove.c,Makefile}` — first plugin.
- Create `t/test-noise-suppress.c`, `t/ns-dummy-plugin.c` — loader tests.
- Modify `daemon/main.c`, `include/main.h` (config), `daemon/call_flags.c`, `include/call_flags.h`, `include/call.h`, `daemon/codec.c`, `daemon/Makefile`, `t/Makefile`, `docs/noise_suppression.md`.

---

### Task 1: ABI header and loader

**Files:** Create `noise-suppress/ns_plugin.h`, `include/noise_suppress.h`, `daemon/noise_suppress.c`, `t/ns-dummy-plugin.c`, `t/test-noise-suppress.c`; Modify `daemon/Makefile` (add `noise_suppress.c` to SRCS), `t/Makefile` (register test like `test-resample`; build dummy plugin as `.so`).

**Interfaces:**
- Produces (`ns_plugin.h`): `#define NS_ABI_V1 1`; `struct ns_module_v1 { int abi_version; const char *name; const char *const *opts; /* NULL-terminated supported keys */ int (*init)(const char *const *kv); /* NULL-terminated "key=value", 0=ok */ void *(*open)(int rate, const char *const *kv); /* NULL = can't serve */ void (*process)(void *inst, int16_t *pcm, size_t n); void (*close)(void *inst); }`; plugin exports `const struct ns_module_v1 ns_module_v1;`.
- Produces (`noise_suppress.h`): `typedef struct ns_module ns_module_t; int noise_suppress_load(const char *dir, const char *name, char **module_opts /* "name.key=val" */); ns_module_t *noise_suppress_find(const char *name /* NULL=default */); void noise_suppress_set_default(const char *name); struct noise_suppress *noise_suppress_open(ns_module_t *, int rate, const char *const *kv); AVFrame *noise_suppress_frame(struct noise_suppress *, AVFrame *); void noise_suppress_close(struct noise_suppress **);` Stubs (macros) when `!WITH_TRANSCODING`.

- [ ] **Step 1: Write failing test** `t/test-noise-suppress.c`: with dummy plugin (halves every sample, supports opt `gain`) in a temp dir — assert `noise_suppress_load(dir,"dummy",NULL)==0`; `noise_suppress_find("dummy")!=NULL`; a 160-sample s16 mono AVFrame through `noise_suppress_frame` comes back halved with same `nb_samples`/`pts`; load of nonexistent name returns nonzero; plugin with wrong `abi_version` (second dummy `ns-dummy-badabi.so`) rejected; `noise_suppress_frame(NULL, f)==f`.
- [ ] **Step 2: Run** `make -C t test-noise-suppress` — Expected: FAIL (undefined symbols).
- [ ] **Step 3: Implement** header + loader per Interfaces. `dlopen(dir/name.so, RTLD_NOW|RTLD_LOCAL)`, `dlsym("ns_module_v1")`, check abi, call `init` with the `name.`-prefixed module opts (prefix stripped). `noise_suppress_frame` converts AVFrame→mono s16 if needed (reuse `resample.h`/PoC `noise_suppress_alkove.c` conversion), calls `process`, converts back; any unsupported format → return frame unchanged.
- [ ] **Step 4: Run** the test — Expected: PASS.
- [ ] **Step 5: Commit** `noise-suppress: plugin ABI and loader`.

### Task 2: Config options and startup load

**Files:** Modify `daemon/main.c` (GOptionEntry list near line 954; startup init near where `cc_init` is called), `include/main.h` (`struct rtpengine_config`), `etc/rtpengine.sample.conf`.

**Interfaces:** Consumes Task 1 loader. Produces config fields `char *noise_suppress_module_dir; char **noise_suppress_modules; char *noise_suppress_default; char **noise_suppress_module_opt;`.

- [ ] **Step 1: Add options** per Global Constraints (`G_OPTION_ARG_FILENAME` for dir, `G_OPTION_ARG_STRING` default, `G_OPTION_ARG_STRING_ARRAY` for the two lists — `--noise-suppress-modules` accepts comma list via existing array-option handling used for `listen-ng`).
- [ ] **Step 2: At startup** (after config parse, `with_transcoding` only): for each module call `noise_suppress_load`; on failure `die()` like `cc_init` does; then `noise_suppress_set_default` (default = first module if unset; unknown default → `die`).
- [ ] **Step 3: Verify** build `make -C daemon with_transcoding=yes`; run `rtpengine --noise-suppress-module-dir=<bad> --noise-suppress-modules=x ...` — Expected: exits with "failed to load" message; with the Task 1 dummy plugin dir — starts.
- [ ] **Step 4: Commit** `noise-suppress: config options and startup loading`.

### Task 3: ng-flags and call-path hooks

**Files:** Modify `daemon/call_flags.c` (near "allow transcoding", line ~709), `include/call_flags.h` (bitfields `noise_suppress_caller:1, noise_suppress_callee:1`; fields `str noise_suppress_module; GQueue/str_q noise_suppress_opts;` freed in the flags cleanup function), `include/call.h` (`ML_FLAG_NOISE_SUPPRESS (1LL<<29)`, `ML_FLAG_NOISE_SUPPRESS_PEER (1LL<<30)`; `ns_module_t *ns_module` + `char **ns_opts` on `struct call_monologue`), `daemon/codec.c`.

**Interfaces:** Consumes `noise_suppress_find/open/frame/close`. Port the direction logic from PoC commit `dbe24267` (`__codec_handlers_update`: sets flags on sink/source monologue, forces transcoding), the `ch->ns` handler field with `__free_ssrc_handler` cleanup, and the post-`__silence_detect` call in `packet_decoded_encode`.

- [ ] **Step 1: Write failing test**: extend `t/auto-daemon-tests-*.pl` pattern — new `t/auto-daemon-tests-noise-suppress.pl` starting the daemon with the dummy plugin, offer/answer PCMU↔PCMU with `noise-suppress-callee` and `noise-suppress-module=dummy`, send an RTP packet of constant payload, assert received payload is the plugin's halved output; a second case without the flag asserts payload unchanged; third with `noise-suppress-module=nosuch` asserts unchanged (fallback to default behaviour with default=dummy would suppress — so assert the **default** module is applied and an error is logged).
- [ ] **Step 2: Run** `make -C t daemon-tests-noise-suppress` — Expected: FAIL.
- [ ] **Step 3: Implement** flag parsing (`noise-suppress-opt=` repeatable → stored on flags), store resolved module + opts on the monologue when the direction flag is applied (unknown module → default + rate-limited `ilog(LOG_WARN|LOG_FLAG_LIMIT…)`), lazy `noise_suppress_open(ml->ns_module, frame->sample_rate, ml->ns_opts)` once per handler (`ns_tried` pattern from PoC; NULL = pass-through), warn when an opt key isn't in the module's `opts` list. Free `ns_opts` with the monologue.
- [ ] **Step 4: Run** the test — Expected: PASS; also run existing `make -C t daemon-tests` subset for transcoding — Expected: no regressions.
- [ ] **Step 5: Commit** `noise-suppress: generic ng-flags and call-path hooks`.

### Task 4: Alkove plugin

**Files:** Create `noise-suppress/alkove/ns_alkove.c`, `noise-suppress/alkove/Makefile` (`make ALKOVE_DIR=/path` → `ns_alkove.so`, links `$ALKOVE_DIR/target/python/libalkove.a -lm -ldl -lpthread`, `-fPIC -shared`, includes `ns_plugin.h` and `$ALKOVE_DIR/ios/ffi/include`).

**Interfaces:** Consumes `ns_plugin.h`. Exports `ns_module_v1` with name `"alkove"`, supported opts `{"print","sample",NULL}` (per-call enrolled voice paths). `init` kv: `models` (dir, default `/etc/rtpengine/alkove`), `print`, `sample` (global enrolled voice, replaces `ALKOVE_PRINT`/`ALKOVE_SAMPLE`). `open` kv may override `print`/`sample`. `process` wraps the PoC logic (AlkLive, fifo, `live_options` with lowPower=false and normalize=false) over int16 PCM, in place, delay-buffered with silence for the first samples as in the PoC.

- [ ] **Step 1: Write failing check**: run Task 3's test with `ns_alkove.so` swapped in and Alkove models present (manual; skip if `ALKOVE_DIR` unset) — Expected before implementing: module load fails.
- [ ] **Step 2: Implement** by porting `noise_suppress_alkove.c` from PoC `2bad981f`+`c3fadd3a`: models loaded once in `init` (replace `pthread_once` + `getenv`), no libav/resample (core converts), sample counts preserved.
- [ ] **Step 3: Verify** build the plugin; start rtpengine with `--noise-suppress-module-dir=<dir> --noise-suppress-modules=alkove --noise-suppress-module-opt=alkove.models=<models>`; make a noisy test call with `noise-suppress`; confirm cleaned audio and log line "Alkove models loaded".
- [ ] **Step 4: Commit** `noise-suppress: Alkove plugin`.

### Task 5: Docs

**Files:** Rewrite `docs/noise_suppression.md`; add flags to `docs/ng_control_protocol.md` and options to the daemon man page source if options are documented there.

- [ ] **Step 1:** Document ABI, writing a new module (RNNoise pointer), config, ng-flags, direction semantics, Alkove build.
- [ ] **Step 2: Commit** `noise-suppress: docs`.
