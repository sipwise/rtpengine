# Noise suppression as a plugin module — design

## Intent
Noise suppression in rtpengine must be engine-agnostic. The core gets a small generic hook; each engine
(Alkove first, then RNNoise and later better ones) lives in its own folder and is loaded at runtime as a
`.so`, selected by configuration. Adding an engine must not require touching core code.
(An earlier PoC hard-wired Alkove into the daemon; it is reverted and replaced by this.)

## Goals
- Core changes (call.c/codec.c/call_flags.c/options/Makefile) are generic, with no engine names.
- One common plugin entry point; all engines go through the same call, then control returns to rtpengine.
- Generic ng-flags; a flag is honoured only if the selected module supports it.
- Engine chosen by config, optionally overridden per call.
- Alkove ported as the first plugin.

## Non-goals
Plugin sandboxing, hot reload, RNNoise itself (next round), changing codec/transcoding behaviour.

## Anti-goals
Plugins linking FFmpeg or rtpengine internals; any engine name in core code.

## Constraints
- Runs in the transcoding path (`packet_decoded_encode` in codec.c) on the media thread, one instance per output SSRC handler.
- Alkove is a Rust static lib built with unwinding panics (release profile aborts and would kill rtpengine); the plugin `.so` embeds it.
- Precedent for optional dlopen libs: `lib/cchain.c`, `lib/evs.c`.

## Approaches considered
1. Build-time modules (`with_<name>=yes`, table registration): simplest, but needs a rebuild per engine.
2. Runtime `.so` plugins (chosen by user): needs stable ABI + loader, but engines ship independently.

## Design
**Layout:** `noise-suppress/ns_plugin.h` (public, versioned ABI); `noise-suppress/alkove/` (own Makefile -> `ns_alkove.so`); later `noise-suppress/rnnoise/`. Core Makefile knows no engine.

**ABI (my call):** plugin exports `ns_module_v1` containing: abi_version, name, NULL-terminated supported-opts list,
`init(opts)`, `open(rate, opts)` -> instance (NULL = can't serve, pass-through), `process(inst, int16 *pcm, n)` in place
mono PCM, `close(inst)`. Plugins buffer internally; samples out == samples in. Loader rejects abi_version mismatch.
Core converts AVFrame <-> int16 PCM (reusing resample code).

**Core:** `daemon/noise_suppress.c` = loader/registry. Hooks in codec.c: existing generic direction logic
(`noise_suppress_caller/callee` -> monologue flags) and one process call after DTMF/silence detection; free on handler free.
Monologue stores pointer to chosen module (my call; one field in call.h).

**ng-flags:** `noise-suppress`, `noise-suppress-caller`, `noise-suppress-callee` (direction, core);
`noise-suppress-module=<name>` (per-call engine); `noise-suppress-opt=key=value` (repeatable, passed to `open`;
unsupported keys ignored with a warning from the core based on the supported list).

**Config (my call):** `noise-suppress-module-dir`, `noise-suppress-modules = alkove,rnnoise` (loaded at startup),
`noise-suppress-default`, repeatable `noise-suppress-module-opt = alkove.models=/path` passed to `init`
(replaces `ALKOVE_*` env vars: models dir, enrolled voiceprint/sample).

**Order:** revert PoC (done, `git revert`) -> generic core -> Alkove plugin -> docs rewrite.

## Left to the builder
Exact struct field names, option-parsing helpers, how to build the Rust lib into the `.so`, tests (unit test for loader
with a dummy plugin; manual Alkove call test).
