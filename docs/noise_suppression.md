# Noise suppression

Removes background noise from the audio of a call while rtpengine transcodes it.
Proof of concept. Engine today: [Alkove](https://github.com/alkove-ai/alkove) (local, no network).
The framework is engine-agnostic: another engine is one new file plus three small edits
(see [Adding a backend](#adding-a-backend)).

## Using it

Build (Alkove must be built with unwinding panics, the default release profile aborts and would
take rtpengine down on a model panic):

    cd $ALKOVE_DIR && cargo build --profile python -p alkove-ios
    cd rtpengine/daemon && make with_alkove=yes ALKOVE_DIR=$ALKOVE_DIR

Without `with_alkove=yes` nothing is compiled in and the flags below are accepted but do nothing.

Run: models in `/etc/rtpengine/alkove/` (`alkove-focus-1.alk`, `alkove-cue-1.alk`), or set `ALKOVE_MODELS`.

Environment variables (read once, at the first cleaned call):

| Variable | Meaning |
|---|---|
| `ALKOVE_MODELS` | model directory (default `/etc/rtpengine/alkove`) |
| `RTPENGINE_NS_BACKEND` | engine name to use (default: the first one compiled in) |
| `ALKOVE_PRINT`, `ALKOVE_SAMPLE` | optional enrolled caller voice: 192 float32 LE voiceprint, and ~6 s of that voice as 16 kHz s16 LE mono. One voice for every call. |

Call flags (ng `flags` list, on `offer` and/or `answer`):

| Flag | Cleans the audio... | Heard by |
|---|---|---|
| `noise-suppress-caller` | spoken by the offerer (from-tag side) | the answerer |
| `noise-suppress-callee` | spoken by the answerer | the offerer |
| `noise-suppress` | both directions | both |

One direction costs one stream of CPU, both cost two. The direction that is not flagged is
untouched and keeps its normal path (no forced transcoding). The flag may be given on the offer,
on the answer, or both; the result is the same.

Cost: about 20-25% of a core per cleaned 8 kHz stream (measured on an 8-core machine,
noisy). Enrolling a voice costs noticeably more. Cleaned streams lose kernel forwarding.

## Where it sits in the media path

Per stream, in `packet_decoded_encode()` (`daemon/codec.c`):

    RTP in -> jitter buffer -> decode (PCM) -> DTMF detect -> silence detect
           -> [ noise suppression ] -> encode -> RTP out

* It runs on decoded PCM, so it needs the transcoding engine. A flagged direction is forced
  through it even when both sides use the same codec (`force_transcoding` is set for that sink).
* It runs after DTMF and silence detection on purpose: in-band tones are read before the cleaner
  can attenuate them. (In-band DTMF *passing through* the cleaner is untested.)
* Frame size and `pts` are preserved: the cleaner returns exactly as many samples as it got
  (an internal FIFO absorbs the engine's own hop size), so packetisation and RTP timing do not change.
  The first 20 ms of a stream goes out as silence while the engine fills its look-ahead
  (about 58 ms total added delay).
* Any error or odd input (non-mono, engine failure) returns the original frame unchanged:
  audio keeps flowing, never muted.

### Working in parallel with transcoding

* Transcoding is not paused or serialised for cleaning. The cleaner is one more step inside the
  per-stream frame callback that decode and encode already run in.
* State is per stream. Each output SSRC handler (`struct codec_ssrc_handler`) owns one
  `struct noise_suppress` (created on its first frame, freed with the handler in
  `__free_ssrc_handler`). Streams do not share any mutable cleaner state, so different calls and
  the two directions of one call are cleaned concurrently on whichever threads process them.
* The only shared data is the engine's read-only model, loaded once with `pthread_once` and
  referenced by every instance.
* Capacity is therefore CPU-bound and scales with cores: budget about 4 cleaned streams per core.

## How the direction is decided

The flag is stored on the monologue that *receives* the cleaned audio, and checked per frame
(`ML_ISSET(media_out->monologue, NOISE_SUPPRESS)`).

| Bit (`include/call.h`) | On | Meaning |
|---|---|---|
| `ML_FLAG_NOISE_SUPPRESS` | the receiver | audio sent to this monologue is cleaned |
| `ML_FLAG_NOISE_SUPPRESS_PEER` | the offerer | audio sent to the answerer is cleaned, applied when it appears |

Why two bits: `__codec_handlers_update(source, sink, ...)` is called with the sink being the
*offerer* during an offer, but the answerer's monologue does not exist yet. So on the offer:

* `noise-suppress-callee` -> `NOISE_SUPPRESS` on the sink (the offerer hears cleaned audio);
* `noise-suppress-caller` -> `NOISE_SUPPRESS_PEER` on the sink (parked).

On the answer (source = offerer, sink = answerer): a parked `_PEER` becomes `NOISE_SUPPRESS` on
the answerer. Flags given on the answer are handled the same way. The code is the block
commented "Noise suppression direction" in `daemon/codec.c`. The `noise-suppress*` flags are
parsed in `daemon/call_flags.c` into `noise_suppress_caller` / `noise_suppress_callee`
(`include/call_flags.h`); `noise-suppress` sets both.

## Code layout

| File | Role |
|---|---|
| `include/noise_suppress.h` | public API (`new` / `frame` / `free`) and `struct ns_backend`, the plugin interface. Compiles to no-op macros when no engine is built. |
| `daemon/noise_suppress.c` | the framework: backend table, selection, dispatch. Knows nothing about any engine. |
| `daemon/noise_suppress_alkove.c` | the Alkove backend (everything Alkove-specific lives here) |
| `daemon/codec.c` | hooks: per-handler instance, direction logic, the call in the frame path |
| `daemon/call_flags.c`, `include/call_flags.h`, `include/call.h` | flags and monologue bits |
| `daemon/Makefile` | `with_alkove=yes` block |

`WITH_NOISE_SUPPRESS` means "at least one backend is compiled in"; `WITH_ALKOVE` means the
Alkove one is.

### The backend interface

    struct ns_backend {
        const char *name;
        void *(*new)(int clockrate);
        AVFrame *(*frame)(void *inst, AVFrame *frame);
        void (*free)(void *inst);
    };

* `new`: one call per stream, with the stream's sample rate. Return `NULL` if it cannot serve it:
  audio then passes through uncleaned.
* `frame`: gets one decoded `AVFrame` (mono; PCM of any libav sample format) and must return a
  frame with the same `nb_samples`. It may clean in place, or return a new frame after freeing
  the old one. On error, return the input untouched. Never block: it runs in the media path.
* `free`: release the instance.

Instances are never shared between streams, so a backend needs no locking of its own. Anything
global (models, tables) should be loaded once with `pthread_once` and treated as read-only.

## Adding a backend

Example: RNNoise.

1. Write `daemon/noise_suppress_rnnoise.c` (copy `noise_suppress_alkove.c` as the template,
   it shows resampling to float, a FIFO for hop-size mismatch, and error pass-through). Export
   `const struct ns_backend ns_backend_rnnoise`. Wrap it in
   `#if defined(WITH_TRANSCODING) && defined(WITH_RNNOISE)`.
2. In `daemon/noise_suppress.c`, add under `#ifdef WITH_RNNOISE`: the `extern` declaration and one
   line in `backends[]`.
3. In `daemon/Makefile`, copy the `with_alkove` block as `with_rnnoise`: add the source, and
   `-DWITH_RNNOISE -DWITH_NOISE_SUPPRESS` to `CFLAGS`, the library to `LDLIBS`.
4. Run with `RTPENGINE_NS_BACKEND=rnnoise` (or build only that one in, it becomes the default).

The flags, direction logic and `codec.c` hooks need no change.

## Known limits

* One engine per process (`RTPENGINE_NS_BACKEND`), not per call. Per-call choice would need the
  name stored on the monologue and `noise_suppress_new` to take it.
* One enrolled voice for all calls, loaded from files (Alkove backend only).
* Tested on a synthetic call over localhost with synthetic noise and a recorded voice, not on a real
  phone call. Crowd (speech-like) noise is only partly removed; steady and street noise is removed well.
* Unverified: in-band DTMF through the cleaner, first words after long silence, re-INVITE
  direction changes, 16 kHz and wider streams.
