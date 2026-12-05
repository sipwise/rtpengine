<!--
Copyright (C) 2026 Protocol Hermit <protocolhermit@gmail.com>

This file is part of rtpengine.

This program is free software: you can redistribute it and/or modify it under the terms of the
GNU General Public License as published by the Free Software Foundation, either version 3 of the
License, or (at your option) any later version.

This program is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY; without
even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU
General Public License for more details.

You should have received a copy of the GNU General Public License along with this program. If not,
see <https://www.gnu.org/licenses/>.
-->

# Noise suppression

*rtpengine* can clean the audio of a call while it is transcoding it. The core only provides a generic
hook; the actual engine (Alkove, RNNoise, ...) is a runtime plugin: a shared object `<name>.so` loaded
from a directory at startup. Which engine a call uses is a matter of configuration and ng-flags.

Noise suppression runs in the transcoding path, so it is only available in builds with transcoding
(`with_transcoding=yes`). Enabling it on a call forces that call's audio through the transcoder even if both
sides use the same codec.

## Configuration

| Option | Meaning |
|---|---|
| `noise-suppress-module-dir` | Directory holding the plugins (default `/usr/lib/rtpengine/noise-suppress`) |
| `noise-suppress-modules` | Plugins to load at startup, repeatable or comma separated, e.g. `alkove,rnnoise` |
| `noise-suppress-default` | Plugin used when a call doesn't name one (default: the first one loaded) |
| `noise-suppress-module-opt` | `name.key=value`, repeatable, handed to that plugin's `init` (e.g. `alkove.models=/etc/rtpengine/alkove`) |

A plugin that fails to load or initialise is a fatal startup error.

## ng-flags

| Flag | Meaning |
|---|---|
| `noise-suppress` | Clean audio in both directions |
| `noise-suppress-caller` | Clean what the offerer says |
| `noise-suppress-callee` | Clean what the answerer says |
| `noise-suppress-module=NAME` | Use this plugin for the call (also accepted as a dictionary key); unknown name = default plugin, with a warning |
| `noise-suppress-opt=KEY=VALUE` | Per-call option for the plugin (repeatable; also a list-valued dictionary key). Keys the plugin doesn't list as supported are ignored with a warning |

The module and options are chosen the first time a direction is enabled on a call and then stay fixed.
If no plugin is loaded the call continues unmodified and an error is logged.

## Quick start (RNNoise)

```bash
# 1. rtpengine with transcoding
make with_transcoding=yes     # in the daemon/ directory

# 2. the plugin (see "Installing RNNoise" for the library)
make -C noise-suppress/rnnoise RNNOISE_DIR=$HOME/rnnoise
sudo install -D rnnoise.so /usr/lib/rtpengine/noise-suppress/rnnoise.so   # run from noise-suppress/rnnoise

# 3. start rtpengine with it loaded
rtpengine --config-file=/etc/rtpengine/rtpengine.conf --noise-suppress-modules=rnnoise
```

Then send `noise-suppress-callee` in the `flags` list of the `offer`/`answer` (see [Using it in calls](#using-it-in-calls)).

## Installation

### Prerequisites

- *rtpengine* built with transcoding (`with_transcoding=yes`, needs FFmpeg development libraries). Without it the
  options exist but noise suppression does nothing.
- A C compiler and `make` for the plugins. Plugins are built outside the *rtpengine* build and only need
  `noise-suppress/ns_plugin.h`.
- Plugin directory, readable by the user *rtpengine* runs as: `/usr/lib/rtpengine/noise-suppress` by default
  (change it with `noise-suppress-module-dir`).

```bash
sudo mkdir -p /usr/lib/rtpengine/noise-suppress
```

### Installing RNNoise

RNNoise is built as a static, position-independent library and linked into `rnnoise.so`, so nothing else has to
be installed on the target host. It needs no models or options.

```bash
git clone https://github.com/xiph/rnnoise.git $HOME/rnnoise
cd $HOME/rnnoise
./autogen.sh        # downloads the model on first run; needs autoconf, automake, libtool, curl
./configure --enable-static --disable-shared CFLAGS="-O3 -fPIC"
make

cd /path/to/rtpengine
make -C noise-suppress/rnnoise RNNOISE_DIR=$HOME/rnnoise
sudo install noise-suppress/rnnoise/rnnoise.so /usr/lib/rtpengine/noise-suppress/
```

RNNoise works at 48 kHz. The plugin resamples 8 kHz, 16 kHz or any rate dividing 48000, so it works for
G.711, G.722 and Opus streams alike. A stream at any other rate is left untouched.

### Installing Alkove

Alkove is a Rust library with a C interface. Build it with the `python` profile, which keeps panics unwinding;
the release profile aborts and a panic would then kill *rtpengine*.

```bash
cd $ALKOVE_DIR
cargo build --profile python -p alkove-ios        # produces target/python/libalkove.a

cd /path/to/rtpengine
make -C noise-suppress/alkove ALKOVE_DIR=$ALKOVE_DIR
sudo install noise-suppress/alkove/alkove.so /usr/lib/rtpengine/noise-suppress/

sudo mkdir -p /etc/rtpengine/alkove
sudo cp alkove-focus-1.alk alkove-cue-1.alk /etc/rtpengine/alkove/
```

`alkove-focus-1.alk` and `alkove-cue-1.alk` are the models; they live in the directory named by the `models`
option (default `/etc/rtpengine/alkove`). Alkove is far heavier than RNNoise (see [Benchmarks](#benchmarks)), so
size the host accordingly.

**Enrolling a voice (optional).** Without enrolment Alkove removes noise in general. With an enrolled voice it
keeps that speaker and suppresses everyone else, which is the only mode that deals with background talkers.
Enrolment needs two files made from a few seconds (about 10-12 s works well) of clean speech from one person:

```bash
# 1. the sample the plugin keeps: 16 kHz, signed 16-bit little-endian, mono, one speaker only
ffmpeg -i recording.wav -ss 30 -t 12 -ac 1 -ar 16000 -f s16le sample.raw

# 2. the voiceprint: build the helper once, then run it on the sample
make -C noise-suppress/alkove ALKOVE_DIR=$ALKOVE_DIR enroll
noise-suppress/alkove/enroll alkove-timbre-1.alk sample.raw print.bin     # "wrote 192 floats to print.bin"

sudo cp sample.raw print.bin /etc/rtpengine/alkove/
```

`alkove-timbre-1.alk` is a third Alkove model, used only by this helper (the daemon does not load it); Alkove
downloads it to `~/.cache/alkove/<hash>/`. `print.bin` is 768 bytes, 192 float32 values, and is tied to that
model version. Then set `alkove.print` and `alkove.sample` as shown below.

Use a clean recording of one speaker: a sample with another voice in it enrols the wrong person, and the
helper cannot tell (a quick check is to run the helper on two parts of the file and compare the prints). The
voice is global (one speaker for all Alkove calls) and read once at startup, so restart *rtpengine* to change it.

### Running *rtpengine* with the modules

Add the options to the `[rtpengine]` section of `/etc/rtpengine/rtpengine.conf`, or pass them on the command line
(`--noise-suppress-modules=...`):

```ini
noise-suppress-module-dir = /usr/lib/rtpengine/noise-suppress
noise-suppress-modules    = rnnoise,alkove
noise-suppress-default    = rnnoise
noise-suppress-module-opt = alkove.models=/etc/rtpengine/alkove
# only with an enrolled voice:
# noise-suppress-module-opt = alkove.print=/etc/rtpengine/alkove/print.bin
# noise-suppress-module-opt = alkove.sample=/etc/rtpengine/alkove/sample.raw
```

Restart *rtpengine*. Every listed plugin is loaded at startup, and any failure (missing file, ABI mismatch,
failing `init`, unreadable models) stops *rtpengine* with an error, so a misconfiguration is seen immediately
rather than on the first call. Load only the plugins you use: each one costs memory.

## Using it in calls

Noise suppression is requested per call through the ng control protocol; nothing happens unless a flag asks
for it. Add flags to the `flags` list of an `offer` or `answer`:

```json
{
  "command": "offer",
  "call-id": "abc123",
  "from-tag": "tag-a",
  "sdp": "...",
  "flags": ["noise-suppress-caller", "noise-suppress-module=rnnoise"]
}
```

| Goal | Flags |
|---|---|
| Clean the offerer's audio with the default plugin | `noise-suppress-caller` |
| Clean the answerer's audio | `noise-suppress-callee` |
| Clean both directions | `noise-suppress` |
| Use a specific plugin | add `noise-suppress-module=alkove` |
| Pass a per-call plugin option | add `noise-suppress-opt=KEY=VALUE` (only keys the plugin lists in `opts`) |

Things to know:

- **Direction** is about who is speaking: `noise-suppress-caller` cleans what the caller sends, before it
  reaches the callee.
- **Transcoding is forced** for the cleaned direction, even when both sides use the same codec, because the audio
  has to be decoded, processed and re-encoded. Expect some extra delay (RNNoise about 23 ms, Alkove about 40 ms) and
  CPU use. Budget per [Benchmarks](#benchmarks).
- **First wins**: the plugin and options are fixed the first time a direction is enabled on the call. A later
  `answer`, re-INVITE or `offer` cannot switch plugin mid-call.
- **Fallbacks**: an unknown `noise-suppress-module` uses the default plugin and logs a warning; if no plugin is
  loaded the call carries on unmodified and an error is logged; an unsupported option key is ignored with a warning.
- The flags can also be sent as the dictionary keys `noise-suppress-module` (string) and `noise-suppress-opt`
  (list of `KEY=VALUE` strings). See [ng_control_protocol.md](ng_control_protocol.md).

**Choosing a plugin:** RNNoise for steady noise at scale (about 12-14 calls per CPU); Alkove with an enrolled voice
when background talkers matter and capacity is not a concern (about 2-3 calls per CPU, 2 cores for an enrolled call).

**Checking it works:** make a test call with one of the flags and listen to the far side; the cleaned direction
is audibly quieter in the pauses. Look in the *rtpengine* log for plugin warnings.

## Adding a new noise suppression module

A module is one shared object `<name>.so` that exports one struct. The core is generic, so adding an engine
needs **no changes to *rtpengine* itself**: write it, build it, add the name to `noise-suppress-modules`.

### 1. The interface

`noise-suppress/ns_plugin.h` is the whole contract. The plugin exports
`const struct ns_module_v1 ns_module_v1` (ABI version `NS_ABI_V1`):

| Field | Meaning |
|---|---|
| `abi_version` | Must be `NS_ABI_V1`; any other value is rejected at load |
| `name` | Must equal the file name without `.so` |
| `opts` | NULL-terminated list of per-call option keys the plugin accepts (may be NULL) |
| `init(kv, log)` | Once at load, from `noise-suppress-module-opt` (`key=value` strings, NULL-terminated), plus rtpengine's logger `log(level, fmt, ...)` using syslog levels. Keep `log` for later errors. Return 0 on success, non-zero aborts startup. May be NULL |
| `open(rate, kv)` | One instance per audio stream, with the call's `noise-suppress-opt` entries. Return a handle, or NULL to leave this stream untouched |
| `process(inst, pcm, n)` | Clean `n` mono 16-bit samples **in place** |
| `close(inst)` | Free the instance |

Rules for `process`:

- It runs on the stream's media thread, in real time, one instance per stream. It must **not block**: no file or
  network I/O, no waiting for locks held elsewhere, no large allocations. Do I/O in `init`, not in `open`.
- Samples out **must equal** samples in. If the engine works in fixed frames or has look-ahead, buffer
  internally and output silence until the buffer is filled (Alkove does this; RNNoise's resampler too).
- Input is mono signed 16-bit at the rate given to `open` (the core converts to and from the decoder's frame
  format). Return NULL from `open` for rates you cannot handle.
- Do not link FFmpeg or any *rtpengine* internals. A plugin is a self-contained library plus `ns_plugin.h`.
- Never call `exit()` or let a panic or exception cross the boundary; that takes down *rtpengine*.

### 2. A minimal plugin

This is the smallest working plugin (a gain stage; compare `t/ns-dummy-plugin.c`). Copy it as a starting point:

```c
#include "ns_plugin.h"      // from rtpengine's noise-suppress/
#include <stdlib.h>

static const char *const opts[] = { "gain", NULL };      // per-call option keys

static void *m_open(int rate, const char *const *kv) {
	return malloc(1);                                     // per-stream state goes here
}
static void m_process(void *inst, int16_t *pcm, size_t n) {
	for (size_t i = 0; i < n; i++)
		pcm[i] /= 2;                                  // your engine runs here
}
static void m_close(void *inst) { free(inst); }

const struct ns_module_v1 ns_module_v1 = {
	.abi_version = NS_ABI_V1,
	.name = "mymodule",                                   // = mymodule.so
	.opts = opts,
	.open = m_open,
	.process = m_process,
	.close = m_close,
};
```

Add `init` when the engine needs one-time setup (loading a model, reading `key=value` options, keeping the
logger). Parse `kv` with a small helper that looks for `key=` prefixes. For a real example with models and options
read `noise-suppress/alkove/alkove.c`, and `noise-suppress/rnnoise/rnnoise.c` for one that resamples to a
fixed internal rate.

### 3. Build and install

Compile with `-fPIC -shared`, linking third-party engines **statically** where you can so the target host needs
no extra libraries:

```bash
cc -O2 -Wall -Wextra -fPIC -shared -I/path/to/rtpengine/noise-suppress \
   -o mymodule.so mymodule.c /path/to/libengine.a -lm
sudo install mymodule.so /usr/lib/rtpengine/noise-suppress/
```

For a repository module follow the existing layout: `noise-suppress/<name>/<name>.c`, a `Makefile` with
`<NAME>_DIR ?=` pointing at the engine's source, a `.gitignore` for `<name>.so`, and a section in this document.

### 4. Enable and test

1. Add the name to `noise-suppress-modules` (and `noise-suppress-default` if wanted); pass options as
   `noise-suppress-module-opt = mymodule.key=value`. Restart *rtpengine*; an ABI or name mismatch aborts startup
   with a clear error.
2. Make a call with `noise-suppress-module=mymodule` and the direction flag you want.
3. Automated check: copy `t/ns-dummy-plugin.c` and `t/auto-daemon-tests-noise-suppress.pl` to build a test
   plugin and drive it through a real call. Run the whole suite with `make -C t all-tests`.
4. Measure before you ship: run N real-time calls pinned to one CPU (see [Benchmarks](#benchmarks)) and note the
   call count at which p99 latency passes about 60 ms.

### Compatibility

The loader checks `abi_version` and refuses a plugin built for a different ABI at startup instead of crashing on
the first call. Rebuild plugins against the `ns_plugin.h` of the *rtpengine* version they run with.

## Benchmarks

Measured on an Intel i7-8565U laptop (4 cores / 8 threads, 1.8 GHz base), PCMU 8 kHz calls through *rtpengine*
with the caller side cleaned. Real speech was mixed with noise at 10 dB SNR. Your hardware will differ; treat the
numbers as relative.

### Quality

Voice-frame magnitude-spectrum SNR against the clean reference (sample-wise SNR is not meaningful for neural
enhancers, which do not preserve phase). "Cut" is the drop in level of the noise-only sections.

| Input (10 dB SNR) | In | RNNoise out | Alkove out |
|---|---|---|---|
| voice 1 + three other talkers | 13.2 dB | 7.8 dB, background cut 2.8 dB | 12.3 dB, background cut 0.9 dB |
| voice 1 + pink noise | 12.6 dB | 13.2 dB, noise cut 46 dB | 8.4 dB (voice gain 0.59), noise cut 67 dB |
| voice 2 + pink noise | 12.1 dB | 15.0 dB | 14.3 dB |

- Steady noise: both engines remove it; RNNoise preserves the voice better, Alkove cuts harder but attenuates the voice.
- Background voices: neither removes them without help (RNNoise 3-4 dB, Alkove unenrolled about the same).
- Alkove with an enrolled voiceprint cuts babble by about 10 dB while keeping the target voice, but costs about
  2 cores per call, and in testing it occasionally silenced a clean single-speaker stream.
- Output quality is identical across all concurrent calls of the same input (minimum equals mean): load shows up
  as latency and packet loss, never as degraded audio.
- Plugin latency: RNNoise about 23 ms, Alkove about 40 ms.

### Capacity

`rtpengine` pinned with `taskset`, real-time calls of 23 s, rotating over the three inputs above. A call count is
"handled" when loss is 0 and p99 latency stays under about 60 ms.

| Module | 1 CPU | 2 CPUs |
|---|---|---|
| RNNoise | 14 calls (p99 46 ms); 16 queue (p99 344 ms) | 24 calls (p99 29 ms); 28 queue (p99 568 ms) |
| Alkove | 2 calls (p99 30 ms); 3 lose packets | 6 calls (p99 39 ms); 8 queue (p99 177 ms) |

CPU cost per call: RNNoise about 4-5% of a core, Alkove about 14-20%. Past the limit calls first queue (latency
in seconds) and then drop packets, e.g. RNNoise on 1 CPU lost 17% at 24 calls. Alkove with an enrolled voice was
not benchmarked here. A "CPU" above is one hardware thread with its sibling idle.

### Choosing a module

| | RNNoise | Alkove |
|---|---|---|
| Steady noise (fans, hiss) | very good | very good, may dim the voice |
| Background talkers | poor | poor unenrolled, good enrolled |
| Cost per call | ~5% of a core | ~15-20% (2 cores enrolled) |
| Calls per CPU | ~12-14 | ~2-3 |
| Dependencies | static libRNNoise | Alkove Rust library and models |
