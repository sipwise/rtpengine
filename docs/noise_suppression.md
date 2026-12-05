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

## Writing a plugin

A plugin includes `noise-suppress/ns_plugin.h` and exports one symbol, `ns_module_v1`
(`struct ns_module_v1`, ABI version `NS_ABI_V1`):

- `name` — must match the file name (`alkove` for `alkove.so`).
- `opts` — NULL-terminated list of per-call option keys the plugin understands.
- `init(kv, log)` — once at load with the plugin's `noise-suppress-module-opt` entries as `key=value`, and
  rtpengine's logger (`log(level, fmt, ...)`, syslog levels); keep `log` for errors later on. Return 0 on success.
- `open(rate, kv)` — one instance per audio stream, with the per-call `noise-suppress-opt` entries;
  return NULL to leave that stream untouched.
- `process(inst, pcm, n)` — clean `n` mono 16-bit samples in place. Samples out must equal samples in; buffer
  internally if the engine has latency (emit silence until it has filled).
- `close(inst)`.

`process` runs on the media thread of the stream, one instance per stream, and must not block. A plugin must
not link FFmpeg or *rtpengine* internals; the core converts to and from the decoder's frame format. A version
mismatch is rejected at load time. See `noise-suppress/alkove/alkove.c` for a complete example and
`t/ns-dummy-plugin.c` for the smallest one.

## Alkove plugin

Build the Alkove C library with unwinding panics (the release profile aborts, which would kill *rtpengine*),
then the plugin:

    cd $ALKOVE_DIR && cargo build --profile python -p alkove-ios
    make -C noise-suppress/alkove ALKOVE_DIR=$ALKOVE_DIR

Install `alkove.so` into the module directory and put the models `alkove-focus-1.alk` and
`alkove-cue-1.alk` into the directory given by the `models` option. Plugin options:

| Where | Key | Meaning |
|---|---|---|
| module-opt | `models` | Model directory (default `/etc/rtpengine/alkove`) |
| module-opt | `print` | Enrolled voiceprint: 192 float32 LE values |
| module-opt | `sample` | A few seconds of the same voice, 16 kHz s16 LE mono. `print` and `sample` go together |

The enrolled voice is global and read once at startup; the plugin has no per-call options, because
`open` runs on the media thread and must not do file I/O.

Alkove runs at full quality with loudness normalisation off, so the call's level is not changed.

## RNNoise plugin

[RNNoise](https://github.com/xiph/rnnoise) is a small recurrent-network denoiser. It is far cheaper than Alkove
(about 1 ms per 20 ms frame, roughly 5% of a core per call) but it is designed for steady background noise,
not other people talking, and it works only on 48 kHz audio: the plugin resamples the call's audio (8 kHz, 16 kHz,
or any rate that divides 48000) up and back down with a small windowed-sinc filter. It has no options.

Build RNNoise as a static library with position-independent code, then the plugin:

    cd $RNNOISE_DIR && ./autogen.sh && ./configure --enable-static --disable-shared CFLAGS="-O3 -fPIC" && make
    make -C noise-suppress/rnnoise RNNOISE_DIR=$RNNOISE_DIR

Install `rnnoise.so` into the module directory and add `rnnoise` to `noise-suppress-modules`. Both plugins can be loaded
at once; pick one per call with `noise-suppress-module=rnnoise` and set a default with `noise-suppress-default`.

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
