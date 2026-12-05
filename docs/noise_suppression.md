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
