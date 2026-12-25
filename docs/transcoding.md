# Transcoding

Currently transcoding is supported for audio streams. The feature can be disabled on a compile-time
basis, and is enabled by default.

Even though the transcoding feature is available by default, it is not automatically engaged for
normal calls. Normally *rtpengine* leaves codec negotiation up to the clients involved in the call
and does not interfere. In this case, if the clients fail to agree on a codec, the call will fail.

The transcoding feature can be engaged for a call by instructing *rtpengine* to do so by using
one of the transcoding options in the *ng* control protocol, such as `transcode` or `ptime` (see below).
If a codec is requested via the `transcode` option that was not originally offered, transcoding will
be engaged for that call.

With transcoding active for a call, all unsupported codecs will be removed from the SDP. Transcoding
happens in userspace only, so in-kernel packet forwarding will not be available for transcoded codecs.
However, even if the transcoding feature has been engaged for a call, not all codecs will necessarily
end up being transcoded. Codecs that are supported by both sides will simply be passed through
transparently (unless repacketization is active). In-kernel packet forwarding will still be available
for these codecs.

The following codecs are supported by *rtpengine*:

* G.711 (a-Law and µ-Law)
* G.722
* G.723.1
* G.729
* Speex
* GSM
* iLBC
* Opus
* AMR (narrowband and wideband)
* EVS (if supplied -- see below)
* Codec 2 (if built with *libcodec2* -- see below)

Codec support is dependent on support provided by the `ffmpeg` codec libraries, which may vary from
version to version. Use the `--codecs` command line option to have *rtpengine* print a list of codecs
and their supported status. The list includes some codecs that are not listed above. Some of these
are not actual VoIP codecs (such as MP3), while others lack support for encoding by *ffmpeg* at the
time of writing (such as QCELP or ATRAC). If encoding support for these codecs becomes available
in *ffmpeg*, *rtpengine* will be able to support them.

Audio format conversion including resampling and mono/stereo up/down-mixing happens automatically
as required by the codecs involved. For example, one side could be using stereo Opus at 48 kHz
sampling rate, and the other side could be using mono G.711 at 8 kHz, and *rtpengine* will perform
the necessary conversions.

If repacketization (using the `ptime` option) is requested, the transcoding feature will also be
engaged for the call, even if no additional codecs were requested.

## Opus packet loss recovery

Set the local Opus codec option `dred_duration` in the initial offer to enable
Deep Redundancy (DRED) on a transcoded leg. For example, when offering Opus
to a peer on behalf of a PCMA endpoint, use this NG codec dictionary.

```json
{"codec":{"transcode":["opus/48000/2/64000/20//packet_loss=25;dred_duration=200"]}}
```

If the peer selects Opus, the encoder can include redundancy for earlier
speech. On the return path the peer must itself send compatible DRED data.
The models in libopus 1.5 and 1.6 are incompatible. An Opus negotiation alone
does not establish that either side sends or can use DRED.

For recovery, the daemon needs a nonzero `--dtx-delay` and synchronous
transcoding (`--codec-num-threads=0`). The global delay adds latency to
buffered streams. Setting `dred_duration` does not change it. At each missing
frame's playout time the decoder can use the next packet already in the DTX
queue if its redundancy covers that frame within the configured window.
The next packet stays queued for normal decoding.

Recovery requires a matching sequence and timestamp gap at a fixed packet
duration. A new talkspurt, a pause with continuous sequence numbers, or
missing or incompatible redundancy leaves normal DTX handling in place.
By default the native Opus decoder emits one silent frame per missing
packet interval at the decoder sample rate. This keeps the next received
frame in its original time slot, including when DRED is disabled.
Configured comfort noise (`--dtx-cn-params`) still takes precedence over silence.

No additional buffering is introduced. Passthrough streams, asynchronous
decoding and external codec chains do not use this recovery path.

### Opus DRED signalling

With `dred_duration` enabled, the native Opus transcoder advertises the
experimental bitstream used by DRED-enabled libopus 1.6 and 1.6.1.
[Opus DRED, draft 07, section 5](https://datatracker.ietf.org/doc/html/draft-ietf-mlcodec-opus-dred-07#section-5)
proposes ID 32 and specifies temporary ID 126 with a two-byte prefix
(`0x44 0x0c`) during experimentation. The extension number is part of
the Opus payload. It is independent of the RTP payload type and header
extensions.

The draft names the duration parameters with `ext32`. For this
experimental profile, rtpengine uses ID 126 in the SDP lists and in the
`extN` parameter names, following the naming convention in
[Opus extensions, draft 07, section 3](https://datatracker.ietf.org/doc/draft-ietf-mlcodec-opus-extension/07/).
The `ext126` names are an interim convention. Verify that the peer
understands the same version of the experiment before enabling it.
ID 126 alone does not identify the model version.

For an Opus endpoint originating the offer, apply the local policy to the
offered codec with `set` when adding PCMA.

```json
{"codec":{"transcode":["PCMA"],"set":["opus/48000/2/64000/20//packet_loss=25;dred_duration=200"]}}
```

For example, the Opus peer may send the following format parameters.

```sdp
a=fmtp:111 extensions=126;ext126-dred-duration=80;sprop-extensions=126;sprop-ext126-dred-duration=200
```

* The peer's `ext126-dred-duration` limits the history sent **to** that
  peer to 80 ms. The local encoder uses the lower of this limit and its
  configured 200 ms. A re-offer can change this limit on the same payload
  type without resetting the RTP clock.
* The peer's `sprop-ext126-dred-duration` describes what it may send **to
  rtpengine**. On a compatible build, changing only `sprop-extensions` or
  `sprop-ext126-dred-duration` leaves the encoder settings unchanged,
  even if the new sender duration is zero. The local recovery window
  remains 200 ms. The generated answer can therefore advertise 200 ms
  for reception and 80 ms for transmission. Receive support is advertised
  only with synchronous DTX lookahead and no configured DTX comfort noise.
  With `--dtx-cn-params`, a peer configured out of band can still send
  compatible redundancy. The decoder tries it before generating comfort noise.
* A zero, malformed or sub-10 ms receive limit disables sending DRED.
  The draft spelling `ext32-dred-duration` is also honoured as an upper
  bound. Repeated or mixed limits use the smallest value.
* If the peer supplies an `extensions` list, it must include 126.
  A malformed list or a list containing only 32 disables transmission of
  this experimental extension. The ordinary Opus stream continues.
  The opposite direction is independent. Without a receiver list, the
  explicit local setting still applies for out-of-band deployments,
  subject to any supplied receive limit.

The encoder stores redundancy in blocks. The actual history may be shorter
than the signalled maximum. After encoding, rtpengine checks the oldest
sample offset without synthesising audio. If it exceeds the limit, the
packet is sent with plain padding, preserving the primary audio and in-band
FEC. A 40 ms maximum can leave less than one complete 20 ms frame.

The public libopus API does not expose a wire format selector. Local
advertisement requires a DRED-enabled build reporting libopus 1.6 or
1.6.1, including their fixed-point variants. Custom builds must use the
same bitstream as the corresponding release.

Libopus 1.5 uses ID 126 with prefix `0x44 0x0a` (D10), incompatible with
`0x44 0x0c` (D12). On 1.5 and unrecognised versions, rtpengine omits local
DRED declarations. Either an extension list or a DRED duration from the peer,
including sender-only `sprop-` parameters, disables DRED transmission on
these builds. Manual DRED then requires compatible endpoints configured
out of band with those parameters absent. A mismatched model prefix
cannot recover a lost frame. The normal DTX fallback still applies.

With old headers or DRED disabled at build time, rtpengine continues
ordinary Opus transcoding without advertising local DRED support.
Opus passthrough forwards the endpoints' DRED parameters and leaves the
encoded media untouched. The endpoints enforce their own limits in this case.

## G.729 support

As *ffmpeg* does not currently provide an encoder for G.729, transcoding support for it is available
via the [bcg729](https://www.linphone.org/technical-corner/bcg729/) library
(mirror on [GitHub](https://github.com/BelledonneCommunications/bcg729)). The build system looks for
the *bcg729* headers in a few locations and uses the library if found. If the library is located
elsewhere, see `daemon/Makefile` to control where the build system is looking for it.

In a Debian build environment, `debian/control` lists a build-time dependency
on *bcg729*. Newer Debian releases (currently *bullseye*, *bookworm*, *sid*)
include *bcg729* as a package so nothing needs to be done there. Older Debian
releases do not currently include a *bcg729* package, but one can be built
locally using these instructions on
[GitHub](https://github.com/ossobv/bcg729-deb). *Sipwise* provides a
pre-packaged version of this as part of our [C5
CE](https://www.sipwise.com/products/class-5-softswitch-carrier-grade-for-voice-over-ip/)
product which is [available
here](https://deb.sipwise.com/spce/mr6.2.1/pool/main/b/bcg729/).

Alternatively the build dependency
can be removed from `debian/control` or by switching to a different Debian build profile.
Set the environment variable
`export DEB_BUILD_PROFILES="pkg.ngcp-rtpengine.nobcg729"` (or use the `-P` flag to the *dpkg* tools)
and then build the *rtpengine* packages.

## Codec 2 support

Transcoding to and from [Codec 2](https://www.rowetel.com/?page_id=452) is available through the
*libcodec2* library. The build system uses the library if *pkg-config* finds it, or if its headers
are installed in `/usr/include/codec2`. Without it, *rtpengine* still recognises Codec 2 in SDP and
passes it through, but can't transcode it. In a Debian build environment, the build dependency on
*libcodec2-dev* can be dropped with the build profile `pkg.ngcp-rtpengine.nocodec2`.

There is no standard RTP payload format for Codec 2. *Rtpengine* follows the convention used by
*Asterisk*: the encoding name is `codec2` with a clock rate of 8000 Hz (mono only), and each RTP
packet carries one or more complete Codec 2 frames back to back, each padded to whole bytes.

The Codec 2 mode is selected through the format parameter `mode=`, with one of the values `3200`,
`2400`, `1600`, `1400`, `1300`, `1200` or `700C`. Without it, mode 2400 is used, which is also
the only mode *Asterisk* supports. Both sides must use the same mode for a Codec 2 stream to be
passed through without transcoding. Modes 1600 and below use 40 ms frames, so their packetisation
time is always a multiple of 40 ms. Other modes (such as 450) can be passed through, but not
transcoded.

When requesting Codec 2 through the `transcode` option, the mode can be given as the bit rate, for
example `codec2/8000/1/3200`, or as a format parameter, for example `codec2/8000/1///mode=1300`.

## DTMF transcoding

*Rtpengine* supports transcoding between RFC 2833/4733 DTMF event packets (`telephone-event` payloads)
and in-band DTMF audio tones. When enabled, *rtpengine* translates DTMF event packets to in-band DTMF
audio by generating DTMF tones and injecting them into the audio stream, and translates in-band DTMF
tones by running the audio stream through a DSP, and generating DTMF event packets when a DTMF tone
is detected.

Support for DTMF transcoding can be enabled in one of two ways:

* In the forward direction, DTMF transcoding is enabled by adding the codec `telephone-event` to the
  list of codecs offered for transcoding. Specifically, if the incoming SDP body doesn't yet list
  `telephone-event` as a supported codec, adding the option *codec → transcode → telephone-event* would
  enable DTMF transcoding. The receiving RTP client can then accept this codec and start sending DTMF
  event packets, which *rtpengine* would translate into in-band DTMF audio. If the receiving RTP client
  also offers `telephone-event` in their behalf, *rtpengine* would then detect in-band DTMF audio coming
  from the originating RTP client and translate it to DTMF event packets.

* In the reverse direction, DTMF transcoding is enabled by adding the option `always transcode` to the
  `flags` if the incoming SDP body offers `telephone-event` as a supported codec. If the receiving RTP
  client then rejects the offered `telephone-event` codec, DTMF transcoding is then enabled and is
  performed in the same way as described above.

Enabling DTMF transcoding (in one of the two ways described above) implicitly enables the flag
`always transcode` for the call and forces all of the audio to pass through the transcoding engine.
Therefore, for performance reasons, this should only be done when really necessary.

## T.38

*Rtpengine* can translate between fax endpoints that speak T.38 over UDPTL and fax endpoints that speak
T.30 over regular audio channels. Any audio codec can theoretically be used for T.30 transmissions, but
codecs that are too compressed will make the fax transmission fail. The most commonly used audio codecs
for fax are the G.711 codecs (`PCMU` and `PCMA`), which are the default codecs *rtpengine* will use in
this case if no other codecs are specified.

For further information, see the section on the `T.38` dictionary key below.

## AMR and AMR-WB

As AMR supports dynamically adapting the encoder bitrate, as well as restricting the available bitrates,
there are some slight peculiarities about its usage when transcoding.

When setting the bitrate, for example as `AMR-WB/16000/1/23850` in either the `codec-transcode` or the
`codec-set` options, that bitrate will be used as the highest permitted bitrate for the encoder. If
no `mode-set` parameter is communicated in the SDP, then that is the bitrate that will be used.

If a `mode-set` is present, then the highest bitrate from that mode set which is lower or equal to the
given bitrate will be used. If only higher bitrates are allowed by the mode set, then the next higher
bitrate will be used.

To produce an SDP that includes the `mode-set` option (when adding AMR to the codec list via
`codec-transcode`), the full format parameter string can be appended to the codec specification, e.g.
`codec-transcode-AMR-WB/16000/1/23850//mode-set=0,1,2,3,4,5;octet-align=1`. In this example, the bitrate
23850 won't actually be used, as the highest permitted mode is 5 (18250 bps) and so that bitrate will
be used.

If a literal `=` cannot be used due to parsing constraints (i.e. being wrongly interpreted as a
key-value pair), it can be escaped by using two dashes instead, e.g.
`codec-transcode-AMR-WB/16000/1/23850//mode-set--0,1,2,3,4,5;octet-align--1`

The default (highest) bitrates for AMR and AMR-WB are 6700 and 14250, respectively.

If a Codec Mode Request (CMR) is received from the AMR peer, then *rtpengine* will adhere to the request
and switch encoder bitrate unconditionally, even if it's a higher bitrate than originally desired.

To enable sending CMRs to the AMR peer, the codec-specific option `CMR-interval` is provided. It takes
a number of milliseconds as argument. Throughout each interval, *rtpengine* will track which AMR frame
types were received from the peer, and then based on that will make a decision at the end of the
interval. If a higher bitrate is allowed by the mode set that was not received from the AMR peer at all,
then *rtpengine* will request switching to that bitrate per CMR. Only the next-highest bitrate mode that
was not received will ever be requested, and a CMR will be sent only once per interval. Full example to
specify a CMR interval of 500 milliseconds (with `=` escapes):
`codec-transcode-AMR-WB/16000/1/23850//mode-set--0,1,2/CMR-interval--500`

Similar to the `CMR-interval` option, *rtpengine* can optionally attempt to periodically increase the
outgoing bitrate without being requested to by the peer via a CMR. To enable this, set the option
`mode-change-interval` to the desired interval in milliseconds. If the last CMR from the AMR peer was
longer than this interval ago, *rtpengine* will increase the bitrate by one step if possible. Afterwards,
the interval starts over.

## EVS

Enhanced Voice Services (EVS) is a patent-encumbered codec for which (at the
time of writing) no implementation exists which can be freely used and
distributed. As such, support for EVS is only available if an implementation is
supplied separately. Currently the only implementation supported is the
ETSI/3GPP reference implementation (either floating-point or fixed-point). Any
licensing issues that might result from such usage are the responsibility of
the user of this software.

The EVS codec implementation can be provided as a shared object library (*.so*)
which is loaded in during runtime (at startup). The supported implementations
can be seen as subdirectories within the `evs/` directory. Currently supported
are version 17.0.0 of the ETSI/3GPP reference implementation, [*126.442*](https://portal.3gpp.org/desktopmodules/Specifications/SpecificationDetails.aspx?specificationId=1464) for the
fixed-point implementation and [*126.443*](https://portal.3gpp.org/desktopmodules/Specifications/SpecificationDetails.aspx?specificationId=1465) for the floating-point implementation.
(The floating-point implementation seems to be significantly faster, but is not
bit-precise.)

To supply the codec implementation as a shared object during runtime, extract
the reference implementation's *.zip* file and apply the provided `patch`
([from here](https://github.com/sipwise/rtpengine/tree/master/evs)) that is
appropriate for the chosen implementation. Run the build using `make`
(suggested build flags are `RELEASE=1 make`) and it should produce a file
`lib3gpp-evs.so`. Point *rtpengine* to this file using the `evs-lib-path=`
option to enable support for EVS.
