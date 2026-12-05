TARGET=		all-tests

export top_srcdir = ..

include ../lib/deps.Makefile

with_transcoding ?= yes

include ../lib/flags.Makefile

# The preload shims are loaded by the test harness into the test scripts' own
# interpreter, so they must not carry the sanitizer runtime: in a sanitizer
# build that crashes the daemon tests on aarch64 during library init. Everything
# else in CFLAGS, the Debian hardening flags included, still applies to them.
PRELOAD_CFLAGS := $(filter-out -fsanitize=%,$(CFLAGS))

CFLAGS += -I$(top_srcdir)/include/
CFLAGS += $(CFLAGS_GLIB)
CFLAGS += $(CFLAGS_GTHREAD)
CFLAGS += $(CFLAGS_OPENSSL)
CFLAGS += $(CFLAGS_LIBPCRE)
CFLAGS += $(CFLAGS_LIBCURL)
CFLAGS += $(CFLAGS_JSON_GLIB)
CFLAGS += $(CFLAGS_LIBIPTC)
ifeq ($(with_transcoding),yes)
CFLAGS += $(CFLAGS_LIBAVCODEC)
CFLAGS += $(CFLAGS_LIBAVFORMAT)
CFLAGS += $(CFLAGS_LIBAVUTIL)
CFLAGS += $(CFLAGS_LIBSWRESAMPLE)
CFLAGS += $(CFLAGS_LIBSWSCALE)
CFLAGS += $(CFLAGS_LIBAVFILTER)
CFLAGS += $(CFLAGS_SPANDSP)
CFLAGS += $(CFLAGS_OPUS)
CFLAGS += $(CFLAGS_CODEC2)
CFLAGS += $(CFLAGS_LIBZ)
CFLAGS += $(CFLAGS_LIBWEBSOCKETS)
CFLAGS += $(CFLAGS_LIBEVENT)
CFLAGS += -DWITH_TRANSCODING
ifeq ($(RTPENGINE_EXTENDED_TESTS),1)
CFLAGS += -DWITH_AMR_TESTS
endif
CFLAGS += $(CFLAGS_MYSQL)
else
CFLAGS += -DWITHOUT_CODECLIB
endif

LDLIBS += $(LDLIBS_GLIB)
LDLIBS += $(LDLIBS_GTHREAD)
LDLIBS += $(LDLIBS_LIBCRYPTO)
LDLIBS += $(LDLIBS_OPENSSL)
LDLIBS += $(LDLIBS_LIBPCRE)
LDLIBS += $(LDLIBS_LIBCURL)
LDLIBS += $(LDLIBS_JSON_GLIB)
LDLIBS += $(LDLIBS_LIBIPTC)
ifeq ($(with_transcoding),yes)
LDLIBS += $(LDLIBS_LIBAVCODEC)
LDLIBS += $(LDLIBS_LIBAVFORMAT)
LDLIBS += $(LDLIBS_LIBAVUTIL)
LDLIBS += $(LDLIBS_LIBSWRESAMPLE)
LDLIBS += $(LDLIBS_LIBSWSCALE)
LDLIBS += $(LDLIBS_LIBAVFILTER)
LDLIBS += $(LDLIBS_SPANDSP)
LDLIBS += $(LDLIBS_OPUS)
LDLIBS += $(LDLIBS_LIBZ)
LDLIBS += $(LDLIBS_LIBWEBSOCKETS)
LDLIBS += $(LDLIBS_LIBPCAP)
LDLIBS += $(LDLIBS_LIBEVENT)
LDLIBS += $(LDLIBS_LIBHIREDIS)
LDLIBS += $(LDLIBS_MYSQL)
LDLIBS += $(LDLIBS_BCG729)
LDLIBS += $(LDLIBS_CODEC2)
endif

CFLAGS += $(CFLAGS_CODEC_CHAIN)
LDLIBS += $(LDLIBS_CODEC_CHAIN)

CFLAGS += $(CFLAGS_MQTT)
LDLIBS += $(LDLIBS_MQTT)

CFLAGS += $(CFLAGS_LIBHIREDIS_SSL)
LDLIBS += $(LDLIBS_LIBHIREDIS_SSL)

COMMONOBJS := ../lib/str.o ../lib/auxlib.o ../lib/rtplib.o ../lib/loglib.o ../lib/ssllib.o

include ../lib/common.Makefile

.PHONY:		all-tests \
	unit-tests \
	daemon-tests \
	daemon-tests \
	daemon-tests-main \
	daemon-tests-jb \
	daemon-tests-dtx \
	daemon-tests-dtx-cn \
	daemon-tests-pubsub \
	daemon-tests-intfs \
	daemon-tests-stats \
	daemon-tests-delay-buffer \
	daemon-tests-delay-timing \
	daemon-tests-evs \
	daemon-tests-player-cache \
	daemon-tests-redis \
	daemon-tests-redis-json \
	daemon-tests-measure-rtp \
	daemon-tests-mos-legacy \
	daemon-tests-mos-fullband \
	daemon-tests-config-file \
	daemon-tests-templ-def \
	daemon-tests-templ-def-offer \
	daemon-tests-t38 \
	daemon-tests-evs-dtx \
	daemon-tests-transform \
	daemon-tests-http \
	daemon-tests-heuristic \
	daemon-tests-asymmetric \
	daemon-tests-dtx-no-shift \
	daemon-tests-rtcp \
	daemon-tests-redis-subscribe \
	daemon-tests-rtp-ext \
	daemon-tests-ssrc \
	daemon-tests-bundle \
	daemon-tests-dtls \
	daemon-tests-rollback \
	daemon-tests-rollback-redis \
	daemon-tests-redis-srtp-index \
	daemon-tests-redis-errors \
	daemon-tests-redis-destroyed \
	daemon-tests-redis-reconnect \
	daemon-tests-recording \
	daemon-tests-create \
	daemon-tests-create-srtp \
	daemon-tests-created-subscriptions \
	daemon-tests-alias \
	daemon-tests-kernel-api \
	daemon-tests-dtmf-fanout \
	daemon-tests-dtx-rtcp \
	daemon-tests-mixer-drift \
	daemon-tests-dtx-clock \
	daemon-tests-video \
	daemon-tests-inject \
	daemon-tests-dtx-dtmf \
	daemon-tests-ice-force-answer \
	daemon-tests-redis-master-only \
	daemon-tests-redis-sentinel \
	daemon-tests-redis-sentinel-start \
	daemon-tests-redis-sentinel-subscribe \
	daemon-tests-redis-repair \
	daemon-tests-redis-repair-ids \
	daemon-tests-redis-resync \
	daemon-tests-redis-tls \
	#

TESTS := test-bitstr test-str aes-crypt aead-aes-crypt test-const_str_hash.strhash
ifeq ($(with_transcoding),yes)
TESTS += test-transcode test-dtmf-detect test-payload-tracker test-resample test-stats test-mix-buffer
TESTS += test-sequencer test-noise-suppress test-rnnoise-resample
ifeq ($(RTPENGINE_EXTENDED_TESTS),1)
TESTS += test-amr-decode test-amr-encode
endif
endif
TESTS += s3-auth

ADD_CLEAN := tests-preload.so time-fudge-preload.so $(TESTS) aead-decrypt
ADD_CLEAN += ns-dummy.so ns-badabi.so
ADD_CLEAN += s3-auth

ifeq ($(with_transcoding),yes)
all-tests:	unit-tests daemon-tests
else
all-tests:	unit-tests
endif
	true # override linking recipe from common.Makefile

unit-tests:	$(TESTS) aead-decrypt kernel-extmap-filter
	failed="" ; \
	for x in $(TESTS); do \
	  echo `date +"%Y-%m-%d %H:%M:%S"` testing: $$x ; \
	  G_DEBUG=fatal-warnings ./$$x ; \
	  if [ $$? -eq 0 ] ; \
	    then echo `date +"%Y-%m-%d %H:%M:%S"` test $$x: succeeded ; \
	    else echo `date +"%Y-%m-%d %H:%M:%S"` test $$x: failed ; failed="$$failed $$x" ; \
	  fi ; \
	done ; \
	if [ -n "$$failed" ] ; then \
	  echo "Tests failed: $$failed" ; \
	  exit 1 ; \
	fi

daemon-tests: \
	daemon-tests-main \
	daemon-tests-jb \
	daemon-tests-pubsub \
	daemon-tests-websocket \
	daemon-tests-evs \
	daemon-tests-async-tc \
	daemon-tests-noise-suppress \
	daemon-tests-noise-suppress-nomodule \
	daemon-tests-audio-player \
	daemon-tests-audio-player-play-media \
	daemon-tests-record-egress-play-media \
	daemon-tests-intfs \
	daemon-tests-stats \
	daemon-tests-player-cache \
	daemon-tests-redis \
	daemon-tests-rtpp-flags \
	daemon-tests-redis-json \
	daemon-tests-measure-rtp \
	daemon-tests-mos-legacy \
	daemon-tests-mos-fullband \
	daemon-tests-config-file \
	daemon-tests-templ-def \
	daemon-tests-templ-def-offer \
	daemon-tests-sdp-manipulations \
	daemon-tests-sdes-manipulations \
	daemon-tests-sdp-orig-replacements \
	daemon-tests-moh \
	daemon-tests-evs-dtx \
	daemon-tests-transform \
	daemon-tests-transcode-config \
	daemon-tests-codec-prefs \
	daemon-tests-http \
	daemon-tests-heuristic \
	daemon-tests-asymmetric \
	daemon-tests-rtcp \
	daemon-tests-redis-subscribe \
	daemon-tests-rtp-ext \
	daemon-tests-ssrc \
	daemon-tests-bundle \
	daemon-tests-dtls \
	daemon-tests-rollback \
	daemon-tests-rollback-redis \
	daemon-tests-redis-srtp-index \
	daemon-tests-redis-errors \
	daemon-tests-redis-destroyed \
	daemon-tests-redis-reconnect \
	daemon-tests-recording \
	daemon-tests-create \
	daemon-tests-create-srtp \
	daemon-tests-created-subscriptions \
	daemon-tests-ice-force-answer \
	daemon-tests-dtx \
	daemon-tests-dtx-cn \
	daemon-tests-dtx-no-shift \
	daemon-tests-dtx-dtmf \
	daemon-tests-dtx-rtcp \
	daemon-tests-mixer-drift \
	daemon-tests-dtx-clock \
	daemon-tests-alias \
	daemon-tests-kernel-api \
	daemon-tests-dtmf-fanout \
	daemon-tests-video \
	daemon-tests-inject \
	daemon-tests-redis-master-only \
	daemon-tests-redis-sentinel \
	daemon-tests-redis-sentinel-start \
	daemon-tests-redis-sentinel-subscribe \
	daemon-tests-redis-repair \
	daemon-tests-redis-repair-ids \
	daemon-tests-redis-resync \
	daemon-tests-redis-tls \
	#

daemon-test-deps:	tests-preload.so
	$(MAKE) -C ../daemon

daemon-tests-main:	daemon-test-deps
	./auto-test-helper "$@" perl -I../perl auto-daemon-tests.pl

daemon-tests-rollback:	daemon-test-deps
	./auto-test-helper "$@" perl -I../perl auto-daemon-tests-rollback.pl

daemon-tests-rollback-redis:	daemon-test-deps
	RTPE_REDIS_FORMAT=native ./auto-test-helper "$@-native" \
		perl -I../perl auto-daemon-tests-rollback-redis.pl
	RTPE_REDIS_FORMAT=json ./auto-test-helper "$@-json" \
		perl -I../perl auto-daemon-tests-rollback-redis.pl

daemon-tests-redis-srtp-index:	daemon-test-deps
	RTPE_REDIS_FORMAT=native ./auto-test-helper "$@-native" \
		perl -I../perl auto-daemon-tests-redis-srtp-index.pl
	RTPE_REDIS_FORMAT=json ./auto-test-helper "$@-json" \
		perl -I../perl auto-daemon-tests-redis-srtp-index.pl

daemon-tests-jb:	daemon-test-deps
	./auto-test-helper "$@" perl -I../perl auto-daemon-tests-jb.pl

daemon-tests-roc-pl:	daemon-test-deps
	./auto-test-helper "$@" perl -I../perl auto-daemon-tests-roc-pl.pl

daemon-tests-heuristic:	daemon-test-deps
	./auto-test-helper "$@" perl -I../perl auto-daemon-tests-heuristic.pl

daemon-tests-asymmetric:	daemon-test-deps
	./auto-test-helper "$@" perl -I../perl auto-daemon-tests-asymmetric.pl

daemon-tests-dtx:	daemon-test-deps
	./auto-test-helper "$@" perl -I../perl auto-daemon-tests-dtx.pl

daemon-tests-dtx-dtmf:	daemon-test-deps
	./auto-test-helper "$@" perl -I../perl auto-daemon-tests-dtx-dtmf.pl

daemon-tests-dtx-rtcp:	daemon-test-deps
	./auto-test-helper "$@" perl -I../perl auto-daemon-tests-dtx-rtcp.pl

daemon-tests-mixer-drift:	daemon-test-deps
	./auto-test-helper "$@" perl -I../perl auto-daemon-tests-mixer-drift.pl

daemon-tests-dtmf-fanout:	daemon-test-deps
	./auto-test-helper "$@" perl -I../perl auto-daemon-tests-dtmf-fanout.pl

daemon-tests-dtx-clock:	daemon-test-deps
	./auto-test-helper "$@" perl -I../perl auto-daemon-tests-dtx-clock.pl

daemon-tests-dtx-no-shift:	daemon-test-deps
	./auto-test-helper "$@" perl -I../perl auto-daemon-tests-dtx-no-shift.pl

daemon-tests-dtx-cn:	daemon-test-deps
	./auto-test-helper "$@" perl -I../perl auto-daemon-tests-dtx-cn.pl

daemon-tests-pubsub:	daemon-test-deps
	./auto-test-helper "$@" perl -I../perl auto-daemon-tests-pubsub.pl

daemon-tests-create:	daemon-test-deps
	./auto-test-helper "$@" perl -I../perl auto-daemon-tests-create.pl

daemon-tests-create-srtp:	daemon-test-deps
	./auto-test-helper "$@" perl -I../perl auto-daemon-tests-create-srtp.pl

daemon-tests-created-subscriptions:	daemon-test-deps
	./auto-test-helper "$@" perl -I../perl auto-daemon-tests-created-subscriptions.pl

daemon-tests-alias:	daemon-test-deps
	./auto-test-helper "$@" perl -I../perl auto-daemon-tests-alias.pl

daemon-tests-transform:	daemon-test-deps
	./auto-test-helper "$@" perl -I../perl auto-daemon-tests-transform.pl

daemon-tests-transcode-config:	daemon-test-deps
	./auto-test-helper "$@" perl -I../perl auto-daemon-tests-transcode-config.pl

daemon-tests-stats:	daemon-test-deps
	./auto-test-helper "$@" perl -I../perl auto-daemon-tests-stats.pl

daemon-tests-websocket:	daemon-test-deps
	./auto-test-helper "$@" python3 auto-daemon-tests-websocket.py

daemon-tests-intfs:	daemon-test-deps
	./auto-test-helper "$@" perl -I../perl auto-daemon-tests-intfs.pl

daemon-tests-delay-buffer:	daemon-test-deps
	./auto-test-helper "$@" perl -I../perl auto-daemon-tests-delay-buffer.pl

daemon-tests-delay-timing:	daemon-test-deps
	./auto-test-helper "$@" perl -I../perl auto-daemon-tests-delay-timing.pl

daemon-tests-evs:	daemon-test-deps
	./auto-test-helper "$@" perl -I../perl auto-daemon-tests-evs.pl

daemon-tests-player-cache:	daemon-test-deps
	./auto-test-helper "$@" perl -I../perl auto-daemon-tests-player-cache.pl

daemon-tests-redis:	daemon-test-deps
	./auto-test-helper "$@" perl -I../perl auto-daemon-tests-redis.pl

daemon-tests-redis-subscribe:	daemon-test-deps
	./auto-test-helper "$@" perl -I../perl auto-daemon-tests-redis-subscribe.pl

daemon-tests-redis-json:	daemon-test-deps
	./auto-test-helper "$@" perl -I../perl auto-daemon-tests-redis-json.pl

daemon-tests-redis-errors:	daemon-test-deps
	./auto-test-helper "$@" perl -I../perl auto-daemon-tests-redis-errors.pl

daemon-tests-redis-destroyed:	daemon-test-deps
	./auto-test-helper "$@" perl -I../perl auto-daemon-tests-redis-destroyed.pl

daemon-tests-redis-reconnect:	daemon-test-deps
	./auto-test-helper "$@" perl -I../perl auto-daemon-tests-redis-reconnect.pl

daemon-tests-redis-master-only:	daemon-test-deps
	./auto-test-helper "$@" perl -I../perl auto-daemon-tests-redis-master-only.pl

daemon-tests-redis-sentinel:	daemon-test-deps
	./auto-test-helper "$@" perl -I../perl auto-daemon-tests-redis-sentinel.pl

daemon-tests-redis-sentinel-start:	daemon-test-deps
	./auto-test-helper "$@" perl -I../perl auto-daemon-tests-redis-sentinel-start.pl

daemon-tests-redis-sentinel-subscribe:	daemon-test-deps
	./auto-test-helper "$@" perl -I../perl auto-daemon-tests-redis-sentinel-subscribe.pl

daemon-tests-redis-repair:	daemon-test-deps
	./auto-test-helper "$@" perl -I../perl auto-daemon-tests-redis-repair.pl

daemon-tests-redis-repair-ids:	daemon-test-deps
	./auto-test-helper "$@" perl -I../perl auto-daemon-tests-redis-repair-ids.pl

daemon-tests-redis-resync:	daemon-test-deps
	./auto-test-helper "$@" perl -I../perl auto-daemon-tests-redis-resync.pl

daemon-tests-redis-tls:	daemon-test-deps
	./auto-test-helper "$@" perl -I../perl auto-daemon-tests-redis-tls.pl

daemon-tests-audio-player:	daemon-test-deps
	./auto-test-helper "$@" perl -I../perl auto-daemon-tests-audio-player.pl

daemon-tests-audio-player-play-media:	daemon-test-deps
	./auto-test-helper "$@" perl -I../perl auto-daemon-tests-audio-player-play-media.pl

daemon-tests-record-egress-play-media:	daemon-test-deps
	./auto-test-helper "$@" perl -I../perl auto-daemon-tests-record-egress-play-media.pl

daemon-tests-rtpp-flags:	daemon-test-deps
	./auto-test-helper "$@" perl -I../perl auto-daemon-tests-rtpp-flags.pl

daemon-tests-unknown-fmtp:	daemon-test-deps
	./auto-test-helper "$@" perl -I../perl auto-daemon-tests-unknown-fmtp.pl

daemon-tests-sdp-manipulations:	daemon-test-deps
	./auto-test-helper "$@" perl -I../perl auto-daemon-tests-sdp-manipulations.pl

daemon-tests-sdes-manipulations:	daemon-test-deps
	./auto-test-helper "$@" perl -I../perl auto-daemon-tests-sdes-manipulations.pl

daemon-tests-sdp-orig-replacements:	daemon-test-deps
	./auto-test-helper "$@" perl -I../perl auto-daemon-tests-sdp-orig-replacements.pl

daemon-tests-moh:	daemon-test-deps
	./auto-test-helper "$@" perl -I../perl auto-daemon-tests-moh.pl

daemon-tests-noise-suppress:	daemon-test-deps ns-dummy.so
	./auto-test-helper "$@" perl -I../perl auto-daemon-tests-noise-suppress.pl

daemon-tests-noise-suppress-nomodule:	daemon-test-deps
	./auto-test-helper "$@" perl -I../perl auto-daemon-tests-noise-suppress-nomodule.pl

daemon-tests-async-tc:	daemon-test-deps
	./auto-test-helper "$@" perl -I../perl auto-daemon-tests-async-tc.pl

daemon-tests-measure-rtp:	daemon-test-deps
	./auto-test-helper "$@" perl -I../perl auto-daemon-tests-measure-rtp.pl

daemon-tests-mos-legacy:	daemon-test-deps
	./auto-test-helper "$@" perl -I../perl auto-daemon-tests-mos-legacy.pl

daemon-tests-mos-fullband:	daemon-test-deps
	./auto-test-helper "$@" perl -I../perl auto-daemon-tests-mos-fullband.pl

daemon-tests-config-file:	daemon-test-deps
	./auto-test-helper "$@" perl -I../perl auto-daemon-tests-config-file.pl

daemon-tests-templ-def-offer:	daemon-test-deps
	./auto-test-helper "$@" perl -I../perl auto-daemon-tests-templ-def-offer.pl

daemon-tests-templ-def:	daemon-test-deps
	./auto-test-helper "$@" perl -I../perl auto-daemon-tests-templ-def.pl

daemon-tests-t38:	daemon-test-deps spandsp_recv_fax_pcm spandsp_recv_fax_t38 \
			spandsp_send_fax_pcm spandsp_send_fax_t38
	./auto-test-helper "$@" perl -I../perl auto-daemon-tests-t38.pl

daemon-tests-evs-dtx:	daemon-test-deps
	./auto-test-helper "$@" perl -I../perl auto-daemon-tests-evs-dtx.pl

daemon-tests-video:	daemon-test-deps
	./auto-test-helper "$@" perl -I../perl auto-daemon-tests-video.pl

daemon-tests-inject:	daemon-test-deps
	./auto-test-helper "$@" perl -I../perl auto-daemon-tests-inject.pl

daemon-tests-codec-prefs:	daemon-test-deps
	./auto-test-helper "$@" perl -I../perl auto-daemon-tests-codec-prefs.pl

daemon-tests-http:	daemon-test-deps
	./auto-test-helper "$@" perl -I../perl auto-daemon-tests-http.pl

daemon-tests-rtcp:	daemon-test-deps
	./auto-test-helper "$@" perl -I../perl auto-daemon-tests-rtcp.pl

daemon-tests-rtp-ext:	daemon-test-deps
	./auto-test-helper "$@" perl -I../perl auto-daemon-tests-rtp-ext.pl

daemon-tests-ssrc:	daemon-test-deps
	./auto-test-helper "$@" perl -I../perl auto-daemon-tests-ssrc.pl

daemon-tests-bundle:	daemon-test-deps
	./auto-test-helper "$@" perl -I../perl auto-daemon-tests-bundle.pl

daemon-tests-dtls:	daemon-test-deps
	./auto-test-helper "$@" perl -I../perl auto-daemon-tests-dtls.pl

daemon-tests-ice-force-answer:	daemon-test-deps
	./auto-test-helper "$@" perl -I../perl auto-daemon-tests-ice-force-answer.pl

daemon-tests-recording:	daemon-test-deps
	./auto-test-helper "$@" perl -I../perl auto-daemon-tests-recording.pl

daemon-tests-kernel-api:	daemon-test-deps
	./auto-test-helper "$@" perl -I../perl auto-daemon-tests-kernel-api.pl

test-bitstr:	test-bitstr.o

test-str:	test-str.o

test-mix-buffer:	test-mix-buffer.o \
	$(COMMONOBJS) \
	../daemon/crypto.o \
	../daemon/helpers.o \
	../daemon/rtp.o \
	../daemon/ssrc.o \
	../lib/arena.o \
	../lib/avc.o \
	../lib/bencode.o \
	../lib/bufferpool.o \
	../lib/cchain.o \
	../lib/codeclib.o \
	../lib/dtmflib.o \
	../lib/mix_buffer.o \
	../lib/mix_in_x64_avx2.o \
	../lib/mix_in_x64_avx512bw.o \
	../lib/mix_in_x64_sse2.o \
	../lib/mvr2s_x64_avx2.o \
	../lib/mvr2s_x64_avx512.o \
	../lib/poller.o \
	../lib/resample.o \
	../lib/rescale.o \
	../lib/socket.o \
	../lib/uring.o \
	log.o

spandsp_send_fax_pcm:	spandsp_send_fax_pcm.o

spandsp_recv_fax_pcm:	spandsp_recv_fax_pcm.o

spandsp_send_fax_t38:	spandsp_send_fax_t38.o

spandsp_recv_fax_t38:	spandsp_recv_fax_t38.o

spandsp_raw_fax_tests: spandsp_send_fax_pcm spandsp_recv_fax_pcm spandsp_send_fax_t38 spandsp_recv_fax_t38

test-amr-decode: test-amr-decode.o \
	$(COMMONOBJS) \
	../lib/amr.strhash.o \
	../lib/arena.o \
	../lib/avc.o \
	../lib/bencode.o \
	../lib/cchain.o \
	../lib/codeclib.o \
	../lib/dtmflib.o \
	../lib/mvr2s_x64_avx2.o \
	../lib/mvr2s_x64_avx512.o \
	../lib/resample.o \
	../lib/rescale.o \
	log.o

test-amr-encode: test-amr-encode.o \
	$(COMMONOBJS) \
	../lib/amr.strhash.o \
	../lib/arena.o \
	../lib/avc.o \
	../lib/bencode.o \
	../lib/cchain.o \
	../lib/codeclib.o \
	../lib/dtmflib.o \
	../lib/mvr2s_x64_avx2.o \
	../lib/mvr2s_x64_avx512.o \
	../lib/resample.o \
	../lib/rescale.o \
	log.o

test-dtmf-detect: test-dtmf-detect.o

aes-crypt:	aes-crypt.o $(COMMONOBJS) ../daemon/crypto.o ../lib/arena.o ../lib/bencode.o log.o

aead-decrypt:	aead-decrypt.o $(COMMONOBJS) ../daemon/crypto.o ../daemon/rtp.o ../lib/arena.o ../lib/bencode.o log.o

aead-aes-crypt:	aead-aes-crypt.o $(COMMONOBJS) ../daemon/crypto.o ../lib/arena.o ../lib/bencode.o log.o

test-stats:	test-stats.o \
	$(COMMONOBJS) \
	../daemon/audio_player.o \
	../daemon/call_flags.strhash.o \
	../daemon/call_interfaces.o \
	../daemon/call.o \
	../daemon/cdr.o \
	../daemon/cli.strhash.o \
	../daemon/codec.o \
	../daemon/noise_suppress.o \
	../daemon/common.o \
	../daemon/control_ng_flags_parser.o \
	../daemon/control_ng.o \
	../daemon/cookie_cache.o \
	../daemon/crypto.o \
	../daemon/dtls.o  \
	../daemon/dtmf.o \
	../daemon/graphite.o \
	../daemon/graphite.o \
	../daemon/helpers.o \
	../daemon/homer.o \
	../daemon/ice.o \
	../daemon/iptables.o \
	../daemon/janus.strhash.o \
	../daemon/jitter_buffer.o \
	../daemon/kernel.o \
	../daemon/load.o \
	../daemon/media_player.o \
	../daemon/media_socket.o \
	../daemon/memory_arena.o \
	../daemon/mqtt.o \
	../daemon/ng_client.o \
	../daemon/recording.o \
	../daemon/redis.o \
	../daemon/redis_sentinel.o \
	../daemon/rtcp.o \
	../daemon/rtp.o \
	../daemon/sdp.strhash.o \
	../daemon/ssrc.o \
	../daemon/statistics.o \
	../daemon/stun.o \
	../daemon/t38.o \
	../daemon/tcp_listener.o \
	../daemon/timerthread.o \
	../daemon/udp_listener.o \
	../daemon/websocket.o \
	../lib/arena.o \
	../lib/avc.o \
	../lib/bencode.o \
	../lib/bufferpool.o \
	../lib/cchain.o \
	../lib/codeclib.o \
	../lib/dtmflib.o \
	../lib/mix_buffer.o \
	../lib/mix_in_x64_avx2.o \
	../lib/mix_in_x64_avx512bw.o \
	../lib/mix_in_x64_sse2.o \
	../lib/mvr2s_x64_avx2.o \
	../lib/mvr2s_x64_avx512.o \
	../lib/poller.o \
	../lib/resample.o \
	../lib/rescale.o \
	../lib/socket.o \
	../lib/streambuf.o \
	../lib/uring.o \
	log.o

test-transcode:	test-transcode.o \
	$(COMMONOBJS) \
	../daemon/audio_player.o \
	../daemon/call_flags.strhash.o \
	../daemon/call_interfaces.o \
	../daemon/call.o \
	../daemon/cdr.o \
	../daemon/cli.strhash.o \
	../daemon/codec.o \
	../daemon/noise_suppress.o \
	../daemon/common.o \
	../daemon/control_ng_flags_parser.o \
	../daemon/control_ng.o \
	../daemon/cookie_cache.o \
	../daemon/crypto.o \
	../daemon/dtls.o \
	../daemon/dtmf.o \
	../daemon/graphite.o \
	../daemon/helpers.o \
	../daemon/homer.o \
	../daemon/ice.o \
	../daemon/iptables.o \
	../daemon/janus.strhash.o \
	../daemon/jitter_buffer.o \
	../daemon/kernel.o \
	../daemon/load.o \
	../daemon/media_player.o \
	../daemon/media_socket.o \
	../daemon/memory_arena.o \
	../daemon/mqtt.o \
	../daemon/ng_client.o \
	../daemon/recording.o \
	../daemon/redis.o \
	../daemon/redis_sentinel.o \
	../daemon/rtcp.o \
	../daemon/rtp.o \
	../daemon/sdp.strhash.o \
	../daemon/ssrc.o \
	../daemon/statistics.o \
	../daemon/stun.o \
	../daemon/t38.o \
	../daemon/tcp_listener.o \
	../daemon/timerthread.o \
	../daemon/udp_listener.o \
	../daemon/websocket.o \
	../lib/amr.strhash.o \
	../lib/arena.o \
	../lib/avc.o \
	../lib/bencode.o \
	../lib/bufferpool.o \
	../lib/cchain.o \
	../lib/codec2.o \
	../lib/codeclib.o \
	../lib/dtmflib.o \
	../lib/g711.o \
	../lib/g722.o \
	../lib/gsm.o \
	../lib/mix_buffer.o \
	../lib/mix_in_x64_avx2.o \
	../lib/mix_in_x64_avx512bw.o \
	../lib/mix_in_x64_sse2.o \
	../lib/mvr2s_x64_avx2.o \
	../lib/mvr2s_x64_avx512.o \
	../lib/opus.strhash.o \
	../lib/poller.o \
	../lib/pseudo.o \
	../lib/resample.o \
	../lib/rescale.o \
	../lib/socket.o \
	../lib/streambuf.o \
	../lib/uring.o \
	log.o

test-sequencer:	test-sequencer.o \
	$(COMMONOBJS) \
	../lib/arena.o \
	../lib/avc.o \
	../lib/bencode.o \
	../lib/cchain.o \
	../lib/codeclib.o \
	../lib/dtmflib.o \
	../lib/resample.o \
	../lib/rescale.o \
	log.o

test-resample:	test-resample.o \
	$(COMMONOBJS) \
	../lib/arena.o \
	../lib/avc.o \
	../lib/bencode.o \
	../lib/cchain.o \
	../lib/codeclib.o \
	../lib/dtmflib.o \
	../lib/mvr2s_x64_avx2.o \
	../lib/mvr2s_x64_avx512.o \
	../lib/resample.o \
	../lib/rescale.o \
	log.o

test-noise-suppress:	test-noise-suppress.o \
	ns-dummy.so ns-badabi.so \
	$(COMMONOBJS) \
	../daemon/noise_suppress.o \
	../lib/arena.o \
	../lib/avc.o \
	../lib/bencode.o \
	../lib/cchain.o \
	../lib/codeclib.o \
	../lib/dtmflib.o \
	../lib/mvr2s_x64_avx2.o \
	../lib/mvr2s_x64_avx512.o \
	../lib/resample.o \
	../lib/rescale.o \
	log.o

test-rnnoise-resample:	test-rnnoise-resample.c ../noise-suppress/rnnoise/rnnoise.c rnnoise-stub/rnnoise.h
	$(CC) -O2 -Wall -Wextra -Irnnoise-stub -o $@ $< -lm

ns-dummy.so:	ns-dummy-plugin.c ../noise-suppress/ns_plugin.h
	$(CC) -fPIC -shared -o $@ $<

ns-badabi.so:	ns-dummy-plugin.c ../noise-suppress/ns_plugin.h
	$(CC) -fPIC -shared -DBAD_ABI -o $@ $<

test-payload-tracker: test-payload-tracker.o \
	$(COMMONOBJS) \
	../daemon/crypto.o \
	../daemon/helpers.o \
	../daemon/rtp.o \
	../daemon/ssrc.o \
	../lib/arena.o \
	../lib/avc.o \
	../lib/bencode.o \
	../lib/bufferpool.o \
	../lib/cchain.o \
	../lib/codeclib.o \
	../lib/dtmflib.o \
	../lib/mvr2s_x64_avx2.o \
	../lib/mvr2s_x64_avx512.o \
	../lib/poller.o \
	../lib/resample.o \
	../lib/rescale.o \
	../lib/socket.o \
	../lib/uring.o \
	log.o

test-kernel-module: test-kernel-module.o $(COMMONOBJS) ../daemon/kernel.o

test-const_str_hash.strhash: test-const_str_hash.strhash.o $(COMMONOBJS) ../lib/arena.o ../lib/bencode.o log.o

s3-auth:	s3-auth.o ../lib/s3utils.o

kernel-extmap-filter:	kernel-extmap-filter.o

PRELOAD_CFLAGS += -D_GNU_SOURCE -std=c11
PRELOAD_LIBS += -ldl

tests-preload.so:	tests-preload.c
	$(CC) $(PRELOAD_CFLAGS) ${CFLAGS_DEFAULT} ${CPPFLAGS_DEFAULT} -o $@ -shared -fPIC $(LDFLAGS_DEFAULT) $< $(PRELOAD_LIBS)

time-fudge-preload.so:	time-fudge-preload.c
	$(CC) $(PRELOAD_CFLAGS) ${CFLAGS_DEFAULT} ${CPPFLAGS_DEFAULT} -o $@ -shared -fPIC $(LDFLAGS_DEFAULT) $< $(PRELOAD_LIBS)

spandsp_send_fax_pcm.c:	../lib/spandsp_logging.compat
spandsp_send_fax_t38.c:	../lib/spandsp_logging.compat
spandsp_recv_fax_t38.c:	../lib/spandsp_logging.compat
spandsp_recv_fax_pcm.c:	../lib/spandsp_logging.compat

../lib/codeclib.o: ../lib/fix_frame_channel_layout.compat

../lib/avc.o: ../lib/fix_frame_channel_layout.compat
