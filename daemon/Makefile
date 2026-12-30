TARGET=		rtpengine

export top_srcdir = ..

include ../lib/deps.Makefile

ifeq (,$(filter pkg.ngcp-rtpengine.no-transcoding pkg.rtpengine.no-transcoding,$(DEB_BUILD_PROFILES)))
with_transcoding ?= yes
else
with_transcoding ?= no
endif

export with_transcoding

include ../lib/flags.Makefile

CFLAGS += -I$(top_srcdir)/include/
CFLAGS += $(CFLAGS_GLIB)
CFLAGS += $(CFLAGS_GTHREAD)
CFLAGS += $(CFLAGS_LIBZ)
CFLAGS += $(CFLAGS_OPENSSL)
CFLAGS += $(CFLAGS_LIBEVENT)
CFLAGS += $(CFLAGS_LIBPCRE)
CFLAGS += $(CFLAGS_LIBCURL)
CFLAGS += $(CFLAGS_JSON_GLIB)
CFLAGS += $(CFLAGS_LIBWEBSOCKETS)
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
CFLAGS += $(CFLAGS_MYSQL)
else
CFLAGS += -DWITHOUT_CODECLIB
endif
ifeq ($(without_nftables),yes)
CFLAGS += -DWITHOUT_NFTABLES
endif

ifeq ($(with_tc_offload),yes)
CFLAGS += $(CFLAGS_LIBBPF)
LDLIBS += $(LDLIBS_LIBBPF)
endif

### compile time options:
#CFLAGS += -DSRTCP_KEY_DERIVATION_RFC_COMPLIANCE
#CFLAGS += -DSTRICT_SDES_KEY_LIFETIME

LDLIBS += $(LDLIBS_GLIB)
LDLIBS += $(LDLIBS_GTHREAD)
LDLIBS += $(LDLIBS_LIBZ)
LDLIBS += $(LDLIBS_LIBPCRE)
LDLIBS += $(LDLIBS_LIBCURL)
LDLIBS += $(LDLIBS_LIBCRYPTO)
LDLIBS += $(LDLIBS_OPENSSL)
LDLIBS += $(LDLIBS_LIBEVENT)
LDLIBS += $(LDLIBS_LIBPCAP)
LDLIBS += $(LDLIBS_LIBHIREDIS)
LDLIBS += $(LDLIBS_JSON_GLIB)
LDLIBS += $(LDLIBS_LIBWEBSOCKETS)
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
LDLIBS += $(LDLIBS_MYSQL)
endif

ifeq ($(with_transcoding),yes)
CFLAGS += $(CFLAGS_BCG729)
LDLIBS += $(LDLIBS_BCG729)

CFLAGS += $(CFLAGS_CODEC2)
LDLIBS += $(LDLIBS_CODEC2)

CFLAGS += $(CFLAGS_CODEC_CHAIN)
LDLIBS += $(LDLIBS_CODEC_CHAIN)
endif

CFLAGS += $(CFLAGS_MQTT)
LDLIBS += $(LDLIBS_MQTT)

CFLAGS += $(CFLAGS_LIBHIREDIS_SSL)
LDLIBS += $(LDLIBS_LIBHIREDIS_SSL)

SRCS := main.c kernel.c helpers.c control_tcp.c call.c control_udp.c redis.c redis_sentinel.c \
		cookie_cache.c udp_listener.c control_ng_flags_parser.c control_ng.c sdp.strhash.c stun.c rtcp.c \
		crypto.c rtp.c call_interfaces.c dtls.c log.c cli.strhash.c graphite.c ice.c \
		media_socket.c homer.c recording.c statistics.c cdr.c ssrc.c iptables.c tcp_listener.c \
		codec.c load.c dtmf.c timerthread.c media_player.c jitter_buffer.c t38.c websocket.c \
		mqtt.c janus.strhash.c audio_player.c memory_arena.c ng_client.c call_flags.strhash.c \
		common.c tc_offload.c
ifneq ($(without_nftables),yes)
SRCS += nftables.c
endif
ifeq ($(with_tc_offload),yes)
SRCS += tc_bpf.c
endif

LIBSRCS := loglib.c auxlib.c rtplib.c str.c socket.c streambuf.c ssllib.c dtmflib.c mix_buffer.c poller.c \
		bufferpool.c bencode.c netfilter_api.c
LIBSRCS += arena.c
ifeq ($(with_transcoding),yes)
LIBSRCS += codeclib.c resample.c cchain.c
LIBSRCS += rescale.c
LIBSRCS += $(CODEC_SRCS)
LIBASM := mvr2s_x64_avx2.S mvr2s_x64_avx512.S mix_in_x64_avx2.S mix_in_x64_avx512bw.S mix_in_x64_sse2.S
endif
ifneq ($(have_liburing),yes)
LIBSRCS += uring.c
endif

MDS := rtpengine.ronn
MANS := $(MDS:.ronn=.8)

include ../lib/common.Makefile

ifeq ($(with_tc_offload),yes)
EBPF_DIR := ebpf
EBPF_OBJ := $(EBPF_DIR)/rtpengine_tc.bpf.o
CLANG ?= clang
# Map uname -m to libbpf __TARGET_ARCH_* names
BPF_UNAME_M := $(shell uname -m)
ifeq ($(BPF_UNAME_M),x86_64)
BPF_ARCH := x86
else ifeq ($(BPF_UNAME_M),i386)
BPF_ARCH := x86
else ifeq ($(BPF_UNAME_M),i686)
BPF_ARCH := x86
else ifeq ($(BPF_UNAME_M),aarch64)
BPF_ARCH := arm64
else ifeq ($(BPF_UNAME_M),arm64)
BPF_ARCH := arm64
else ifneq ($(filter arm%,$(BPF_UNAME_M)),)
BPF_ARCH := arm
else ifeq ($(BPF_UNAME_M),ppc64le)
BPF_ARCH := powerpc
else ifeq ($(BPF_UNAME_M),s390x)
BPF_ARCH := s390
else ifeq ($(BPF_UNAME_M),riscv64)
BPF_ARCH := riscv
else
BPF_ARCH := $(BPF_UNAME_M)
endif
BPF_CFLAGS := -O2 -g -target bpf -D__TARGET_ARCH_$(BPF_ARCH) -I$(EBPF_DIR) -I.
ADD_CLEAN += $(EBPF_OBJ)

$(EBPF_OBJ): $(EBPF_DIR)/rtpengine_tc.bpf.c $(EBPF_DIR)/rtpengine_tc.h $(EBPF_DIR)/vmlinux_stub.h
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@

$(TARGET): $(EBPF_OBJ)
endif

install: $(TARGET) $(MANS)
	install -m 0755 -D $(TARGET) $(DESTDIR)/usr/bin/$(TARGET)
	install -m 0644 -D $(TARGET).8 $(DESTDIR)/usr/share/man/man8/$(TARGET).8
ifeq ($(with_tc_offload),yes)
	install -m 0644 -D $(EBPF_OBJ) $(DESTDIR)/usr/libexec/rtpengine/rtpengine_tc.bpf.o
endif
