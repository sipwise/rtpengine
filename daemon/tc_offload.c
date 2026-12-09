#include "tc_offload.h"

#include <errno.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <glib.h>

#include "auxlib.h"
#include "call.h"
#include "log_d.h"
#include "main.h"
#include "media_socket.h"
#include "nft_rtpengine.h"

#include "ebpf/rtpengine_tc.h"

#if defined(HAVE_TC_OFFLOAD) && defined(__linux__)
#define RTPE_TC_IMPL 1
#include <arpa/inet.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include "tc_bpf.h"
#endif

static bool tc_active;

#ifdef RTPE_TC_IMPL

struct tc_synced {
	uint64_t packets;
	uint64_t bytes;
};

static GArray *attached_ifs;
static GHashTable *ifindex_cache; /* guint ipv4 -> gint ifindex */
static mutex_t ifindex_lock = MUTEX_STATIC_INIT;
static GHashTable *synced; /* gint64 local ipv4:port -> struct tc_synced */
static mutex_t synced_lock = MUTEX_STATIC_INIT;

static void re_to_tc_addr(struct rtpengine_tc_addr *o, const struct re_address *in) {
	memset(o, 0, sizeof(*o));
	if (in->family == AF_INET) {
		o->family = RTPENGINE_TC_AF_INET;
		o->port = htons(in->port);
		o->u.ipv4 = in->u.ipv4;
	}
	else if (in->family == AF_INET6) {
		o->family = RTPENGINE_TC_AF_INET6;
		o->port = htons(in->port);
		memcpy(o->u.ipv6, in->u.ipv6, 16);
	}
}

static void ep_to_re(struct re_address *o, const endpoint_t *ep) {
	memset(o, 0, sizeof(*o));
	if (!ep || !ep->address.family)
		return;
	ep->address.family->endpoint2kernel(o, ep);
}

static int ifindex_lookup_uncached(const struct re_address *local) {
	struct ifaddrs *ifa = NULL, *p;
	int idx = 0;

	if (getifaddrs(&ifa))
		return 0;
	for (p = ifa; p; p = p->ifa_next) {
		if (!p->ifa_addr || !p->ifa_name)
			continue;
		if (local->family == AF_INET && p->ifa_addr->sa_family == AF_INET) {
			struct sockaddr_in *sin = (struct sockaddr_in *) p->ifa_addr;
			if (sin->sin_addr.s_addr == local->u.ipv4) {
				idx = if_nametoindex(p->ifa_name);
				break;
			}
		}
		else if (local->family == AF_INET6 && p->ifa_addr->sa_family == AF_INET6) {
			struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *) p->ifa_addr;
			if (!memcmp(&sin6->sin6_addr, local->u.ipv6, 16)) {
				idx = if_nametoindex(p->ifa_name);
				break;
			}
		}
	}
	freeifaddrs(ifa);
	return idx;
}

static int ifindex_for_addr(const struct re_address *local) {
	if (local->family != AF_INET)
		return ifindex_lookup_uncached(local);

	LOCK(&ifindex_lock);
	if (ifindex_cache) {
		gpointer cached = g_hash_table_lookup(ifindex_cache, GUINT_TO_POINTER(local->u.ipv4));
		if (cached) {
			int idx = GPOINTER_TO_INT(cached);
			return idx;
		}
	}

	int idx = ifindex_lookup_uncached(local);
	if (idx && ifindex_cache)
		g_hash_table_insert(ifindex_cache, GUINT_TO_POINTER(local->u.ipv4), GINT_TO_POINTER(idx));
	return idx;
}

static int attach_iface(const char *ifname) {
	int ifindex = if_nametoindex(ifname);
	if (!ifindex) {
		ilog(LOG_ERR, "TC offload: unknown interface '%s'", ifname);
		return -1;
	}
	if (!tc_bpf_attach(ifindex, ifname))
		return -1;

	g_array_append_val(attached_ifs, ifindex);
	ilog(LOG_INFO, "TC offload: attached on %s (ifindex %d)", ifname, ifindex);
	return 0;
}

static void detach_all(void) {
	if (!attached_ifs)
		return;
	for (guint i = 0; i < attached_ifs->len; i++)
		tc_bpf_detach(g_array_index(attached_ifs, int, i));
	g_array_set_size(attached_ifs, 0);
}

static const char *default_obj_path(void) {
	const char *env = getenv("RTPENGINE_TC_OFFLOAD_OBJ");
	if (env && env[0])
		return env;
	return "/usr/libexec/rtpengine/rtpengine_tc.bpf.o";
}

bool tc_offload_init(void) {
	if (!rtpe_config.tc_offload)
		return true;

	if (!tc_bpf_open(default_obj_path()))
		return false;

	attached_ifs = g_array_new(false, false, sizeof(int));
	ifindex_cache = g_hash_table_new(g_direct_hash, g_direct_equal);
	synced = g_hash_table_new_full(g_int64_hash, g_int64_equal, g_free, g_free);

	if (!rtpe_config.tc_offload_interfaces || !rtpe_config.tc_offload_interfaces[0]) {
		ilog(LOG_ERR, "TC offload: --tc-offload-interfaces / "
				"RTPENGINE_TC_OFFLOAD_INTERFACES is required");
		tc_offload_shutdown();
		return false;
	}

	char **ifaces = g_strsplit_set(rtpe_config.tc_offload_interfaces, ", \t", -1);
	guint attached = 0;
	for (char **i = ifaces; i && *i; i++) {
		if (!**i)
			continue;
		if (attach_iface(*i)) {
			g_strfreev(ifaces);
			tc_offload_shutdown();
			return false;
		}
		attached++;
	}
	g_strfreev(ifaces);

	if (!attached) {
		ilog(LOG_ERR, "TC offload: no interfaces attached");
		tc_offload_shutdown();
		return false;
	}

	tc_active = true;
	ilog(LOG_INFO, "TC offload: active on %u interface(s)", attached);
	return true;
}

void tc_offload_shutdown(void) {
	detach_all();
	if (attached_ifs) {
		g_array_free(attached_ifs, true);
		attached_ifs = NULL;
	}
	{
		LOCK(&ifindex_lock);
		if (ifindex_cache) {
			g_hash_table_destroy(ifindex_cache);
			ifindex_cache = NULL;
		}
	}
	{
		LOCK(&synced_lock);
		if (synced) {
			g_hash_table_destroy(synced);
			synced = NULL;
		}
	}
	tc_bpf_close();
	tc_active = false;
}

static bool flow_is_plaintext(const struct rtpengine_srtp *dec, const struct rtpengine_srtp *enc) {
	if (!dec || !enc)
		return false;
	if (dec->cipher != REC_NULL || dec->hmac != REH_NULL)
		return false;
	if (enc->cipher != REC_NULL || enc->hmac != REH_NULL)
		return false;
	return true;
}

static gint64 synced_key(const struct rtpengine_tc_key *key) {
	return ((gint64) key->local.u.ipv4 << 16) | key->local.port;
}

static void sync_flow_stats(struct packet_stream *stream, stream_fd *sfd,
		const struct rtpengine_tc_key *key, bool remove)
{
	struct rtpengine_tc_flow flow = {0};
	bool found = tc_bpf_flow_lookup(key, &flow);
	gint64 k = synced_key(key);
	uint64_t packets = 0, bytes = 0;

	{
		LOCK(&synced_lock);
		if (!synced)
			return;
		struct tc_synced *s = g_hash_table_lookup(synced, &k);
		if (found && s && flow.packets > s->packets) {
			packets = flow.packets - s->packets;
			bytes = flow.bytes - s->bytes;
			s->packets = flow.packets;
			s->bytes = flow.bytes;
		}
		if (remove)
			g_hash_table_remove(synced, &k);
	}

	if (!packets)
		return;

	if (stream->stats_in) {
		atomic64_add_na(&stream->stats_in->packets, packets);
		atomic64_add_na(&stream->stats_in->bytes, bytes);
		atomic64_set_na(&stream->stats_in->last_packet_us, rtpe_now);
	}
	if (sfd && sfd->local_intf && sfd->local_intf->stats) {
		atomic64_add_na(&sfd->local_intf->stats->in.packets, packets);
		atomic64_add_na(&sfd->local_intf->stats->in.bytes, bytes);
	}
}

static void synced_reset(const struct rtpengine_tc_key *key) {
	LOCK(&synced_lock);
	if (!synced)
		return;
	gint64 *k = g_new(gint64, 1);
	*k = synced_key(key);
	g_hash_table_replace(synced, k, g_new0(struct tc_synced, 1));
}

bool tc_offload_add_stream(struct packet_stream *stream) {
	if (!tc_active || !stream || !stream->selected_sfd)
		return false;

	struct call_media *media = stream->media;
	if (!media || !proto_is_rtp(media->protocol))
		return false;
	if (MEDIA_ISSET(media, DTLS) || MEDIA_ISSET(media, ICE))
		return false;
	if (MEDIA_ISSET(media, BLACKHOLE) || MEDIA_ISSET(media, GENERATOR))
		return false;
	if (ML_ISSET(media->monologue, BLOCK_MEDIA) || CALL_ISSET(stream->call, BLOCK_MEDIA))
		return false;

	if (stream->rtp_sinks.length != 1 || stream->rtp_mirrors.length)
		return false;
	struct sink_handler *sh = stream->rtp_sinks.head->data;
	if (!sh || sh->attrs.transcoding || sh->attrs.block_media)
		return false;
	struct packet_stream *sink = sh->bundle_sink ? sh->bundle_sink : sh->sink;
	if (!sink || !sink->selected_sfd || !PS_ISSET(sink, FILLED))
		return false;
	/* RTCP muxed on this port must go to the same sink, the TC program cannot demux it. */
	if (MEDIA_ISSET(media, RTCP_MUX)) {
		for (__auto_type l = stream->rtcp_sinks.head; l; l = l->next) {
			struct sink_handler *rsh = l->data;
			if (rsh->sink != sh->sink)
				return false;
		}
	}
	if (!sink->endpoint.address.family || !stream->endpoint.address.family)
		return false;

	const struct streamhandler *handler = determine_sink_handler(stream, sh);
	if (!handler || !handler->in->kernel || !handler->out->kernel)
		return false;

	struct rtpengine_srtp decrypt = {0}, encrypt = {0};
	if (handler->in->kernel(&decrypt, stream))
		return false;
	if (handler->out->kernel(&encrypt, sink))
		return false;
	if (!flow_is_plaintext(&decrypt, &encrypt))
		return false;

	struct re_address local = {0}, expected = {0}, src = {0}, dst = {0};
	ep_to_re(&local, &stream->selected_sfd->socket.local);
	ep_to_re(&expected, MEDIA_ISSET(media, ASYMMETRIC) ? &stream->learned_endpoint : &stream->endpoint);
	ep_to_re(&src, &sink->selected_sfd->socket.local);
	ep_to_re(&dst, &sink->endpoint);

	if (local.family != AF_INET || src.family != AF_INET || dst.family != AF_INET)
		return false;

	struct rtpengine_tc_key key = {0};
	struct rtpengine_tc_flow flow = {0};
	re_to_tc_addr(&key.local, &local);
	re_to_tc_addr(&flow.expected_src, &expected);
	re_to_tc_addr(&flow.src, &src);
	re_to_tc_addr(&flow.dst, &dst);
	if (expected.family == AF_INET && expected.port)
		flow.flags |= RTPENGINE_TC_F_CHECK_SRC;
	flow.ifindex = ifindex_for_addr(&src);
	if (!flow.ifindex) {
		ilog(LOG_WARNING, "TC offload: no ifindex for egress %s",
				endpoint_print_buf(&sink->selected_sfd->socket.local));
		return false;
	}

	if (!tc_bpf_flow_update(&key, &flow))
		return false;
	synced_reset(&key);

	ilog(LOG_INFO, "TC offload: installed %s -> %s (ifindex %u)",
			endpoint_print_buf(&stream->selected_sfd->socket.local),
			endpoint_print_buf(&sink->endpoint),
			flow.ifindex);
	return true;
}

void tc_offload_del_stream(struct packet_stream *stream) {
	if (!tc_active || !stream || !stream->selected_sfd)
		return;

	struct re_address local = {0};
	ep_to_re(&local, &stream->selected_sfd->socket.local);
	if (!local.family)
		return;

	struct rtpengine_tc_key key = {0};
	re_to_tc_addr(&key.local, &local);
	sync_flow_stats(stream, stream->selected_sfd, &key, true);
	tc_bpf_flow_delete(&key);
	ilog(LOG_INFO, "TC offload: removed local %s",
			endpoint_print_buf(&stream->selected_sfd->socket.local));
}

void tc_offload_sync_stats(struct packet_stream *stream) {
	if (!tc_active || !stream)
		return;

	struct rtpengine_tc_key key = {0};
	g_autoptr(stream_fd) sfd = NULL;
	{
		LOCK(&stream->lock);
		if (!stream->selected_sfd || !stream->selected_sfd->tc_offloaded)
			return;
		sfd = obj_get(stream->selected_sfd);
	}

	struct re_address local = {0};
	ep_to_re(&local, &sfd->socket.local);
	if (local.family != AF_INET)
		return;
	re_to_tc_addr(&key.local, &local);
	sync_flow_stats(stream, sfd, &key, false);
}

#else

bool tc_offload_init(void) {
	if (!rtpe_config.tc_offload)
		return true;
	ilog(LOG_ERR, "TC offload requested but build lacks Linux/libbpf "
			"(rebuild with with_tc_offload=yes on Linux)");
	return false;
}

void tc_offload_shutdown(void) {
	tc_active = false;
}

bool tc_offload_add_stream(struct packet_stream *stream) {
	(void) stream;
	return false;
}

void tc_offload_del_stream(struct packet_stream *stream) {
	(void) stream;
}

void tc_offload_sync_stats(struct packet_stream *stream) {
	(void) stream;
}

#endif

bool tc_offload_wanted(void) {
	return rtpe_config.tc_offload;
}

bool tc_offload_is_active(void) {
	return tc_active;
}
