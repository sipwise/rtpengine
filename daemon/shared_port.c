/**
 * Shared ports: the media of many calls on one local port.
 *
 * With `shared-port` set, all calls use the same local port (and the next one for RTCP)
 * instead of taking ports from the port range. With `shared-port-pairs` larger than one,
 * the media sections of a call are spread over that many pairs of ports. The packets are
 * told apart like this:
 *
 * - With ICE, STUN requests have the username that was signalled to the peer, and responses
 *   have the transaction ID of the request. Once one of them has been authenticated, the
 *   address that it came from belongs to the stream (RFC 8872, section 4.2.2).
 *
 * - Without ICE, by their source address and port, which must be the ones that were signalled
 *   (symmetric RTP). Packets from elsewhere, such as from peers behind NAT, are accepted only
 *   if exactly one stream was signalled with their SSRC (a=ssrc) and its peer's address hasn't
 *   been confirmed yet. Their address then belongs to this stream.
 *
 * Anything else is dropped: a guess could put media into the wrong call.
 *
 * The port is opened once per thread with SO_REUSEPORT. The kernel then distributes the
 * packets by source address and port, which keeps each stream in order. Each stream_fd
 * holds a dup() of one of these sockets, which it uses only for sending.
 *
 * All of this is behind the functions of `shared_port_ops`. What the signalling has changed is
 * picked up by shared_port_update() when the call is unlocked.
 *
 * Lock order: call->master_lock, then shared_port->lock.
 */
#include "shared_port.h"

#include <errno.h>
#include <unistd.h>

#include "media_socket.h"
#include "call.h"
#include "ice.h"
#include "stun.h"
#include "rtplib.h"
#include "rtcplib.h"
#include "log_d.h"
#include "poller.h"
#include "iptables.h"
#include "bufferpool.h"
#include "main.h"

#define SHARED_PORT_BUF (4 * 1024 * 1024)

// How many addresses can belong to one stream. Previous ones are kept for late packets, and an
// ICE peer can use any of those that have been checked
#define MAX_CLAIMS 4
#define MAX_CLAIMS_ICE 16

// The part of a stream_fd that belongs to its shared port. LOCK: shared_port->lock
struct shared_stream {
	uint32_t		id; // RO. first part of the STUN transaction IDs
	GQueue			claims;

	// as last signalled:
	endpoint_t		remote;
	struct sdp_ssrcs	ssrcs;
	str			ufrag; // local one, only with ICE
};

// A stream that expects media from a remote endpoint
struct shared_claim {
	struct shared_remote	*remote;
	stream_fd		*sfd; // holds a reference
	bool			weak; // another call may take over: endpoint has changed, call is
				      // being deleted, or neither signalled nor proven by ICE
};

struct shared_remote {
	endpoint_t		endpoint; // hash key
	GQueue			claims; // never empty. in the order in which they were signalled
};

static void shared_remote_free(struct shared_remote *r) {
	g_queue_clear(&r->claims);
	g_free(r);
}

TYPED_GHASHTABLE(shared_remotes_ht, endpoint_t, struct shared_remote, endpoint_hash, endpoint_eq,
		NULL, shared_remote_free)
// these are without references
TYPED_GHASHTABLE(shared_ssrcs_ht, void, GQueue, g_direct_hash, g_direct_equal, NULL, g_queue_free)
TYPED_GHASHTABLE(shared_ufrags_ht, str, stream_fd, str_hash, str_equal, NULL, NULL)
TYPED_GHASHTABLE(shared_ids_ht, void, stream_fd, g_direct_hash, g_direct_equal, NULL, NULL)

struct shared_listener {
	struct obj		obj; // must be first
	socket_t		socket;
	struct shared_port	*port;
	int			active_read_events;
};

struct shared_port {
	endpoint_t		local;
	unsigned int		num_listeners;
	struct shared_listener	**listeners;
	int			next_listener;

	rwlock_t		lock;
	shared_remotes_ht	remotes;
	shared_ssrcs_ht		ssrcs;
	shared_ufrags_ht	ufrags;
	shared_ids_ht		ids;
	uint32_t		next_id;

	atomic64		unknown; // packets from unknown sources
	atomic64		unknown_log_us;
};

static GQueue shared_ports = G_QUEUE_INIT; // read-only during runtime


static void shared_port_closed(int fd, void *p) {
	// one bad event must not take down all calls
	ilog(LOG_ERR | LOG_FLAG_LIMIT, "Error event on shared media port (fd %i)", fd);
}

// The first call that has signalled an endpoint gets its media for as long as it wants it, so
// that nobody can divert it by signalling the same one. sp->lock must be held
static struct shared_claim *shared_remote_owner(struct shared_remote *r) {
	for (GList *l = r->claims.head; l; l = l->next) {
		struct shared_claim *c = l->data;
		if (!c->weak)
			return c;
	}
	return r->claims.head->data;
}

// sp->lock must be held in W
static void shared_claim_set_weak(struct shared_claim *c) {
	struct shared_remote *r = c->remote;
	if (c->weak)
		return;
	if (shared_remote_owner(r) == c) {
		// remains the owner until another one wants it
		g_queue_remove(&r->claims, c);
		g_queue_push_head(&r->claims, c);
	}
	c->weak = true;
}

// sp->lock must be held in W, and the caller must have a reference to c->sfd
static void shared_claim_free(struct shared_port *sp, struct shared_claim *c) {
	struct shared_remote *r = c->remote;
	g_queue_remove(&r->claims, c);
	if (!r->claims.length)
		t_hash_table_remove(sp->remotes, &r->endpoint);
	g_queue_remove(&c->sfd->shared->claims, c);
	obj_put(c->sfd);
	g_free(c);
}

// sp->lock must be held in W
static void shared_ssrcs_set(struct shared_port *sp, stream_fd *sfd, const struct sdp_ssrcs *ssrcs) {
	struct sdp_ssrcs *cur = &sfd->shared->ssrcs;

	if (!memcmp(cur, ssrcs, sizeof(*cur)))
		return;

	for (unsigned int i = 0; i < cur->num; i++) {
		void *key = GUINT_TO_POINTER(cur->ssrc[i]);
		GQueue *sfds = t_hash_table_lookup(sp->ssrcs, key);
		g_queue_remove(sfds, sfd);
		if (!sfds->length)
			t_hash_table_remove(sp->ssrcs, key);
	}

	*cur = *ssrcs;

	for (unsigned int i = 0; i < cur->num; i++) {
		void *key = GUINT_TO_POINTER(cur->ssrc[i]);
		GQueue *sfds = t_hash_table_lookup(sp->ssrcs, key);
		if (!sfds) {
			sfds = g_queue_new();
			t_hash_table_insert(sp->ssrcs, key, sfds);
		}
		g_queue_push_tail(sfds, sfd);
	}
}

// The only stream that expects the SSRC of this packet, if there is one. sp->lock must be held
static stream_fd *shared_ssrc_owner(struct shared_port *sp, const str *s) {
	uint32_t ssrc;

	if (s->len < sizeof(struct rtp_header) && s->len < sizeof(struct rtcp_packet))
		return NULL;
	if ((s->s[0] & 0xc0) != 0x80)
		return NULL; // neither RTP nor RTCP
	if (rtcp_demux_is_rtcp(s))
		ssrc = ((struct rtcp_packet *) s->s)->ssrc;
	else if (s->len >= sizeof(struct rtp_header))
		ssrc = ((struct rtp_header *) s->s)->ssrc;
	else
		return NULL;

	GQueue *sfds = t_hash_table_lookup(sp->ssrcs, GUINT_TO_POINTER(ntohl(ssrc)));
	return sfds && sfds->length == 1 ? sfds->head->data : NULL;
}

static bool shared_stream_has_ice(const stream_fd *sfd) {
	return sfd->shared->ufrag.len;
}

// sp->lock must be held in W
static void shared_claim_set(struct shared_port *sp, const endpoint_t *remote, stream_fd *sfd) {
	__auto_type r = t_hash_table_lookup(sp->remotes, remote);
	if (!r) {
		r = g_new0(__typeof(*r), 1);
		r->endpoint = *remote;
		t_hash_table_insert(sp->remotes, &r->endpoint, r);
	}

	struct shared_claim *c = NULL;
	for (GList *l = r->claims.head; l; l = l->next) {
		c = l->data;
		if (c->sfd->call == sfd->call)
			break;
		c = NULL;
	}

	if (!c) {
		c = g_new0(__typeof(*c), 1);
		c->remote = r;
		g_queue_push_tail(&r->claims, c);
	}
	else if (c->sfd != sfd) {
		g_queue_remove(&c->sfd->shared->claims, c);
		obj_put(c->sfd); // not the last one, its call has another
		c->sfd = NULL;
	}

	if (!c->sfd) {
		c->sfd = obj_get(sfd);
		GQueue *claims = &sfd->shared->claims;
		g_queue_push_tail(claims, c);
		while (claims->length > (shared_stream_has_ice(sfd) ? MAX_CLAIMS_ICE : MAX_CLAIMS))
			shared_claim_free(sp, claims->head->data);
	}
	if (c->weak) {
		// don't take it back from another call that uses it now
		g_queue_remove(&r->claims, c);
		g_queue_push_tail(&r->claims, c);
		c->weak = false;
	}

	// the private addresses of peers behind different NATs can be the same
	if (shared_remote_owner(r) != c && !sfd->shared->ssrcs.num)
		ilog(LOG_WARN, "Remote endpoint %s%s%s is in use by another call on shared port %s, "
				"which keeps receiving its media until it ends",
				FMT_M(endpoint_print_buf(remote)),
				endpoint_print_buf(&sp->local));
}

static struct shared_claim *shared_claim_find(struct shared_remote *r, const stream_fd *sfd) {
	for (GList *l = r ? r->claims.head : NULL; l; l = l->next) {
		struct shared_claim *c = l->data;
		if (c->sfd == sfd)
			return c;
	}
	return NULL;
}

// The media of this stream comes from here, but that's neither signalled nor proven. sp->lock must
// be held in W
static void shared_claim_set_learned(struct shared_port *sp, const endpoint_t *remote, stream_fd *sfd) {
	struct shared_stream *ss = sfd->shared;

	shared_claim_set(sp, remote, sfd);
	struct shared_claim *c = shared_claim_find(t_hash_table_lookup(sp->remotes, remote), sfd);
	shared_claim_set_weak(c); // and becomes the first one
	g_queue_remove(&ss->claims, c);
	g_queue_push_tail(&ss->claims, c); // the latest one
}

// The media of a stream with a known SSRC comes from here instead of its signalled endpoint, which
// can be a private address that another peer really has. sp->lock must be held in W
static void shared_claim_learned(struct shared_port *sp, const endpoint_t *remote, stream_fd *sfd, bool take) {
	struct shared_stream *ss = sfd->shared;

	if (!ss->ssrcs.num || !remote->port || !remote->address.family)
		return;

	__auto_type r = t_hash_table_lookup(sp->remotes, remote);
	struct shared_claim *c = shared_claim_find(r, sfd);
	if (c && !c->weak)
		return; // this is the signalled one

	for (GList *l = ss->claims.head; l; l = l->next)
		shared_claim_set_weak(l->data);
	if (r && !take)
		return;

	shared_claim_set_learned(sp, remote, sfd);
}

// sp->lock must be held in W
static void shared_ufrag_set(struct shared_port *sp, stream_fd *sfd, const str *ufrag) {
	struct shared_stream *ss = sfd->shared;

	if (ss->ufrag.len && t_hash_table_lookup(sp->ufrags, &ss->ufrag) == sfd)
		t_hash_table_remove(sp->ufrags, &ss->ufrag);
	ss->ufrag = *ufrag; // lives as long as the call
	if (ss->ufrag.len)
		t_hash_table_replace(sp->ufrags, &ss->ufrag, sfd);
}

static bool has_media(const struct packet_stream *ps) {
	const struct call_media *media = ps->media;
	const struct call_monologue *ml = media->monologue;

	return !ps->call->deleted_us && !ml->deleted_us
		&& media->index <= ml->medias->len && ml->medias->pdata[media->index - 1] == media;
}

// Other calls may use the remote endpoints of this stream_fd now, except `keep`. Until they do, it
// still gets what arrives from there. sp->lock must be held in W
static void shared_claims_set_weak(stream_fd *sfd, const endpoint_t *keep) {
	for (GList *l = sfd->shared->claims.head; l; l = l->next) {
		struct shared_claim *c = l->data;
		if (!keep || !endpoint_eq(&c->remote->endpoint, keep))
			shared_claim_set_weak(c);
	}
}

static bool endpoint_usable(const endpoint_t *ep) {
	return ep->port && ep->address.family && !is_addr_unspecified(&ep->address);
}

/**
 * Expect the media of each stream from the endpoint, and with the SSRCs or ICE username, that
 * were last signalled for it. Only does something if one of these has changed, so that signalling
 * without a change doesn't affect what has been learned since.
 */
void shared_port_update(call_t *call) {
	static const struct shared_stream none;

	if (!shared_ports.length)
		return;

	// Two passes: a stream that gets another stream_fd keeps its place among the claims. The
	// first one makes room, the second one claims
	for (unsigned int pass = 0; pass < 2; pass++) {
		for (__auto_type l = call->stream_fds.head; l; l = l->next) {
			stream_fd *sfd = l->data;
			struct shared_stream *ss = sfd->shared;
			struct shared_port *sp = sfd->spl.shared;
			struct packet_stream *ps = sfd->stream;

			if (!ss)
				continue;

			struct shared_stream want = none;
			// a stream_fd that isn't in the list has been replaced. The streams of a bundle
			// use those of its head, to which they belong
			bool active = ps && ps->sfds.length && has_media(ps);
			bool current = active && t_queue_find(&ps->sfds, sfd);
			const struct ice_agent *ag = active ? ps->media->ice_agent : NULL;

			if (active) {
				// not ps->endpoint, which can be changed by late packets from the previous
				// one. But a call restored from Redis has no other trace of ICE
				bool restored = !ag && MEDIA_ISSET(ps->media, ICE) && !MEDIA_ISSET(ps->media, PASSTHRU);
				want.remote = restored ? ps->endpoint : ps->advertised_endpoint;
				if (!endpoint_usable(&want.remote))
					want.remote = ss->remote; // on hold
			}
			if (current) {
				want.ssrcs = ps->media->ssrcs;
				if (ag)
					want.ufrag = ag->ufrag[1];
			}

			RWLOCK_W(&sp->lock);

			if (!pass) {
				if (!current || str_cmp_str(&ss->ufrag, &want.ufrag))
					shared_ufrag_set(sp, sfd, &none.ufrag);
				if (!current)
					shared_ssrcs_set(sp, sfd, &none.ssrcs);
				if (!active || (ag && !current))
					shared_claims_set_weak(sfd, NULL);
				else if (!ag)
					shared_claims_set_weak(sfd, &want.remote);
				if (!current)
					ss->remote = none.remote;
				continue;
			}

			if (!current)
				continue;

			shared_ssrcs_set(sp, sfd, &want.ssrcs);

			if (ag) {
				// only addresses that ICE has checked count
				if (!ss->ufrag.len) {
					shared_claims_set_weak(sfd, NULL);
					shared_ufrag_set(sp, sfd, &want.ufrag);
				}
				ss->remote = none.remote;
				continue;
			}

			if (!want.remote.port || sfd->socket.family != want.remote.address.family)
				continue;
			if (ss->remote.port && endpoint_eq(&ss->remote, &want.remote))
				continue;

			ss->remote = want.remote;
			shared_claim_set(sp, &want.remote, sfd);
			shared_claim_learned(sp, &ps->learned_endpoint, sfd, false);
		}
	}
}

// The packet has the SSRC of this stream, but isn't from its endpoint. Expect the media from there,
// unless the peer's address has been confirmed already. Returns false if the stream doesn't want it
static bool shared_port_learn(struct shared_port *sp, const endpoint_t *src, const str *s, stream_fd *sfd) {
	RWLOCK_R(&sfd->call->master_lock);

	struct packet_stream *ps = sfd->stream;
	if (!ps || !sfd->shared || ps->el_flags == EL_OFF)
		return false;
	if (shared_stream_has_ice(sfd))
		return false; // has to prove its address
	// same logic as for other ports: undecided until some time after the last signalling
	// event, and only packets that could be decrypted count
	if (sfd->confirmed && !PS_ISSET(ps, MEDIA_HANDOVER))
		return false;

	RWLOCK_W(&sp->lock);

	// things may have changed in the meantime
	if (shared_ssrc_owner(sp, s) != sfd)
		return false;
	__auto_type r = t_hash_table_lookup(sp->remotes, src);
	if (r && !shared_remote_owner(r)->weak)
		return false;

	shared_claim_learned(sp, src, sfd, true);

	log_info_stream_fd(sfd);
	ilog(LOG_INFO | LOG_FLAG_LIMIT, "Expecting media from %s%s%s on shared port %s because of its SSRC",
			FMT_M(endpoint_print_buf(src)), endpoint_print_buf(&sp->local));
	log_info_pop();
	return true;
}

// The peer's address has been confirmed: nothing is expected from the other ones any more.
// call->master_lock must be held
static void shared_port_confirmed(stream_fd *sfd, const endpoint_t *src) {
	struct shared_port *sp = sfd->spl.shared;
	struct packet_stream *ps = sfd->stream;
	struct shared_stream *ss = sfd->shared;
	if (!ss || !ps || !ss->ssrcs.num || shared_stream_has_ice(sfd))
		return;

	RWLOCK_W(&sp->lock);

	for (GList *l = ss->claims.head, *next; l; l = next) {
		struct shared_claim *c = l->data;
		next = l->next;
		if (endpoint_eq(&c->remote->endpoint, &ps->advertised_endpoint))
			continue;
		if (!endpoint_eq(&c->remote->endpoint, src))
			shared_claim_free(sp, c);
	}
	if (endpoint_eq(src, &ps->advertised_endpoint))
		shared_claim_set(sp, src, sfd); // not learned after all
}

/**
 * ICE has authenticated a packet from this address, which therefore belongs to the stream now. A
 * request could have a forged source address, so it can't take the address from a call that has
 * signalled or proven it. The response to our own request can: nobody else has seen its transaction
 * ID. call->master_lock must be held
 */
static void shared_port_verified(stream_fd *sfd, const endpoint_t *src, bool response) {
	struct shared_port *sp = sfd->spl.shared;
	if (!sfd->shared)
		return;

	RWLOCK_W(&sp->lock);

	__auto_type r = t_hash_table_lookup(sp->remotes, src);
	struct shared_claim *owner = r ? shared_remote_owner(r) : NULL;
	if (owner && !owner->weak) {
		if (!response || owner->sfd == sfd)
			return;
		for (GList *l = r->claims.head, *next; l; l = next) {
			next = l->next; // the order can change
			shared_claim_set_weak(l->data);
		}
	}

	shared_claim_set_learned(sp, src, sfd);
	if (response)
		shared_claim_find(t_hash_table_lookup(sp->remotes, src), sfd)->weak = false;
}

// so that the response finds back to the stream
static void shared_port_transaction(stream_fd *sfd, uint32_t transaction[3]) {
	if (sfd->shared)
		transaction[0] = sfd->shared->id;
}

// The stream to which ICE has signalled this username, or that has sent the request. sp->lock must
// be held
static stream_fd *shared_stun_owner(struct shared_port *sp, const str *s) {
	uint32_t id;
	str ufrag;

	if (stun_response_transaction(s, &id))
		return t_hash_table_lookup(sp->ids, GUINT_TO_POINTER(id));
	if (stun_request_ufrag(s, &ufrag))
		return t_hash_table_lookup(sp->ufrags, &ufrag);
	return NULL;
}

// returns a new reference, or NULL
static stream_fd *shared_port_lookup(struct shared_port *sp, const endpoint_t *src, const str *s) {
	g_autoptr(stream_fd) sfd = NULL, by_ssrc = NULL;

	{
		RWLOCK_R(&sp->lock);

		if (is_stun(s)) {
			stream_fd *owner = shared_stun_owner(sp, s);
			if (owner)
				return obj_get(owner);
		}

		__auto_type r = t_hash_table_lookup(sp->remotes, src);
		struct shared_claim *c = r ? shared_remote_owner(r) : NULL;
		if (c && !c->weak && (r->claims.length == 1 || !c->sfd->shared->ssrcs.num))
			return obj_get(c->sfd);

		stream_fd *other = shared_ssrc_owner(sp, s);

		// if several streams use this address, then the SSRC chooses
		for (GList *l = c ? r->claims.head : NULL; l && other; l = l->next) {
			struct shared_claim *o = l->data;
			if (o->sfd == other) {
				c = o;
				break;
			}
		}

		if (c) {
			sfd = obj_get(c->sfd);
			if (!c->weak)
				return g_steal_pointer(&sfd);
		}
		if (other && other != sfd)
			by_ssrc = obj_get(other);
	}

	if (by_ssrc && shared_port_learn(sp, src, s, by_ssrc))
		return g_steal_pointer(&by_ssrc);
	if (sfd)
		return g_steal_pointer(&sfd);

	// anyone can send these, so don't log each one
	atomic64_inc_na(&sp->unknown);
	if (atomic64_get_na(&sp->unknown_log_us) <= rtpe_now - 1000000LL) {
		atomic64_set_na(&sp->unknown_log_us, rtpe_now);
		ilog(LOG_NOTICE, "Dropping packets from unknown sources on shared port %s, "
				"%" PRIu64 " so far, the latest one from %s%s%s",
				endpoint_print_buf(&sp->local),
				(uint64_t) atomic64_get_na(&sp->unknown),
				FMT_M(endpoint_print_buf(src)));
	}
	return NULL;
}

static void shared_port_readable(int fd, void *p) {
	struct shared_listener *sl = p;

	// same logic as in stream_fd_readable()
	if (g_atomic_int_add(&sl->active_read_events, 1) != 0)
		return;

	do {
		while (true) {
			endpoint_t src;
			int64_t tv;
			char *buf = bufferpool_alloc(media_bufferpool, RTP_BUFFER_SIZE);

			ssize_t ret = socket_recvfrom_ts(&sl->socket, buf + RTP_BUFFER_HEAD_ROOM,
					MAX_RTP_PACKET_SIZE, &src, &tv);
			if (ret < 0) {
				bufferpool_unref(buf);
				if (errno == EINTR)
					continue;
				if (errno != EAGAIN && errno != EWOULDBLOCK)
					ilog(LOG_ERR | LOG_FLAG_LIMIT, "Read error on shared media port %s: %s",
							endpoint_print_buf(&sl->port->local), strerror(errno));
				break;
			}

			rtpe_now = now_us(); // we may stay in this loop for long

			stream_fd *sfd = shared_port_lookup(sl->port, &src,
					&STR_LEN(buf + RTP_BUFFER_HEAD_ROOM, ret));
			if (!sfd) {
				bufferpool_unref(buf);
				continue;
			}

			// takes over the buffer
			__stream_fd_recv(sfd, buf + RTP_BUFFER_HEAD_ROOM, ret, NULL, NULL, &src, tv);
			obj_put(sfd);
		}
	} while (!g_atomic_int_dec_and_test(&sl->active_read_events));
}

static const struct port_ops shared_port_ops;

static struct socket_port_link shared_port_link(struct shared_port *sp) {
	// spread what is sent over all sockets
	unsigned int idx = (unsigned int) g_atomic_int_add(&sp->next_listener, 1) % sp->num_listeners;
	struct socket_port_link spl = { .socket = sp->listeners[idx]->socket, .ops = &shared_port_ops, .shared = sp };
	spl.socket.duplicate = true;
	spl.socket.fd = dup(spl.socket.fd);
	if (spl.socket.fd == -1) {
		ilog(LOG_ERR, "Failed to duplicate shared media socket: %s", strerror(errno));
		return (struct socket_port_link) { .socket = { .fd = -1 } };
	}
	return spl;
}

static unsigned int num_shared_ports(void) {
	return rtpe_config.shared_port_pairs * 2;
}

static bool is_shared_port(const struct intf_spec *spec, unsigned int port) {
	return port >= spec->shared_port && port < spec->shared_port + num_shared_ports();
}

static bool shared_port_is_local(const struct intf_spec *spec, unsigned int port) {
	return is_shared_port(spec, port) || pool_port_ops.is_local(spec, port);
}

static struct socket_port_link shared_port_get(unsigned int port, struct intf_spec *spec, const str *label) {
	if (is_shared_port(spec, port))
		return shared_port_link(spec->shared[port - spec->shared_port]);
	return pool_port_ops.get_port(port, spec, label);
}

static bool shared_ports_get(socket_port_q *out, unsigned int num_ports, unsigned int media_idx,
		struct intf_spec *spec, const str *label)
{
	if (num_ports > 2)
		return pool_port_ops.get_ports(out, num_ports, media_idx, spec, label);

	// the first media section uses the first pair of ports etc. (media_idx starts with 1)
	unsigned int first = (media_idx - 1) % rtpe_config.shared_port_pairs * 2;

	for (unsigned int i = 0; i < num_ports; i++) {
		__auto_type spl = shared_port_link(spec->shared[first + i]);
		if (spl.socket.fd == -1) {
			release_reserved_ports(out);
			return false;
		}
		__auto_type splp = g_new(struct socket_port_link, 1);
		*splp = spl;
		i_queue_push_tail(out, splp);
	}

	return true;
}

// Incoming packets are read by the listeners. The duplicates must not be added to the poller: each
// packet sent or received wakes up all pollers of a socket.
static void shared_port_attach(stream_fd *sfd) {
	struct shared_port *sp = sfd->spl.shared;
	struct shared_stream *ss = g_new0(struct shared_stream, 1);

	sfd->shared = ss;

	RWLOCK_W(&sp->lock);
	do {
		ss->id = sp->next_id++;
	} while (t_hash_table_lookup(sp->ids, GUINT_TO_POINTER(ss->id)));
	t_hash_table_insert(sp->ids, GUINT_TO_POINTER(ss->id), sfd);
}

static void shared_port_detach(stream_fd *sfd) {
	struct shared_port *sp = sfd->spl.shared;
	struct shared_stream *ss = sfd->shared;
	struct shared_claim *c;

	{
		RWLOCK_W(&sp->lock);

		t_hash_table_remove(sp->ids, GUINT_TO_POINTER(ss->id));
		shared_ufrag_set(sp, sfd, &STR_NULL);
		shared_ssrcs_set(sp, sfd, &(struct sdp_ssrcs) {0});
		while ((c = g_queue_peek_head(&ss->claims)))
			shared_claim_free(sp, c);
		sfd->shared = NULL;
	}

	g_free(ss);
}

// the listeners keep the port, and its iptables rule
static void shared_port_close(socket_t *sock, ports_q *links, struct port_pool *pp) {
	close_socket(sock);
}

static const struct port_ops shared_port_ops = {
	.get_ports = shared_ports_get,
	.get_port = shared_port_get,
	.is_local = shared_port_is_local,
	.attach = shared_port_attach,
	.detach = shared_port_detach,
	.close = shared_port_close,
	.confirmed = shared_port_confirmed,
	.verified = shared_port_verified,
	.transaction = shared_port_transaction,
	.kernel = false, // it looks up its targets by local address only
};


static struct shared_port *shared_port_new(struct intf_spec *spec, unsigned int port) {
	__auto_type sp = g_new0(struct shared_port, 1);
	sp->local.address = spec->local_address.addr;
	sp->local.port = port;
	rwlock_init(&sp->lock);
	sp->remotes = shared_remotes_ht_new();
	sp->ssrcs = shared_ssrcs_ht_new();
	sp->ufrags = shared_ufrags_ht_new();
	sp->ids = shared_ids_ht_new();
	random_string((void *) &sp->next_id, sizeof(sp->next_id));
	sp->listeners = g_new0(struct shared_listener *, rtpe_config.num_threads);

	for (unsigned int i = 0; i < rtpe_config.num_threads; i++) {
		socket_t sock;
		if (!open_reuseport_socket(&sock, SOCK_DGRAM, port, &sp->local.address)) {
			if (!i)
				die("Failed to open shared media port %s: %s",
						endpoint_print_buf(&sp->local), strerror(errno));
			ilog(LOG_WARN, "Failed to open shared media port %s more than %u times: %s",
					endpoint_print_buf(&sp->local), i, strerror(errno));
			break;
		}
		socket_timestamping(&sock);
		// best effort: the first one needs CAP_NET_ADMIN, the other one is limited by
		// net.core.rmem_max and wmem_max
		int size = SHARED_PORT_BUF;
		if (setsockopt(sock.fd, SOL_SOCKET, SO_RCVBUFFORCE, &size, sizeof(size)))
			setsockopt(sock.fd, SOL_SOCKET, SO_RCVBUF, &size, sizeof(size));
		if (setsockopt(sock.fd, SOL_SOCKET, SO_SNDBUFFORCE, &size, sizeof(size)))
			setsockopt(sock.fd, SOL_SOCKET, SO_SNDBUF, &size, sizeof(size));

		struct shared_listener *sl = obj_alloc0(struct shared_listener, NULL);
		sl->socket = sock;
		sl->port = sp;
		sp->listeners[sp->num_listeners++] = sl;

		if (!i) {
			static const str label = STR_CONST("shared media port");
			iptables_add_rule(&sl->socket, &label);
		}

		if (!rtpe_poller_add_item(rtpe_get_poller(), &(struct poller_item) {
					.u.fd = sock.fd,
					.obj = &sl->obj,
					.readable = shared_port_readable,
					.closed = shared_port_closed,
				}))
			die("Failed to add shared media port to poller");
	}

	ilog(LOG_INFO, "Opened shared media port %s with %u listeners",
			endpoint_print_buf(&sp->local), sp->num_listeners);

	g_queue_push_tail(&shared_ports, sp);
	return sp;
}

// called during single-threaded startup only
void shared_ports_init(void) {
	IQUEUE_FOREACH(&all_local_interfaces, ifc) {
		struct intf_spec *spec = ifc->spec;
		if (!spec->shared_port || spec->shared)
			continue;
		if (rtpe_config.common.io_uring)
			die("shared-port can't be used together with io-uring");

		spec->shared = g_new0(struct shared_port *, num_shared_ports());
		spec->ops = &shared_port_ops;

		for (unsigned int i = 0; i < num_shared_ports(); i++) {
			endpoint_t ep = { .address = spec->local_address.addr, .port = spec->shared_port + i };

			// interfaces with the same address use the same one
			for (GList *l = shared_ports.head; l && !spec->shared[i]; l = l->next) {
				struct shared_port *sp = l->data;
				if (endpoint_eq(&sp->local, &ep))
					spec->shared[i] = sp;
			}
			if (!spec->shared[i])
				spec->shared[i] = shared_port_new(spec, ep.port);
			reserve_port(&spec->port_pool, ep.port);
		}
	}
}

// all calls must have been released
void shared_ports_free(void) {
	IQUEUE_FOREACH(&all_local_interfaces, ifc) {
		g_free(ifc->spec->shared);
		ifc->spec->shared = NULL;
	}

	struct shared_port *sp;
	while ((sp = g_queue_pop_head(&shared_ports))) {
		iptables_del_rule(&sp->listeners[0]->socket);
		for (unsigned int i = 0; i < sp->num_listeners; i++) {
			close_socket(&sp->listeners[i]->socket);
			obj_put(sp->listeners[i]);
		}
		g_free(sp->listeners);
		t_hash_table_destroy(sp->remotes);
		t_hash_table_destroy(sp->ssrcs);
		t_hash_table_destroy(sp->ufrags);
		t_hash_table_destroy(sp->ids);
		rwlock_destroy(&sp->lock);
		g_free(sp);
	}
}
