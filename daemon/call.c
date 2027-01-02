#include "call.h"

#include <stdio.h>
#include <unistd.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <curl/curl.h>
#include <sys/wait.h>
#include <inttypes.h>

#include "poller.h"
#include "helpers.h"
#include "log_d.h"
#include "kernel.h"
#include "control_tcp.h"
#include "streambuf.h"
#include "redis.h"
#include "str.h"
#include "stun.h"
#include "rtcp.h"
#include "rtp.h"
#include "call_interfaces.h"
#include "ice.h"
#include "rtplib.h"
#include "cdr.h"
#include "ssrc.h"
#include "main.h"
#include "graphite.h"
#include "codec.h"
#include "media_player.h"
#include "jitter_buffer.h"
#include "mqtt.h"
#include "janus.h"
#include "audio_player.h"
#include "bufferpool.h"

#include "nft_rtpengine.h"
#include "common.h"

struct iterator_helper {
	uint64_t		count;
	GSList			*del_timeout;
	GSList			*del_scheduled;
	uint64_t		transcoded_media;
	uint64_t		user_streams;
	uint64_t		kernel_streams;
	uint64_t		user_kernel_streams;
};
struct xmlrpc_helper {
	enum xmlrpc_format fmt;
	GQueue			strings;
};

rwlock_t rtpe_callhash_lock = RWLOCK_STATIC_INIT;
rtpe_calls_ht rtpe_callhash;
struct call_iterator_list rtpe_call_iterators[NUM_CALL_ITERATORS];
__thread call_t *call_memory_arena;
static struct mqtt_timer *global_mqtt_timer;

unsigned int call_socket_cpu_affinity = 0;

/**
 * locally needed static declarations
 */
static int64_t add_ongoing_calls_dur_in_interval(int64_t interval_start, int64_t interval_duration);
static void __call_free(call_t *p);
static void __call_cleanup(call_t *c);
__attribute__((nonnull(1, 2, 4)))
static struct media_subscription *__subscribe_medias_both_ways(struct call_media * a, struct call_media * b,
		bool is_offer, medias_q *);
static void call_stream_crypto_reset(struct packet_stream *ps);
static bool op_is_offer(enum ng_opmode op);


/* called with call->master_lock held in R */
static void call_timer_delete_monologues(call_t *c) {
	int64_t min_deleted = 0;
	bool update = false;

	/* we need a write lock here */
	rwlock_unlock_r(&c->master_lock);
	rwlock_lock_w(&c->master_lock);

	IQUEUE_FOREACH(&c->monologues, ml) {
		if (!ml->deleted_us)
			continue;
		if (ml->deleted_us > rtpe_now) {
			if (!min_deleted || ml->deleted_us < min_deleted)
				min_deleted = ml->deleted_us;
			continue;
		}

		monologue_destroy(ml);
		update = true;
	}

	c->ml_deleted_us = min_deleted;

	rwlock_unlock_w(&c->master_lock);
	if (update)
		redis_update_onekey(c, rtpe_redis_write);
	rwlock_lock_r(&c->master_lock);

	// coverity[missing_unlock : FALSE]
}



void call_make_own_foreign(call_t *c, bool foreign) {
	statistics_update_foreignown_dec(c);
	bf_set_clear(&c->call_flags, CALL_FLAG_FOREIGN, foreign);
	statistics_update_foreignown_inc(c);
}



/* called with hashlock held */
static void call_timer_iterator(call_t *c, struct iterator_helper *hlp) {
	int64_t check;
	bool recv_good = false;
	bool silent_good = false;
	bool do_update = false;
	bool has_srtp = false;
	bool recv_checked = false;
	int tmp_t_reason = UNKNOWN;
	enum call_stream_state css;

	hlp->count++;
	rtpe_now = now_us();

	rwlock_lock_r(&c->master_lock);
	log_info_call(c);

	// final timeout applicable to all calls (own and foreign)
	int64_t final_timeout = atomic_get_na(&rtpe_config.final_timeout_us);
	if (final_timeout && rtpe_now >= (c->created + final_timeout)) {
		ilog(LOG_INFO, "Closing call due to final timeout");
		tmp_t_reason = FINAL_TIMEOUT;
		IQUEUE_FOREACH(&c->monologues, ml) {
			ml->terminated = rtpe_now;
			ml->term_reason = tmp_t_reason;
		}

		goto timeout;
	}

	// other timeouts not applicable to foreign calls
	if (IS_FOREIGN_CALL(c)) {
		goto out;
	}

	// throw out incomplete calls
	if (!c->last_signal_us) {
		ilog(LOG_INFO, "Closing incomplete call");
		goto timeout;
	}

	if (c->deleted_us && rtpe_now >= c->deleted_us
			&& c->last_signal_us <= c->deleted_us)
		goto delete;

	if (c->ml_deleted_us && rtpe_now >= c->ml_deleted_us) {
		call_timer_delete_monologues(c);
	}

	// conference: call can be created without participants added
	// apply offer timeout
	if (!c->streams.head) {
		if (rtpe_now - c->last_signal_us >= rtpe_config.offer_timeout_us) {
			ilog(LOG_INFO, "Closing empty call after offer-timeout");
			goto timeout;
		}
		goto out;
	}

	// ignore media timeout if call was recently taken over
	if (CALL_ISSET(c, FOREIGN_MEDIA)
			&& rtpe_now - c->last_signal_us <= atomic_get_na(&rtpe_config.timeout_us))
		goto out;

	ice_fragments_cleanup(c->sdp_fragments, false);

	IQUEUE_FOREACH(&c->streams, ps) {
		int64_t last_packet = packet_stream_last_packet(ps);
		int64_t timestamp = last_packet;

		if (!ps->media)
			continue;

		g_autoptr(stream_fd) sfd = NULL;

		{
			LOCK(&ps->lock);
			if (ps->selected_sfd)
				sfd = obj_get(ps->selected_sfd);
		}

		if (!sfd)
			goto no_sfd;

		/* valid stream */

		css = call_stream_state_machine(ps);

		if (css == CSS_ICE)
			timestamp = atomic64_get_na(&ps->media->ice_agent->last_activity);

		int64_t last_kernel_packet = atomic64_get_na(&ps->stats_in->last_packet_us);
		int64_t last_user_packet = atomic64_get_na(&ps->last_packet_us);

		if (PS_ISSET(ps, RTP)) {
			if (rtpe_now - last_kernel_packet < 2000000LL) {
				// kernel activity
				if (rtpe_now - last_user_packet < 2000000LL)
					hlp->user_kernel_streams++; // user activity
				else
					hlp->kernel_streams++;
			}
			else if (rtpe_now - last_user_packet < 2000000LL)
				hlp->user_streams++; // user activity
		}

		bool active_media = (rtpe_now - last_packet < 1000000LL);
		if (active_media)
			CALL_CLEAR(sfd->call, FOREIGN_MEDIA);

no_sfd:
		if (recv_good)
			continue;

		bool *check_good = &recv_good;
		check = atomic_get_na(&rtpe_config.timeout_us);
		tmp_t_reason = TIMEOUT;
		if (!MEDIA_ISSET(ps->media, RECV) || !sfd) {
			check = atomic_get_na(&rtpe_config.silent_timeout_us);
			tmp_t_reason = SILENT_TIMEOUT;
			check_good = &silent_good;
		}
		else if (!PS_ISSET(ps, FILLED)) {
			check = atomic_get_na(&rtpe_config.offer_timeout_us);
			tmp_t_reason = OFFER_TIMEOUT;
		}
		else
			recv_checked = true;

		if (timestamp > rtpe_now || rtpe_now - timestamp < check)
			*check_good = true;
	}

	if (!recv_checked && !recv_good)
		recv_good = silent_good;

	IQUEUE_FOREACH(&c->medias, media) {
		if (media->protocol && media->protocol->srtp)
			has_srtp = true;

		if (rtpe_config.measure_rtp)
			ssrc_collect_metrics(media);
		if (call_media_is_transcoding(media))
			hlp->transcoded_media++;

		{
		LOCK(&media->ssrc_hash_in.lock);
		for (__auto_type l = media->ssrc_hash_in.nq.head; l; l = l->next) {
			struct ssrc_entry_call *ctx = l->data;

			if (rtpe_now - (int64_t) atomic64_get_na(&ctx->stats->last_packet_us) < 2000000L)
				payload_tracker_add(&ctx->tracker,
						atomic_get_na(&ctx->stats->last_pt));
		}
		}

		{
		LOCK(&media->ssrc_hash_out.lock);
		for (__auto_type l = media->ssrc_hash_out.nq.head; l; l = l->next) {
			struct ssrc_entry_call *ctx = l->data;

			if (rtpe_now - (int64_t )atomic64_get_na(&ctx->stats->last_packet_us) < 2000000L)
				payload_tracker_add(&ctx->tracker,
						atomic_get_na(&ctx->stats->last_pt));
		}
		}
	}

	if (recv_good) {
		if (IS_FOREIGN_CALL(c))
			goto out;

		// update every 5 minutes
		if (has_srtp && rtpe_now - (int64_t) atomic64_get_na(&c->last_redis_update_us) > 60*5*1000000LL)
			do_update = true;

		goto out;
	}

	if (c->ml_deleted_us)
		goto out;

	IQUEUE_FOREACH(&c->monologues, ml) {
		ml->terminated = rtpe_now;
		ml->term_reason = tmp_t_reason;
	}

	ilog(LOG_INFO, "Closing call due to timeout");

timeout:
	hlp->del_timeout = g_slist_prepend(hlp->del_timeout, obj_get(c));
	goto out;

delete:
	hlp->del_scheduled = g_slist_prepend(hlp->del_scheduled, obj_get(c));
	goto out;

out:
	rwlock_unlock_r(&c->master_lock);

	if (do_update)
		redis_update_onekey(c, rtpe_redis_write);

	log_info_pop();
}

static size_t cb_curl_write(char *ptr, size_t size, size_t nmemb, void *userdata) {
	g_string_append_len(userdata, ptr, size * nmemb);
	return size * nmemb;
}

void xmlrpc_kill_calls(struct xmlrpc_helper *xh) {
	unsigned int tries = 0;

	int els_per_ent = 2;
	if (xh->fmt == XF_SEMS)
		els_per_ent = 3;
	else if (xh->fmt == XF_KAMAILIO)
		els_per_ent = 4;

	while (xh->strings.length >= els_per_ent) {
		const char *url;
		str *call_id, *tag = NULL, *tag2 = NULL;

		usleep(10000);

		url = xh->strings.head->data;
		call_id = xh->strings.head->next->data;
		if (xh->fmt == XF_KAMAILIO || xh->fmt == XF_SEMS) {
			tag = xh->strings.head->next->next->data;
			if (xh->fmt == XF_KAMAILIO)
				tag2 = xh->strings.head->next->next->next->data;
		}

		if (tag)
			ilog(LOG_INFO, "Initiating XMLRPC for call (ID " STR_FORMAT_M ", tag " STR_FORMAT_M ") "
					"to %s",
					STR_FMT_M(call_id), STR_FMT_M(tag), url);
		else
			ilog(LOG_INFO, "Initiating XMLRPC for call (ID " STR_FORMAT_M ") to %s",
					STR_FMT_M(call_id), url);

		g_autoptr(GString) body = g_string_new("");
		g_autoptr(GString) response = g_string_new("");

		int ret = CURLE_FAILED_INIT;
		CURL *curl = curl_easy_init();
		if (!curl)
			goto fault;
		if ((ret = curl_easy_setopt(curl, CURLOPT_URL, url)) != CURLE_OK)
			goto fault;
		if ((ret = curl_easy_setopt(curl, CURLOPT_POST, 1L)) != CURLE_OK)
			goto fault;
		if ((ret = curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, cb_curl_write)) != CURLE_OK)
			goto fault;
		if ((ret = curl_easy_setopt(curl, CURLOPT_WRITEDATA, response)) != CURLE_OK)
			goto fault;
		if ((ret = curl_easy_setopt(curl, CURLOPT_TIMEOUT, 5L)) != CURLE_OK)
			goto fault;
		if ((ret = curl_easy_setopt(curl, CURLOPT_HTTPHEADER, &(struct curl_slist)
						{.data = "Content-type: text/xml"})) != CURLE_OK)
			goto fault;


		switch (xh->fmt) {
		case XF_SEMS:
			g_string_append_printf(body, "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
					"<methodCall>"
					"<methodName>di</methodName>"
					"<params>"
					"<param><value><string>sbc</string></value></param>"
					"<param><value><string>postControlCmd</string></value></param>"
					"<param><value><string>" STR_FORMAT "</string></value></param>"
					"<param><value><string>teardown</string></value></param>"
					"</params>"
					"</methodCall>",
					STR_FMT(tag));
			break;
		case XF_CALLID:
			g_string_append_printf(body, "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
					"<methodCall>"
					"<methodName>teardown</methodName>"
					"<params>"
					"<param><value><string>" STR_FORMAT "</string></value></param>"
					"</params>"
					"</methodCall>",
					STR_FMT(call_id));
			break;
		case XF_KAMAILIO:
			g_string_append_printf(body, "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
					"<methodCall>"
					"<methodName>dlg.terminate_dlg</methodName>"
					"<params>"
					"<param><value><string>" STR_FORMAT "</string></value></param>"
					"<param><value><string>" STR_FORMAT "</string></value></param>"
					"<param><value><string>" STR_FORMAT "</string></value></param>"
					"</params>"
					"</methodCall>",
					STR_FMT(call_id), STR_FMT(tag), STR_FMT(tag2));
			break;
		}

		if ((ret = curl_easy_setopt(curl, CURLOPT_POSTFIELDS, body->str)) != CURLE_OK)
			goto fault;

		if ((ret = curl_easy_perform(curl)) != CURLE_OK)
			goto fault;

		if (strcasestr(response->str, "<fault>")) {
			if (strcasestr(response->str, "dialog not found"))
				;
			else {
				ret = CURLE_HTTP_RETURNED_ERROR;
				goto fault;
			}
		}

fault:
		curl_easy_cleanup(curl);

		if (ret != CURLE_OK) {
			ilog(LOG_WARNING, "XMLRPC fault occurred: %s", curl_easy_strerror(ret));
			tries++;
		}

		if (ret == CURLE_OK || tries >= 3) {
			for (int j = 0; j < els_per_ent; j++)
				free(g_queue_pop_head(&xh->strings));
			tries = 0;
		}
	}

	g_free(xh);
}

void kill_calls_timer(GSList *list, const char *url) {
	call_t *ca;
	char *url_prefix = NULL, *url_suffix = NULL;
	const char *needle;
	struct xmlrpc_helper *xh = NULL;
	char url_buf[128];

	if (!list)
		return;

	/* if url is NULL, it's the scheduled deletions, otherwise it's the timeouts */
	if (url) {
		xh = g_new(__typeof(*xh), 1);
		url_prefix = NULL;
		needle = strstr(url, "%%");
		if (needle) {
			url_prefix = strndup(url, needle - url);
			url_suffix = strdup(needle + 2);
		}
		else
			url_suffix = strdup(url);
		g_queue_init(&xh->strings);
		xh->fmt = rtpe_config.fmt;
	}

	while (list) {
		GHashTable *dup_tags = NULL;

		ca = list->data;
		log_info_call(ca);
		if (!url)
			goto destroy;

		if (rtpe_config.fmt == XF_KAMAILIO)
			dup_tags = g_hash_table_new((GHashFunc) str_hash, (GEqualFunc) str_equal);

		rwlock_lock_r(&ca->master_lock);

		if (url_prefix) {
			str cb_addr;
			if (ca->xmlrpc_callback.len)
				cb_addr = ca->xmlrpc_callback;
			else {
				cb_addr = ca->created_from;
				char *colon = memrchr(cb_addr.s, ':', cb_addr.len);
				if (colon)
					cb_addr.len = (colon - cb_addr.s);
			}

			snprintf(url_buf, sizeof(url_buf), "%s" STR_FORMAT "%s",
					url_prefix, STR_FMT(&cb_addr),
					url_suffix);
		}
		else
			snprintf(url_buf, sizeof(url_buf), "%s", url_suffix);

		switch (rtpe_config.fmt) {
		case XF_SEMS:
			IQUEUE_FOREACH(&ca->monologues, cm) {
				if (!cm->tag.s || !cm->tag.len)
					continue;
				g_queue_push_tail(&xh->strings, strdup(url_buf));
				g_queue_push_tail(&xh->strings, str_dup(&ca->callid));
				g_queue_push_tail(&xh->strings, str_dup(&cm->tag));
			}
			break;
		case XF_CALLID:
			g_queue_push_tail(&xh->strings, strdup(url_buf));
			g_queue_push_tail(&xh->strings, str_dup(&ca->callid));
			break;
		case XF_KAMAILIO:
			IQUEUE_FOREACH(&ca->monologues, cm) {
				if (!cm->tag.s || !cm->tag.len)
					continue;

				for (unsigned int i = 0; i < cm->medias->len; i++)
				{
					struct call_media *media = cm->medias->pdata[i];
					if (!media)
						continue;

					IQUEUE_FOREACH(&media->media_subscribers, ms) {
						struct call_monologue *sub_ml = ms->monologue;

						if (!sub_ml->tag.s || !sub_ml->tag.len)
							continue;

						str *from_tag = g_hash_table_lookup(dup_tags, &sub_ml->tag);
						if (from_tag && !str_cmp_str(from_tag, &cm->tag))
							continue;

						from_tag = str_dup(&cm->tag);
						str *to_tag = str_dup(&sub_ml->tag);

						g_queue_push_tail(&xh->strings, strdup(url_buf));
						g_queue_push_tail(&xh->strings, str_dup(&ca->callid));
						g_queue_push_tail(&xh->strings, from_tag);
						g_queue_push_tail(&xh->strings, to_tag);

						g_hash_table_insert(dup_tags, from_tag, to_tag);
					}
				}
			}
			break;
		}

		rwlock_unlock_r(&ca->master_lock);

destroy:
		call_destroy(ca);
		obj_release(ca);
		list = g_slist_delete_link(list, list);
		log_info_pop();

		if (dup_tags)
			g_hash_table_destroy(dup_tags);
	}

	if (xh)
		thread_create_detach_prio(xmlrpc_kill_calls, xh, rtpe_config.idle_scheduling,
				rtpe_config.idle_priority, "XMLRPC");
	if (url_prefix)
		free(url_prefix);
	if (url_suffix)
		free(url_suffix);
}

enum thread_looper_action call_timer(void) {
	struct iterator_helper hlp;
	ZERO(hlp);

	ITERATE_CALL_LIST_START(CALL_ITERATOR_TIMER, c);
		call_timer_iterator(c, &hlp);
	ITERATE_CALL_LIST_NEXT_END(c);

	/* stats derived while iterating calls */
	RTPE_GAUGE_SET(transcoded_media, hlp.transcoded_media); /* TODO: move out from here? */

	RTPE_GAUGE_SET(userspace_streams, hlp.user_streams);
	RTPE_GAUGE_SET(kernel_only_streams, hlp.kernel_streams);
	RTPE_GAUGE_SET(kernel_user_streams, hlp.user_kernel_streams);

	kill_calls_timer(hlp.del_scheduled, NULL);
	kill_calls_timer(hlp.del_timeout, rtpe_config.b2b_url);

	/* add thread scope (local) sockets to the global list, in order to release them later */
	append_thread_lpr_to_glob_lpr();

	return TLA_CONTINUE;
}


int call_init(void) {
	rtpe_callhash = rtpe_calls_ht_new();
	if (!t_hash_table_is_set(rtpe_callhash))
		return -1;

	for (int i = 0; i < NUM_CALL_ITERATORS; i++)
		mutex_init(&rtpe_call_iterators[i].lock);

	if (mqtt_publish_scope() != MPS_NONE)
		mqtt_timer_start(&global_mqtt_timer, NULL, NULL);

	return 0;
}

static void __call_iterator_remove(call_t *c) {
	for (unsigned int i = 0; i < NUM_CALL_ITERATORS; i++) {
		call_t *prev_call, *next_call;
		while (1) {
			mutex_lock(&rtpe_call_iterators[i].lock);
			// lock this entry
			mutex_lock(&c->iterator[i].next_lock);
			mutex_lock(&c->iterator[i].prev_lock);
			// try lock adjacent entries
			prev_call = c->iterator[i].link.prev ? c->iterator[i].link.prev->data : NULL;
			next_call = c->iterator[i].link.next ? c->iterator[i].link.next->data : NULL;
			if (prev_call) {
				if (mutex_trylock(&prev_call->iterator[i].next_lock)) {
					mutex_unlock(&c->iterator[i].next_lock);
					mutex_unlock(&c->iterator[i].prev_lock);
					mutex_unlock(&rtpe_call_iterators[i].lock);
					continue; // try again
				}
			}
			if (next_call) {
				if (mutex_trylock(&next_call->iterator[i].prev_lock)) {
					if (prev_call)
						mutex_unlock(&prev_call->iterator[i].next_lock);
					mutex_unlock(&c->iterator[i].next_lock);
					mutex_unlock(&c->iterator[i].prev_lock);
					mutex_unlock(&rtpe_call_iterators[i].lock);
					continue; // try again
				}
			}
			break; // we can remove now
		}
		obj_release(c->iterator[i].link.data);
		rtpe_call_iterators[i].first = t_list_remove_link(rtpe_call_iterators[i].first,
				&c->iterator[i].link);
		ZERO(c->iterator[i].link);
		if (prev_call)
			mutex_unlock(&prev_call->iterator[i].next_lock);
		if (next_call)
			mutex_unlock(&next_call->iterator[i].prev_lock);
		mutex_unlock(&c->iterator[i].next_lock);
		mutex_unlock(&c->iterator[i].prev_lock);
		mutex_unlock(&rtpe_call_iterators[i].lock);
	}

}
void call_free(void) {
	mqtt_timer_stop(&global_mqtt_timer);
	__auto_type iter = t_hash_table_iter(rtpe_callhash);
	call_t *c;
	while (t_hash_table_iter_next(&iter, NULL, &c)) {
		__call_iterator_remove(c);
		__call_cleanup(c);
		obj_release(c);
	}
	t_hash_table_destroy(rtpe_callhash);
}



static struct rtp_extension *call_media_ext_lookup_array(struct call_media *m, unsigned int id) {
	if (id == 0 || id > 14)
		return NULL;
	return m->extmap_a[id - 1];
}
static struct rtp_extension *call_media_ext_lookup_ht(struct call_media *m, unsigned int id) {
	return t_hash_table_lookup(m->extmap_ht, GUINT_TO_POINTER(id));
}


static const struct extmap_ops extmap_ops_short = {
	.lookup = call_media_ext_lookup_array,
	.length = extmap_length_short,
	.header = extmap_header_short,
	.print = extmap_print_short,
};
const struct extmap_ops extmap_ops_long = {
	.lookup = call_media_ext_lookup_ht,
	.length = extmap_length_long,
	.header = extmap_header_long,
	.print = extmap_print_long,
};


struct call_media *call_media_new(call_t *call) {
	struct call_media *med;
	med = iuid_alloc(&call->medias);
	med->call = call;
	codec_store_init(&med->codecs, med);
	codec_store_init(&med->offered_codecs, med);
	med->media_subscribers_ht = subscription_ht_new();
	med->media_subscriptions_ht = subscription_ht_new();
	mutex_init(&med->dtmf_lock);
	med->sdp_attr_print = sdp_insert_media_attributes;
	RESET_BANDWIDTH(med->sdp_media_bandwidth, -1);
	ssrc_hash_call_init(&med->ssrc_hash_in);
	ssrc_hash_call_init(&med->ssrc_hash_out);
	med->extmap_ht = extmap_ht_new();
	med->extmap_ops = &extmap_ops_short;
	return med;
}

__attribute__((nonnull(1, 2)))
static struct call_media *call_get_media(struct call_monologue *ml, const str *type, enum media_type type_id,
		const str *media_id, bool trickle_ice, unsigned int want_index, str_ht tracker)
{
	struct call_media *med;
	call_t *call;

	if (media_id && media_id->len
			&& (!t_hash_table_is_set(tracker) || !t_hash_table_lookup(tracker, media_id))) {
		if (t_hash_table_is_set(tracker))
			t_hash_table_insert(tracker, (str *) media_id, (str *) media_id);
		// in this case, the media sections can be out of order and the media ID
		// string is used to determine which media section to operate on.
		med = t_hash_table_lookup(ml->media_ids, media_id);
		if (med) {
			if (med->type_id == type_id)
				return med;
			ilogs(ice, LOG_WARN, "Ignoring media ID '" STR_FORMAT "' as media type doesn't match. "
					"Was media ID changed?", STR_FMT(media_id));
		}
		if (trickle_ice)
			ilogs(ice, LOG_ERR, "Received trickle ICE SDP fragment with unknown media ID '"
					STR_FORMAT "'",
					STR_FMT(media_id));
	}

	assert(want_index > 0);
	unsigned int arr_index = want_index - 1;

	// check if we have an existing media struct. resize array if needed
	if (arr_index >= rtpe_config.max_medias)
		return NULL;

	if (arr_index >= ml->medias->len)
		t_ptr_array_set_size(ml->medias, want_index);

	if (ml->medias->pdata[arr_index]) {
		dbg_int("found existing call_media for stream #%u", want_index);
		return ml->medias->pdata[arr_index];
	}

	dbg_int("allocating new call_media for stream #%u", want_index);
	call = ml->call;
	med = call_media_new(call);
	med->monologue = ml;
	med->index = want_index;
	memory_arena_str_cpy_free(&med->type, type);
	med->type_id = type_id;

	ml->medias->pdata[arr_index] = med;

	return med;
}

__attribute__((nonnull(1, 2, 3)))
static struct call_media *__get_media(struct call_monologue *ml, const struct stream_params *sp,
		const sdp_ng_flags *flags, unsigned int index, str_ht tracker)
{
	if (index == 0)
		index = sp->index;
	return call_get_media(ml, &sp->type, sp->type_id, &sp->media_id, !!flags->trickle_ice, index, tracker);
}



static int __media_want_interfaces(struct call_media *media) {
	unsigned int want_interfaces = media->logical_intf->list.length;
	if (rtpe_config.save_interface_ports || !MEDIA_ISSET(media, ICE))
		want_interfaces = 1;
	return want_interfaces;
}

static bool __endpoint_map_truncate(struct endpoint_map *em, unsigned int num_intfs, unsigned int num_ports) {
	if (num_ports > em->num_ports)
		return false;

	while (em->intf_sfds.length > num_intfs) {
		struct sfd_intf_list *il = t_queue_pop_tail(&em->intf_sfds);
		free_release_sfd_intf_list(il);
	}

	if (em->num_ports == num_ports)
		return true;

	for (__auto_type l = em->intf_sfds.head; l; l = l->next) {
		__auto_type il = l->data;
		while (il->list.length > num_ports) {
			__auto_type p = t_queue_pop_tail(&il->list);
			stream_fd_dec(p);
		}
	}

	return true;
}

// XXX turn this into a hash lookup
static struct endpoint_map *__hunt_endpoint_map(struct call_media *media, unsigned int num_ports,
		const struct endpoint *ep, const sdp_ng_flags *flags, bool always_reuse,
		unsigned int want_interfaces, bool port_latching)
{
	if (port_latching) {
		struct endpoint_map *em = media->endpoint_map;
		if (em && em->num_ports >= num_ports && em->intf_sfds.length == want_interfaces)
			return em;
	}

	IQUEUE_FOREACH_REV(&media->endpoint_maps, em) {
		if (em->logical_intf != media->logical_intf)
			continue;

		if ((em->wildcard || always_reuse) && em->num_ports >= num_ports
				&& em->intf_sfds.length >= want_interfaces)
		{
			dbg_int("found a wildcard endpoint map%s", ep ? " and filling it in" : "");
			if (ep) {
				em->endpoint = *ep;
				em->wildcard = 0;
			}
			return em;
		}
		if (!ep) /* creating wildcard map */
			break;

		if (is_addr_unspecified(&ep->address) || is_addr_unspecified(&em->endpoint.address)) {
			/* handle zero endpoint address: only compare ports */
			if (ep->port != em->endpoint.port)
				continue;
		}
		else if (memcmp(&em->endpoint, ep, sizeof(*ep)))
			continue;

		if (em->num_ports >= num_ports && em->intf_sfds.length >= want_interfaces) {
			if (is_addr_unspecified(&em->endpoint.address))
				em->endpoint.address = ep->address;
			return em;
		}
	}

	return NULL;
}

/* "local-port" and "from-local-port": the port requested for this media section, for
 * endpoint maps that don't have their ports open yet */
static void __endpoint_map_want_port(struct endpoint_map *em, const GArray *ports, unsigned int idx) {
	if (!em || !ports || idx >= ports->len)
		return;
	for (auto_iter(l, em->intf_sfds.head); l; l = l->next) {
		if (l->data->list.length)
			return;
	}
	em->wanted_port = g_array_index(ports, unsigned int, idx);
}

static struct endpoint_map *__get_endpoint_map(struct call_media *media, unsigned int num_ports,
		const struct endpoint *ep, const sdp_ng_flags *flags, bool always_reuse)
{
	unsigned int want_interfaces = __media_want_interfaces(media);

	if (num_ports > 16)
		return NULL;

	bool port_latching = false;
	if (flags && flags->port_latching)
		port_latching = true;
	else if (MEDIA_ISSET(media, ICE) && (!flags || !flags->no_port_latching))
		port_latching = true;
	else if (!MEDIA_ISSET(media, RECV) && (!flags || !flags->no_port_latching))
		port_latching = true;

	struct endpoint_map *em = __hunt_endpoint_map(media, num_ports, ep, flags, always_reuse,
			want_interfaces, port_latching);

	if (em) {
		if (__endpoint_map_truncate(em, want_interfaces, num_ports)) {
			media->endpoint_map = em;
			__endpoint_map_want_port(em, flags ? flags->local_ports : NULL, media->index - 1);
			return em;
		}
	}

	dbg_int("allocating new %sendpoint map", ep ? "" : "wildcard ");
	em = iuid_alloc(&media->call->endpoint_maps);
	if (ep)
		em->endpoint = *ep;
	else
		em->wildcard = 1;
	em->logical_intf = media->logical_intf;
	t_queue_init(&em->intf_sfds);
	i_queue_push_tail(&media->endpoint_maps, em);
	em->num_ports = num_ports;
	media->endpoint_map = em;

	// populate intf_sfds list
	const struct logical_intf *log = media->logical_intf;
	const local_intf_list *intf = log->list.head;
	for (unsigned int i = 0; i < want_interfaces && intf; i++, intf = intf->next) {
		struct sfd_intf_list *em_il = g_new0(__typeof(*em_il), 1);
		em_il->local_intf = intf->data;
		t_queue_push_tail(&em->intf_sfds, em_il);
	}

	__endpoint_map_want_port(em, flags ? flags->local_ports : NULL, media->index - 1);

	return em;
}

static void __assign_stream_fds(struct call_media *media, sfd_intf_list_q *intf_sfds) {
	int reset_ice = 0;

	IQUEUE_FOREACH(&media->streams, ps) {
		// use opaque pointer to detect changes
		void *old_selected_sfd = ps->selected_sfd;

		t_queue_clear_full(&ps->sfds, stream_fd_dec);
		bool sfd_found = false;
		stream_fd *intf_sfd = NULL;

		for (__auto_type l = intf_sfds->head; l; l = l->next) {
			struct sfd_intf_list *il = l->data;

			stream_fd *sfd = t_queue_peek_nth(&il->list, ps->component - 1);
			if (!sfd)
				sfd = ps->selected_sfd;
			if (!sfd) {
				// create a dummy sfd. needed to hold RTCP crypto context when
				// RTCP-mux is in use
				struct socket_port_link spl = {0};
				dummy_socket(&spl.socket, &il->local_intf->spec->local_address.addr);
				sfd = stream_fd_new(&spl, media->call, il->local_intf);
			}

			sfd->stream = ps;
			stream_fd_inc(sfd);
			t_queue_push_tail(&ps->sfds, sfd);

			if (ps->selected_sfd == sfd)
				sfd_found = true;
			if (ps->selected_sfd && sfd->local_intf == ps->selected_sfd->local_intf)
				intf_sfd = sfd;
		}

		if (!ps->selected_sfd || !sfd_found) {
			if (intf_sfd)
				ps->selected_sfd = intf_sfd;
			else
				ps->selected_sfd = t_queue_peek_nth(&ps->sfds, 0);
		}

		if (old_selected_sfd && ps->selected_sfd && old_selected_sfd != ps->selected_sfd)
			reset_ice = 1;
	}

	if (reset_ice && media->ice_agent)
		ice_restart(media->ice_agent);
}

static bool __wildcard_endpoint_map(struct call_media *media, unsigned int num_ports) {
	struct endpoint_map *em;

	em = __get_endpoint_map(media, num_ports, NULL, NULL, false);
	if (!em)
		return false;

	return true;
}

static void __rtp_stats_free(struct rtp_stats *p) {
	bufferpool_unref(p);
}

TYPED_GHASHTABLE_IMPL(rtp_stats_ht, g_direct_hash, g_direct_equal, NULL, __rtp_stats_free)

struct packet_stream *__packet_stream_new(call_t *call) {
	struct packet_stream *stream;

	stream = iuid_alloc(&call->streams);
	mutex_init(&stream->lock);
	stream->call = call;
	atomic64_set_na(&stream->last_packet_us, rtpe_now);
	stream->rtp_stats = rtp_stats_ht_new();
	recording_init_stream(stream);
	stream->send_timer = send_timer_new(stream);
	stream->stats_in = bufferpool_alloc0(shm_bufferpool, sizeof(*stream->stats_in));
	stream->stats_out = bufferpool_alloc0(shm_bufferpool, sizeof(*stream->stats_out));

	if (rtpe_config.jb_length && !CALL_ISSET(call, DISABLE_JB))
		stream->jb = jitter_buffer_new(call);

	return stream;
}

static int __num_media_streams(struct call_media *media, unsigned int num_ports) {
	struct packet_stream *stream;
	call_t *call = media->call;
	int ret = 0;

	// we need at least two, one for RTP and one for RTCP as they hold the crypto context
	if (num_ports < 2)
		num_ports = 2;

	dbg_int("allocating %i new packet_streams", num_ports - media->streams.length);
	while (media->streams.length < num_ports) {
		stream = __packet_stream_new(call);
		stream->media = media;
		i_queue_push_tail(&media->streams, stream);
		stream->component = media->streams.length;
		ret++;
	}

	i_queue_truncate(&media->streams, num_ports);

	return ret;
}

__attribute__((nonnull(1, 2, 4)))
static void __fill_stream(struct packet_stream *ps, const struct endpoint *epp, unsigned int port_off,
		const struct stream_params *sp, const sdp_ng_flags *flags)
{
	struct endpoint ep;
	struct call_media *media = ps->media;

	atomic64_set_na(&ps->last_packet_us, rtpe_now);

	ep = *epp;
	ep.port += port_off;

	/* if the endpoint hasn't changed, we do nothing */
	if (PS_ISSET(ps, FILLED) && !memcmp(&ps->advertised_endpoint, &ep, sizeof(ep)))
		return;

	ps->advertised_endpoint = ep;
	ps->learned_endpoint = ep;

	/* ignore endpoint changes if we're ICE-enabled and ICE data hasn't changed */
	if (PS_ISSET(ps, FILLED) && MEDIA_ISSET(media, ICE) && media->ice_agent
			&& !ice_ufrag_cmp(media->ice_agent, &sp->ice_ufrag))
		return;

	if (endpoint_is_denied(&ep)) {
		ilog(LOG_DEBUG | LOG_FLAG_LIMIT, "Ignoring explicitly denied endpoint %s",
				endpoint_print_buf(&ep));
		return;
	}

	if (!MEDIA_ISSET(media, ICE)) {
		if (PS_ISSET(ps, FILLED) && ps->selected_sfd
				&& ep.address.family != ps->selected_sfd->socket.family)
		{
			if (ep.address.family && !is_trickle_ice_address(&ep))
			{
				const char *socket_family = ps->selected_sfd->socket.family
								? ps->selected_sfd->socket.family->name : "none";

				ilog(LOG_WARN, "Ignoring updated remote endpoint %s%s%s as the local "
						"socket is %s", FMT_M(endpoint_print_buf(&ep)),
						socket_family);
			}
			return;
		}

		ps->endpoint = ep;

		if (PS_ISSET(ps, FILLED) && !MEDIA_ISSET(media, DTLS)) {
			/* we reset crypto params whenever the endpoint changes */
			call_stream_crypto_reset(ps);
			dtls_shutdown(ps);
		}
	}
	else {
		// ICE
		if (!PS_ISSET(ps, FILLED))
			ps->endpoint = ep;
	}

	/* endpont-learning setup */
	if (flags)
		ps->el_flags = flags->el_option;

	if (ps->selected_sfd)
		ilog(LOG_DEBUG, "set FILLED flag for stream, local %s remote %s%s%s",
				endpoint_print_buf(&ps->selected_sfd->socket.local),
				FMT_M(endpoint_print_buf(&ps->endpoint)));
	else
		ilog(LOG_DEBUG, "set FILLED flag for stream, remote %s%s%s",
				FMT_M(endpoint_print_buf(&ps->endpoint)));
	PS_SET(ps, FILLED);

	if (flags && flags->pierce_nat)
		PS_SET(ps, PIERCE_NAT);
	if (flags && flags->nat_wait)
		PS_SET(ps, NAT_WAIT);
}


static void call_media_reset_crypto_roc(struct call_media *media) {
	ilog(LOG_DEBUG, "Resetting SRTP sequencing/ROC");

	mutex_lock(&media->ssrc_hash_in.lock);
	for (GList *l = media->ssrc_hash_in.nq.head; l; l = l->next) {
		struct ssrc_entry_call *se = l->data;
		atomic_set_na(&se->stats->ext_seq, 0);
	}
	mutex_unlock(&media->ssrc_hash_in.lock);

	mutex_lock(&media->ssrc_hash_out.lock);
	for (GList *l = media->ssrc_hash_out.nq.head; l; l = l->next) {
		struct ssrc_entry_call *se = l->data;
		atomic_set_na(&se->stats->ext_seq, 0);
	}
	mutex_unlock(&media->ssrc_hash_out.lock);
}


static void call_stream_crypto_reset(struct packet_stream *ps) {
	ilog(LOG_DEBUG, "Resetting crypto context");

	if (!PS_ISSET(ps, RTP))
		return;

	crypto_reset(&ps->crypto);
	for (auto_iter(l, ps->sfds.head); l; l = l->next)
		crypto_reset(&l->data->crypto);
	call_media_reset_crypto_roc(ps->media);
}


/* called with call locked in R or W, but ps not locked */
enum call_stream_state call_stream_state_machine(struct packet_stream *ps) {
	struct call_media *media = ps->media;

	if (!ps->selected_sfd || !ps->sfds.length)
		return CSS_SHUTDOWN;

	if (MEDIA_ISSET(media, PASSTHRU))
		return CSS_RUNNING;

	enum call_stream_state ret = CSS_RUNNING;

	if (MEDIA_ISSET(media, ICE) && !ice_has_finished(media)) {
		if (!MEDIA_ISSET(media, DTLS))
			return CSS_ICE; /* handled by ICE timer */
		if (!ice_is_usable(media))
			return CSS_ICE; /* handled by ICE timer */
		// special case: ICE was able to communicate and DTLS is in use.
		// we can now start DTLS if necessary.
		ret = CSS_ICE;
	}

	if (MEDIA_ISSET(media, DTLS)) {
		mutex_lock(&ps->lock);
		struct dtls_connection *d = dtls_ptr(ps->selected_sfd);
		if (d && d->init && !d->connected) {
			int dret = dtls(ps->selected_sfd, NULL, NULL);
			mutex_unlock(&ps->lock);
			if (dret == 1)
				call_media_unkernelize(media, "DTLS connected");
			return CSS_DTLS;
		}
		mutex_unlock(&ps->lock);
	}

	if (PS_ISSET(ps, PIERCE_NAT) && PS_ISSET(ps, FILLED) && !ps->selected_sfd->confirmed) {
		for (__auto_type l = ps->sfds.head; l; l = l->next) {
			static const str fake_rtp = STR_CONST("\x80\x7f\xff\xff\x00\x00\x00\x00"
					"\x00\x00\x00\x00");
			stream_fd *sfd = l->data;
			if (sfd->socket.fd == -1 || ps->endpoint.address.family == NULL)
				continue;
			socket_sendto(&sfd->socket, fake_rtp.s, fake_rtp.len, &ps->endpoint);
			atomic64_inc_na(&ps->stats_out->packets);
			atomic64_add_na(&ps->stats_out->bytes, fake_rtp.len);
		}
		ret = CSS_PIERCE_NAT;
	}

	return ret;
}

void call_media_state_machine(struct call_media *m) {
	IQUEUE_FOREACH(&m->streams, ps)
		call_stream_state_machine(ps);
}

void __init_stream(struct packet_stream *ps) {
	struct call_media *media = ps->media;
	call_t *call = ps->call;
	int dtls_active = -1;
	g_autofree char *paramsbuf = NULL;
	struct dtls_connection *dtls_conn = NULL;

	if (MEDIA_ISSET(media, DTLS)) {
		dtls_conn = dtls_ptr(ps->selected_sfd);
		dtls_active = dtls_is_active(dtls_conn);
	}
	else
		dtls_shutdown(ps);

	bool non_primary_bundle = ps->media->bundle && ps->media->bundle != ps->media;

	if (MEDIA_ISSET(media, SDES) && dtls_active == -1 && !non_primary_bundle) {
		for (__auto_type l = ps->sfds.head; l; l = l->next) {
			stream_fd *sfd = l->data;
			struct crypto_params_sdes *cps = media->sdes_in.head
				? media->sdes_in.head->data : NULL;
			crypto_init(&sfd->crypto, cps ? &cps->params : NULL);
			ilogs(crypto, LOG_DEBUG, "[%s] Initialized incoming SRTP with SDES crypto params: %s%s%s",
					endpoint_print_buf(&sfd->socket.local),
					FMT_M(crypto_params_sdes_dump(cps, &paramsbuf)));
		}
		struct crypto_params_sdes *cps = media->sdes_out.head
			? media->sdes_out.head->data : NULL;
		crypto_init(&ps->crypto, cps ? &cps->params : NULL);
		ilogs(crypto, LOG_DEBUG, "[%i] Initialized outgoing SRTP with SDES crypto params: %s%s%s",
				ps->component,
				FMT_M(crypto_params_sdes_dump(cps, &paramsbuf)));
	}

	if (MEDIA_ISSET(media, DTLS) && !PS_ISSET(ps, FALLBACK_RTCP)) {
		// we try to retain our role if possible, but must handle a role switch
		if (dtls_active == -1)
			dtls_active = !MEDIA_ISSET(media, SETUP_PASSIVE);
		else if (dtls_active == 0 && !MEDIA_ISSET(media, SETUP_PASSIVE))
			dtls_active = true;
		else if (dtls_active == 1 && !MEDIA_ISSET(media, SETUP_ACTIVE))
			dtls_active = false;

		bool restarted = false;
		restarted |= dtls_connection_init(&ps->ice_dtls, ps, dtls_active, call->dtls_cert);
		for (__auto_type l = ps->sfds.head; l; l = l->next) {
			stream_fd *sfd = l->data;
			restarted |= dtls_connection_init(&sfd->dtls, ps, dtls_active, call->dtls_cert);
		}

		if (restarted) {
			PS_CLEAR(ps, FINGERPRINT_VERIFIED);
			call_media_reset_crypto_roc(media);
		}
		else {
			if (!PS_ISSET(ps, FINGERPRINT_VERIFIED) && media->fingerprint.hash_func
					&& media->fingerprint.digest_len && ps->dtls_cert)
			{
				if (dtls_verify_cert(ps)) {
					call_stream_crypto_reset(ps);
					dtls_shutdown(ps);
				}
			}
		}
	}
}

static void rtp_stats_add_pt(rtp_stats_ht dst, const struct rtp_payload_type *pt) {
	struct rtp_stats *rs = t_hash_table_lookup(dst, GINT_TO_POINTER(pt->payload_type));
	if (rs)
		return;

	rs = bufferpool_alloc0(shm_bufferpool, sizeof(*rs));
	rs->payload_type = pt->payload_type;
	rs->clock_rate = pt->clock_rate;
	t_hash_table_insert(dst, GINT_TO_POINTER(rs->payload_type), rs);
}

void __rtp_stats_update(rtp_stats_ht dst, struct codec_store *cs) {
	rtp_payload_type *pt;
	codecs_ht src = cs->codecs;

	/* "src" is a call_media->codecs table, while "dst" is a
	 * packet_stream->rtp_stats table */

	__auto_type iter = t_hash_table_iter(src);

	while (t_hash_table_iter_next(&iter, NULL, &pt))
		rtp_stats_add_pt(dst, pt);

	/* we leave previously added but now removed payload types in place */
}

void free_sink_handler(struct sink_handler *sh) {
	g_free(sh);
}

/**
 * A transfer of flags from the subscription to the sink handlers (sink_handler) is done
 * using the __streams_set_sinks() through __add_sink_handler().
 */
void __add_sink_handler(sink_handler_q *q, struct packet_stream *sink, const struct sink_attrs *attrs) {
	struct sink_handler *sh = g_new0(__typeof(*sh), 1);
	sh->sink = sink;
	sh->bundle_sink = sink;
	if (attrs)
		sh->attrs = *attrs;
	t_queue_push_tail(q, sh);
}

// called once before calling __streams_set_sinks once for each sink
static void __reset_streams(struct call_media *media) {
	IQUEUE_FOREACH(&media->streams, ps) {
		t_queue_clear_full(&ps->rtp_sinks, free_sink_handler);
		t_queue_clear_full(&ps->rtcp_sinks, free_sink_handler);
		t_queue_clear_full(&ps->rtp_mirrors, free_sink_handler);
	}
}

// sets stream flags, sets endpoint addresses if available,
// initialises SRTP, starts off the state machine
__attribute__((nonnull(1)))
static bool __init_streams(struct call_media *A, const struct stream_params *sp,
		const sdp_ng_flags *flags)
{
	unsigned int port_off = 0;

	dbg_int("Stream set flags media %u", A->index);

	IQUEUE_FOREACH(&A->streams, a) {
		/* RTP */
		PS_SET(a, RTP); /* XXX technically not correct, could be udptl too */

		__rtp_stats_update(a->rtp_stats, &A->codecs);

		if (sp) {
			__fill_stream(a, &sp->rtp_endpoint, port_off, sp, flags);
			bf_copy_same(&a->ps_flags, &sp->sp_flags,
					SHARED_FLAG_STRICT_SOURCE | SHARED_FLAG_MEDIA_HANDOVER);
			if (PS_ARESET2(a, STRICT_SOURCE, MEDIA_HANDOVER))
				ilog(LOG_WARN, "Both strict-source and media-handover are set, "
						"which are mutually exclusive");
		}

		/* RTCP */
		if (!MEDIA_ISSET(A, RTCP_MUX))
			PS_CLEAR(a, RTCP);
		else {
			PS_SET(a, RTCP);
			PS_CLEAR(a, IMPLICIT_RTCP);
		}

		__auto_type ax = a;

		/* if muxing, this is the fallback RTCP port. it also contains the RTCP
		 * crypto context */
		a = IQUEUE_NEXT(&A->streams, a);
		assert(a != NULL);

		PS_CLEAR(a, RTP);
		PS_SET(a, RTCP);
		a->rtcp_sibling = NULL;
		bf_copy(&a->ps_flags, PS_FLAG_FALLBACK_RTCP, &ax->ps_flags, PS_FLAG_RTCP);

		ax->rtcp_sibling = a;

		if (sp) {
			if (!SP_ISSET(sp, IMPLICIT_RTCP)) {
				__fill_stream(a, &sp->rtcp_endpoint, port_off, sp, flags);
				PS_CLEAR(a, IMPLICIT_RTCP);
			}
			else {
				__fill_stream(a, &sp->rtp_endpoint, port_off + 1, sp, flags);
				PS_SET(a, IMPLICIT_RTCP);
			}
			bf_copy_same(&a->ps_flags, &sp->sp_flags,
					SHARED_FLAG_STRICT_SOURCE | SHARED_FLAG_MEDIA_HANDOVER);
			if (PS_ARESET2(a, STRICT_SOURCE, MEDIA_HANDOVER))
				ilog(LOG_WARN, "Both strict-source and media-handover are set, "
						"which are mutually exclusive");
		}

		PS_CLEAR(a, ZERO_ADDR);

		recording_setup_stream(ax); // RTP
		recording_setup_stream(a); // RTCP

		port_off += 2;
	}

	return true;
}

/** Called once on media A for each sink media B.
 * Sets up sink pointers.
 * flags can be NULL
 */
__attribute__((nonnull(1, 2, 4)))
static bool __streams_set_sinks(struct call_media *A, struct call_media *B,
		const sdp_ng_flags *flags, const struct sink_attrs *attrs)
{
	__auto_type a_rtp = A->streams.head;
	__auto_type b_rtp = B->streams.head;

	dbg_int("Sink init media %u -> %u", A->index, B->index);

	while (a_rtp) {
		if (!b_rtp)
			break; // nothing left to do

		/* RTP */
		// reflect media - pretend reflection also for blackhole, as otherwise
		// we get SSRC flip-flops on the opposite side
		// XXX still necessary for blackhole?
		if (attrs->egress && b_rtp)
			__add_sink_handler(&a_rtp->rtp_mirrors, b_rtp, attrs);
		else if (MEDIA_ISSET(A, ECHO) || MEDIA_ISSET(A, BLACKHOLE))
			__add_sink_handler(&a_rtp->rtp_sinks, a_rtp, attrs);
		else if (b_rtp && MEDIA_ISSET(B, SEND))
			__add_sink_handler(&a_rtp->rtp_sinks, b_rtp, attrs);

		if (b_rtp)
			PS_CLEAR(b_rtp, ZERO_ADDR);

		if (is_addr_unspecified(&a_rtp->advertised_endpoint.address)
				&& !(is_trickle_ice_address(&a_rtp->advertised_endpoint)
					&& MEDIA_ISSET(A, TRICKLE_ICE))
				&& !(flags && flags->replace_zero_address))
		{
			if (b_rtp)
				PS_SET(b_rtp, ZERO_ADDR);
		}

		/* RTCP */
		__auto_type b_rtcp = IQUEUE_NEXT(&B->streams, b_rtp);
		assert(b_rtcp != NULL);

		/* if muxing, this is the fallback RTCP port. it also contains the RTCP
		 * crypto context */
		__auto_type a_rtcp = IQUEUE_NEXT(&A->streams, a_rtp);
		assert(a_rtcp != NULL);

		if (attrs->egress)
			goto no_rtcp;

		if (MEDIA_ISSET(A, ECHO) || MEDIA_ISSET(A, BLACKHOLE)) {
			if (MEDIA_ISSET(A, RTCP_MUX)) {
				__add_sink_handler(&a_rtp->rtcp_sinks, a_rtp, attrs);
				__add_sink_handler(&a_rtcp->rtcp_sinks, a_rtp, attrs);
			}
			else {
				__add_sink_handler(&a_rtp->rtcp_sinks, a_rtcp, attrs);
				__add_sink_handler(&a_rtcp->rtcp_sinks, a_rtcp, attrs);
			}
		}
		else if (MEDIA_ISSET(B, RTCP_MUX)) {
			__add_sink_handler(&a_rtp->rtcp_sinks, b_rtp, attrs);
			__add_sink_handler(&a_rtcp->rtcp_sinks, b_rtp, attrs);
		}
		else if (b_rtcp) {
			__add_sink_handler(&a_rtp->rtcp_sinks, b_rtcp, attrs);
			__add_sink_handler(&a_rtcp->rtcp_sinks, b_rtcp, attrs);
		}

no_rtcp:
		a_rtp = IQUEUE_NEXT(&A->streams, a_rtcp);
		b_rtp = IQUEUE_NEXT(&B->streams, b_rtcp);
	}

	return true;
}


// processing of ICE options from a received SDP
__attribute__((nonnull(1, 2, 3)))
static void ice_accept(const sdp_ng_flags *flags, struct call_media *sender, const struct stream_params *sp)
{
	if (MEDIA_ISSET(sender, PASSTHRU)) {
		bf_copy_same(&sender->media_flags, &sp->sp_flags,
				SHARED_FLAG_ICE |
				SHARED_FLAG_ICE2 |
				SHARED_FLAG_TRICKLE_ICE |
				SHARED_FLAG_ICE_LITE_PEER |
				SHARED_FLAG_END_OF_CANDIDATES);

		return;
	}

	if (!sp->rtp_endpoint.port)
		return;

	if (!op_is_offer(flags->opmode) && flags->opmode != OP_PUBLISH) {
		// answer SDP
		if (!SP_ISSET(sp, ICE))
			MEDIA_CLEAR(sender, ICE);
		// a zero address in an answer is sendonly unless the answer trickles ICE
		bf_copy_same(&sender->media_flags, &sp->sp_flags,
				SHARED_FLAG_TRICKLE_ICE |
				SHARED_FLAG_END_OF_CANDIDATES);

		return;
	}

	// received offer SDP
	bf_copy_same(&sender->media_flags, &sp->sp_flags,
			SHARED_FLAG_ICE |
			SHARED_FLAG_ICE2 |
			SHARED_FLAG_TRICKLE_ICE |
			SHARED_FLAG_ICE_LITE_PEER |
			SHARED_FLAG_END_OF_CANDIDATES);

	if (flags->ice_reject)
		MEDIA_CLEAR(sender, ICE);

	if (!MEDIA_ISSET(sender, ICE))
		return;

	if (flags->ice_lite_option == ICE_LITE_OFF || flags->ice_lite_option == ICE_LITE_FWD)
		MEDIA_CLEAR(sender, ICE_LITE_SELF);
	else if (flags->ice_lite_option == ICE_LITE_BKW || flags->ice_lite_option == ICE_LITE_BOTH)
		MEDIA_SET(sender, ICE_LITE_SELF);

	// determine ICE roles
	// ICE_CONTROLLING is from our POV, the other ICE flags are from peer's POV
	if (MEDIA_ISSET(sender, ICE_LITE_PEER) && !MEDIA_ISSET(sender, ICE_LITE_SELF))
		MEDIA_SET(sender, ICE_CONTROLLING);
	else if (!MEDIA_ISSET(sender, INITIALIZED) || ice_is_restart(sender->ice_agent, sp)) {
		if (MEDIA_ISSET(sender, ICE_LITE_SELF))
			MEDIA_CLEAR(sender, ICE_CONTROLLING);
		else if (flags->opmode == OP_OFFER || flags->opmode == OP_PUBLISH)
			MEDIA_CLEAR(sender, ICE_CONTROLLING);
		else
			MEDIA_SET(sender, ICE_CONTROLLING);
	}
}


// ICE processing for an outgoing SDP
__attribute__((nonnull(1, 2)))
static void ice_set_options(const sdp_ng_flags *flags, struct call_media *receiver, bool deflt)
{
	if (MEDIA_ISSET(receiver, PASSTHRU))
		return;

	if (!op_is_offer(flags->opmode))
		return;

	if (flags->ice_option == ICE_REMOVE)
		MEDIA_CLEAR(receiver, ICE);
	else if (flags->ice_option != ICE_DEFAULT)
		MEDIA_SET(receiver, ICE);
	else if (!MEDIA_ISSET(receiver, INITIALIZED) && deflt)
		MEDIA_SET(receiver, ICE);

	if (!MEDIA_ISSET(receiver, ICE))
		return;

	if (flags->ice_lite_option == ICE_LITE_OFF || flags->ice_lite_option == ICE_LITE_BKW)
		MEDIA_CLEAR(receiver, ICE_LITE_SELF);
	else if (flags->ice_lite_option == ICE_LITE_FWD || flags->ice_lite_option == ICE_LITE_BOTH)
		MEDIA_SET(receiver, ICE_LITE_SELF);

	if (flags->trickle_ice)
		MEDIA_SET(receiver, TRICKLE_ICE);
	if (flags->ice2)
		MEDIA_SET(receiver, ICE2);

	// determine ICE roles
	// ICE_CONTROLLING is from our POV, the other ICE flags are from peer's POV
	if (MEDIA_ISSET(receiver, ICE_LITE_PEER) && !MEDIA_ISSET(receiver, ICE_LITE_SELF))
		MEDIA_SET(receiver, ICE_CONTROLLING);
	else if (!MEDIA_ISSET(receiver, INITIALIZED)) {
		if (MEDIA_ISSET(receiver, ICE_LITE_SELF))
			MEDIA_CLEAR(receiver, ICE_CONTROLLING);
		else if (flags->opmode == OP_OFFER || flags->opmode == OP_SUBSCRIBE_REQ)
			MEDIA_SET(receiver, ICE_CONTROLLING);
		else
			MEDIA_CLEAR(receiver, ICE_CONTROLLING);
	}
}


__attribute__((nonnull(1, 2, 3)))
static void ice_passthrough(struct call_media *sender, struct call_media *receiver, const sdp_ng_flags *flags)
{
	if (flags->passthrough_on) {
		ilog(LOG_DEBUG, "Enabling passthrough mode");
		MEDIA_SET(sender, PASSTHRU);
		MEDIA_SET(receiver, PASSTHRU);
	}
	else if (flags->passthrough_off) {
		ilog(LOG_DEBUG, "Disabling passthrough mode");
		MEDIA_CLEAR(sender, PASSTHRU);
		MEDIA_CLEAR(receiver, PASSTHRU);
	}

	if (flags->ice_option != ICE_FORCE && flags->ice_option != ICE_DEFAULT) {
		/* special case: if doing ICE on both sides and ice_force is not set, we cannot
		 * be sure that media will pass through us, so we have to disable certain features */
		if (MEDIA_ISSET(receiver, ICE) && MEDIA_ISSET(sender, ICE)) {
			ilog(LOG_DEBUG, "Enabling passthrough mode");
			MEDIA_SET(receiver, PASSTHRU);
			MEDIA_SET(sender, PASSTHRU);
			return;
		}
		// if this is an answer, may see our ICE offer being rejected. if the original offer
		// wasn't forcing ICE, then we're only acting as a passthrough and so we must disable
		// ICE on the remote side as well. we can use the presence of an ICE agent as a test
		// to see whether ICE was originally forced or not.
		if (!op_is_offer(flags->opmode) && !MEDIA_ISSET(sender, ICE) && !receiver->ice_agent) {
			MEDIA_CLEAR(receiver, ICE);
			return;
		}
	}
}


static void __sdes_flags(struct crypto_params_sdes *cps, const sdp_ng_flags *flags) {
	if (!cps)
		return;

	if (flags->sdes_unencrypted_srtp && flags->opmode == OP_OFFER)
		cps->params.session_params.unencrypted_srtp = 1;
	else if (flags->sdes_encrypted_srtp)
		cps->params.session_params.unencrypted_srtp = 0;
	if (flags->sdes_unencrypted_srtcp && flags->opmode == OP_OFFER)
		cps->params.session_params.unencrypted_srtcp = 1;
	else if (flags->sdes_encrypted_srtcp)
		cps->params.session_params.unencrypted_srtcp = 0;
	if (flags->sdes_unauthenticated_srtp && flags->opmode == OP_OFFER)
		cps->params.session_params.unauthenticated_srtp = 1;
	else if (flags->sdes_authenticated_srtp)
		cps->params.session_params.unauthenticated_srtp = 0;
}

static bool reorder_sdes_preferences(sdes_q *sdes_in, const str_q *offered_order) {
	if (!sdes_in || !sdes_in->length || !offered_order || !offered_order->length)
		return false; // nothing to do

	ilog(LOG_DEBUG, "The crypto suites for the offerer may be re-ordered");

	bool ret = false;
	sdes_list *insert_pos = sdes_in->head; // first preffered suite goes first in the list

	for (str_list *l = offered_order->head; l; l = l->next) {
		str * cs_name = l->data;

		// find matching suites in `sdes_in` after the current insert position and
		// move them up
		__auto_type elem = t_list_find_custom(insert_pos->next, cs_name, crypto_params_sdes_cmp);

		if (!elem)
			continue;

		// found a match: remove from list at current position and insert at
		// the insert position, then advance insert position
		__auto_type cps_found = elem->data;

		ilog(LOG_DEBUG, "Reordering suites for offerer, prioritising: %s (cps tag: %d)",
				cps_found->params.crypto_suite->name, cps_found->tag);

		t_queue_delete_link(sdes_in, elem);
		t_queue_insert_before(sdes_in, insert_pos, cps_found);
		insert_pos = insert_pos->next;

		ret = true;
	}

	return ret;
}

/* "SDES-key-SUITE:KEY": use the given master key and salt (base64, as in a=crypto)
 * instead of generated or copied ones */
static void __sdes_keys(const sdp_ng_flags *flags, sdes_q *cpq) {
	for (auto_iter(k, flags->sdes_keys.head); k; k = k->next) {
		str b64 = *k->data, name;
		if (!str_token(&name, &b64, ':') || !b64.len) {
			ilogs(crypto, LOG_WARN, "Invalid SDES key '" STR_FORMAT "'", STR_FMT(k->data));
			continue;
		}
		const struct crypto_suite *cs = crypto_find_suite(&name);
		if (!cs) {
			ilogs(crypto, LOG_WARN, "Unknown crypto suite '" STR_FORMAT "' in SDES key",
					STR_FMT(&name));
			continue;
		}

		/* the whole value is the key: at most its base64 padding may follow */
		unsigned char buf[SRTP_MAX_MASTER_KEY_LEN + SRTP_MAX_MASTER_SALT_LEN];
		str pad = b64;
		str_shift(&pad, crypto_key_salt_b64_len(cs));
		while (pad.len && pad.s[0] == '=')
			str_shift(&pad, 1);
		if (pad.len || !crypto_decode_key_salt(cs, &b64, buf)) {
			ilogs(crypto, LOG_WARN, "Invalid SDES key for '%s', expected %u bytes in base64",
					cs->name, cs->master_key_len + cs->master_salt_len);
			continue;
		}

		for (__auto_type l = cpq->head; l; l = l->next) {
			struct crypto_params_sdes *cps = l->data;
			if (cps->params.crypto_suite != cs)
				continue;
			memcpy(cps->params.master_key, buf, cs->master_key_len);
			memcpy(cps->params.master_salt, buf + cs->master_key_len, cs->master_salt_len);
		}
	}
}


static bool op_is_offer(enum ng_opmode op) {
	return (op == OP_OFFER || op == OP_SUBSCRIBE_REQ || op == OP_CREATE);
}


/**
 *  Only generates SDES parameters for outgoing SDP, which is our media "out" direction.
 * `this` is the receiver of the message.
 * `other` is the sender and can be NULL.
 */
__attribute__((nonnull(1, 2)))
static void __generate_crypto(const sdp_ng_flags *flags, struct call_media *this,
		struct call_media *other)
{
	/* SDES options, which will be present in the outgoing offer */
	sdes_q *cpq = &this->sdes_out;
	/* SDES options coming to us for processing */
	sdes_q *cpq_in = &this->sdes_in;

	sdes_q *offered_cpq = other ? &other->sdes_in : NULL;

	/* requested order of crypto suites - generated offer */
	const str_q *cpq_order = &flags->sdes_order;
	/* preferred crypto suites for the offerer - generated answer */
	const str_q *offered_order = &flags->sdes_offerer_pref;

	bool is_offer = op_is_offer(flags->opmode);

	if (!this->protocol || !this->protocol->srtp || MEDIA_ISSET(this, PASSTHRU)) {
		crypto_params_sdes_queue_clear(cpq);
		// reorder received SDES suites towards offerer based on preference
		reorder_sdes_preferences(offered_cpq, offered_order);
		/* clear crypto for the this leg b/c we are in passthrough mode */
		MEDIA_CLEAR(this, DTLS);
		MEDIA_CLEAR(this, SDES);
		MEDIA_CLEAR(this, SETUP_PASSIVE);
		MEDIA_CLEAR(this, SETUP_ACTIVE);

		if (other && (MEDIA_ISSET(this, PASSTHRU) || !other->protocol)) {
			/* clear crypto for the other leg as well b/c passthrough only
			 * works if it is done for both legs */
			MEDIA_CLEAR(other, DTLS);
			MEDIA_CLEAR(other, SDES);
			MEDIA_CLEAR(other, SETUP_PASSIVE);
			MEDIA_CLEAR(other, SETUP_ACTIVE);
		}

		return;
	}

	if (is_offer) {
		/* we always must offer actpass */
		MEDIA_SET(this, SETUP_PASSIVE);
		MEDIA_SET(this, SETUP_ACTIVE);
	}
	else {
		/* if we can be active, we will, otherwise we'll be passive */
		if (MEDIA_ISSET(this, SETUP_ACTIVE))
			MEDIA_CLEAR(this, SETUP_PASSIVE);
	}

	if (is_offer) {
		// if neither is enabled yet...
		if (!MEDIA_ISSET2(this, DTLS, SDES)) {
			/* we offer both DTLS and SDES by default */
			/* unless this is overridden by flags */
			if (!flags->dtls_off)
				MEDIA_SET(this, DTLS);
			if (!flags->sdes_off)
				MEDIA_SET(this, SDES);
			else
				goto skip_sdes;
		}
	}
	else {
		/* if both SDES and DTLS are supported, we may use the flags to select one
		 * over the other */
		if (MEDIA_ARESET2(this, DTLS, SDES) && flags->dtls_off) {
			MEDIA_CLEAR(this, DTLS);
			this->fingerprint.hash_func = NULL;
		}
		/* flags->sdes_off is ignored as we prefer DTLS by default */

		/* if we're talking to someone understanding DTLS, then skip the SDES stuff */
		if (MEDIA_ISSET(this, DTLS)) {
			MEDIA_CLEAR(this, SDES);
			goto skip_sdes;
		}
	}

	/* SDES parameters below */

	/* OP_OFFER */
	if (is_offer) {

		/* generate full set of params
		 * re-create the entire list - steal for later flushing */
		sdes_q cpq_orig = *cpq;

		/* re-initialize it, in order to fill it out later, taking into account
		 * all the provided SDES flags and parameters */
		t_queue_init(cpq);

		/* if we were offered some crypto suites, copy those first into our offer */

		unsigned int c_tag = 1; /* tag for next crypto suite generated by us */
		unsigned long types_offered = 0;

		/* make sure our bit field is large enough */
		assert(num_crypto_suites <= sizeof(types_offered) * 8);

		/* always consider by default that offerer doesn't need re-ordering */
		if (other)
			MEDIA_CLEAR(other, REORDER_FORCED);

		/* add offered crypto parameters */
		for (__auto_type l = offered_cpq ? offered_cpq->head : NULL; l; l = l->next) {
			struct crypto_params_sdes *offered_cps = l->data;

			if (!flags->sdes_nonew &&
				crypto_params_sdes_check_limitations(flags->sdes_only, flags->sdes_no,
				offered_cps->params.crypto_suite))
			{
				ilogs(crypto, LOG_DEBUG, "Not offering crypto suite '%s'",
					offered_cps->params.crypto_suite->name);
				continue;
			}

			struct crypto_params_sdes *cps = g_new0(__typeof(*cps), 1);
			t_queue_push_tail(cpq, cps);

			cps->tag = offered_cps->tag;
			/* our own offered tags will be higher than the ones we received */
			if (cps->tag >= c_tag)
				c_tag = cps->tag + 1;
			crypto_params_copy(&cps->params, &offered_cps->params, 1);

			/* we use a bit field to keep track of which types we've seen here */
			types_offered |= 1 << cps->params.crypto_suite->idx;

			__sdes_flags(cps, flags);
		}

		/* if we had any suites added before, re-add those that aren't there yet */
		struct crypto_params_sdes *cps_orig;
		while ((cps_orig = t_queue_pop_head(&cpq_orig))) {
			if ((types_offered & (1 << cps_orig->params.crypto_suite->idx))) {
				crypto_params_sdes_free(cps_orig);
				continue;
			}

			/* make sure our tag is higher than what we've seen */
			if (cps_orig->tag < c_tag)
				cps_orig->tag = c_tag;
			if (cps_orig->tag >= c_tag)
				c_tag = cps_orig->tag + 1;

			t_queue_push_tail(cpq, cps_orig);

			types_offered |= 1 << cps_orig->params.crypto_suite->idx;
		}

		/* don't add any new crypto suites into the outgoing offer, if `SDES-nonew` is set */
		if (!flags->sdes_nonew) {

			/* generate crypto suite offers for any types that we haven't seen above.
			 * IMPORTANT: for re-invites, this always creates new crypto keys for suites
			 * that weren't accepted before, instead of re-using the same keys (and
			 * suites) that were previously offered but not accepted */
			for (unsigned int i = 0; i < num_crypto_suites; i++) {

				if ((types_offered & (1 << i)))
					continue;

				if (crypto_params_sdes_check_limitations(flags->sdes_only,
						flags->sdes_no, &crypto_suites[i]))
				{
					ilogs(crypto, LOG_DEBUG, "Not offering crypto suite '%s'",
						crypto_suites[i].name);
					continue;
				}

				struct crypto_params_sdes *cps = g_new0(__typeof(*cps), 1);
				t_queue_push_tail(cpq, cps);

				cps->tag = c_tag++;
				cps->params.crypto_suite = &crypto_suites[i];
				random_string((unsigned char *) cps->params.master_key,
						cps->params.crypto_suite->master_key_len);
				random_string((unsigned char *) cps->params.master_salt,
						cps->params.crypto_suite->master_salt_len);
				/* mki = mki_len = 0 */

				__sdes_flags(cps, flags);
			}
		}

		/* order the crypto suites list before to send out, if needed */
		if (cpq_order && cpq_order->head) {
			ilog(LOG_DEBUG, "The crypto suites in the outbound SDP will be re-ordered.");

			sdes_q cpq_orig_list = *cpq;
			t_queue_init(cpq); /* re-initialize sdes_out */

			/* first add those mentioned in the order list,
			 * but only, if they were previously generated/added to the sdes_out */
			for (auto_iter(l, cpq_order->head); l; l = l->next)
			{
				str * cs_name = l->data;
				struct crypto_params_sdes * cps_order;

				__auto_type elem = t_queue_find_custom(&cpq_orig_list, cs_name, crypto_params_sdes_cmp);

				if (!elem)
					continue;

				cps_order = elem->data;

				ilog(LOG_DEBUG, "New suites order, adding: %s (cps tag: %d)",
					cps_order->params.crypto_suite->name, cps_order->tag);

				t_queue_push_tail(cpq, cps_order);
				t_queue_delete_link(&cpq_orig_list, elem);
			}

			/* now add the rest */
			while ((cps_orig = t_queue_pop_head(&cpq_orig_list)))
			{
				ilog(LOG_DEBUG, "New suites order, adding: %s (cps tag: %d)",
				cps_orig->params.crypto_suite->name, cps_orig->tag);

				t_queue_push_tail(cpq, cps_orig);
			}
		}

		/* set preferences list of crypto suites for the offerer, if given */
		if (reorder_sdes_preferences(offered_cpq, offered_order)) {
			/* affects a proper handling of crypto suites ordering,
			 * when sending processed answer to the media session originator */
			if (other)
				MEDIA_SET(other, REORDER_FORCED);
		}
	}

	/* OP_ANSWER */
	else
	{
		/* we pick the first supported crypto suite */
		struct crypto_params_sdes *cps = cpq->head ? cpq->head->data : NULL;
		struct crypto_params_sdes *cps_in = cpq_in->head ? cpq_in->head->data : NULL;
		struct crypto_params_sdes *offered_cps = (offered_cpq && offered_cpq->head)
			? offered_cpq->head->data : NULL;

		if (flags->sdes_static && cps) {
			/* reverse logic: instead of looking for a matching crypto suite to put in
			 * our answer, we want to leave what we already had. however, this is only
			 * valid if the currently present crypto suite matches the offer */
			for (__auto_type l = cpq_in->head; l; l = l->next) {
				struct crypto_params_sdes *check_cps = l->data;
				if (check_cps->params.crypto_suite == cps->params.crypto_suite
						&& check_cps->tag == cps->tag) {
					ilogs(crypto, LOG_DEBUG, "Found matching existing crypto suite %u:%s",
							check_cps->tag,
							check_cps->params.crypto_suite->name);
					goto cps_match;
				}
			}
		}

		/* don't try to match, if the offerer requested some suite preferences */
		if (offered_cps && !MEDIA_ISSET(this, REORDER_FORCED) ) {
			ilogs(crypto, LOG_DEBUG, "Looking for matching crypto suite to offered %u:%s", offered_cps->tag,
					offered_cps->params.crypto_suite->name);
			/* check if we can do SRTP<>SRTP passthrough. the crypto suite that was accepted
			 * must have been present in what was offered to us */
			for (__auto_type l = cpq_in->head; l; l = l->next) {
				struct crypto_params_sdes *check_cps = l->data;
				if (check_cps->params.crypto_suite == offered_cps->params.crypto_suite) {
					ilogs(crypto, LOG_DEBUG, "Found matching crypto suite %u:%s", check_cps->tag,
							check_cps->params.crypto_suite->name);
					cps_in = check_cps;
					break;
				}
			}
		}
cps_match:
		if (cps_in && (!cps || cps->params.crypto_suite != cps_in->params.crypto_suite)) {
			crypto_params_sdes_queue_clear(cpq);
			cps = g_new0(__typeof(*cps), 1);
			t_queue_push_tail(cpq, cps);

			cps->tag = cps_in->tag;
			cps->params.crypto_suite = cps_in->params.crypto_suite;
			if (offered_cps && offered_cps->params.crypto_suite == cps->params.crypto_suite) {
				// SRTP<>SRTP passthrough
				cps->params.session_params = cps_in->params.session_params; // XXX verify
				crypto_params_copy(&cps->params, &offered_cps->params, 1);
				ilogs(crypto, LOG_DEBUG, "Copied crypto params from %i:%s for SRTP passthrough",
						cps_in->tag, cps_in->params.crypto_suite->name);
			}
			else {
				random_string((unsigned char *) cps->params.master_key,
						cps->params.crypto_suite->master_key_len);
				random_string((unsigned char *) cps->params.master_salt,
						cps->params.crypto_suite->master_salt_len);
				/* mki = mki_len = 0 */
				cps->params.session_params = cps_in->params.session_params;
				ilogs(crypto, LOG_DEBUG, "Creating new SRTP crypto params for %i:%s",
						cps->tag, cps->params.crypto_suite->name);
			}

			// flush out crypto suites we ended up not using - leave only one
			if (!t_queue_remove(cpq_in, cps_in))
				ilogs(crypto, LOG_ERR, "BUG: incoming crypto suite not found in queue");
			crypto_params_sdes_queue_clear(cpq_in);
			t_queue_push_tail(cpq_in, cps_in);

			__sdes_flags(cps, flags);
			__sdes_flags(cps_in, flags);
		}
	}

	__sdes_keys(flags, cpq);

skip_sdes:
	if (is_offer) {
		if (MEDIA_ISSET(this, DTLS) && !this->fp_hash_func && flags->dtls_fingerprint.len)
			this->fp_hash_func = dtls_find_hash_func(&flags->dtls_fingerprint);
	}
}
/**
 * Only accepts or declines proposed crypto suites. Does not generate.
 *
 * For an answer, uses the incoming received list of SDES crypto suites to prune
 * the list of (generated) outgoing crypto suites to contain only the one that was
 * accepted.
 */
static void __sdes_accept(struct call_media *media, const sdp_ng_flags *flags) {
	if (!media->sdes_in.length)
		return;

	/* if 'flags->sdes_nonew' is set, don't prune anything, just pass all coming.
	 * 'flags->sdes_nonew' takes precedence over 'sdes_only' and 'sdes_no'. */
	if (flags && (t_hash_table_is_set(flags->sdes_only) || t_hash_table_is_set(flags->sdes_no))
			&& !flags->sdes_nonew) {
		__auto_type l = media->sdes_in.tail;
		while (l) {
			struct crypto_params_sdes *offered_cps = l->data;

			if (!crypto_params_sdes_check_limitations(flags->sdes_only,
					flags->sdes_no, offered_cps->params.crypto_suite))
			{
				l = l->prev;
				continue;
			}

			/* stop the iteration intentionally, if only one suite is left
			 * this helps with a case, when the offerer left with no suites,
			 * which can be allowed, but we need to still have at least something */
			if (media->sdes_in.length == 1)
				break;

			ilogs(crypto, LOG_DEBUG, "Dropping offered crypto suite '%s' from offer due to %s",
				offered_cps->params.crypto_suite->name,
				t_hash_table_is_set(flags->sdes_only) ? "not being in SDES-only" : "SDES-no");

			__auto_type prev = l->prev;
			t_queue_delete_link(&media->sdes_in, l);
			crypto_params_sdes_free(offered_cps);
			l = prev;
		}
	}

	if (media->sdes_in.head == NULL)
		return;

	/* now prune those suites, which weren't accepted */

	/* currently incoming suites */
	struct crypto_params_sdes *cps_in = media->sdes_in.head->data;
	/* outgoing suites */
	__auto_type l = media->sdes_out.head;

	// to allow renumbering during a re-offer
	struct crypto_params_sdes *maybe_renumber = NULL;

	while (l) {
		__auto_type next = l->next;
		struct crypto_params_sdes *cps_out = l->data;
		if (cps_out->params.crypto_suite != cps_in->params.crypto_suite)
			goto del_free_next;
		if (cps_out->tag != cps_in->tag) {
			if (op_is_offer(flags->opmode) && !maybe_renumber) {
				maybe_renumber = cps_out;
				goto del_next;
			}
			goto del_free_next;
		}

		/* this one's good */
		goto next;
del_free_next:
		/* mismatch, prune this one out */
		crypto_params_sdes_free(cps_out);
del_next:
		t_queue_delete_link(&media->sdes_out, l);
next:
		l = next;
	}

	// if no match was found and this is a re-offer, we may
	// be able to reuse an existing suite with a different tag
	// to avoid a re-key
	if (maybe_renumber) {
		if (!media->sdes_out.length) {
			maybe_renumber->tag = cps_in->tag;
			t_queue_push_head(&media->sdes_out, maybe_renumber);
		}
		else
			crypto_params_sdes_free(maybe_renumber);

	}
}


/**
 * Detach the media from its sockets, without closing them, because the endpoint maps
 * keep holding them, so that a later re-negotiation of the media gets the same ports.
 */
static void __disable_streams(struct call_media *media, unsigned int num_ports) {
	media->endpoint_map = NULL;

	__num_media_streams(media, num_ports);

	IQUEUE_FOREACH(&media->streams, ps) {
		ps->selected_sfd = NULL;
		t_queue_clear_full(&ps->sfds, stream_fd_dec);
	}
}

static void __rtcp_mux_set(const sdp_ng_flags *flags, struct call_media *media) {
	if (flags->rtcp_mux_offer)
		MEDIA_SET(media, RTCP_MUX);
	else if (flags->rtcp_mux_demux)
		MEDIA_CLEAR(media, RTCP_MUX);
}

__attribute__((nonnull(1, 2, 3)))
static void __rtcp_mux_logic(sdp_ng_flags *flags, struct call_media *media,
		struct call_media *other_media)
{
	if (flags->opmode == OP_ANSWER) {
		/* default is to go with the client's choice, unless we were instructed not
		 * to do that in the offer (see below) */
		if (!MEDIA_ISSET(other_media, RTCP_MUX_OVERRIDE))
			bf_copy_same(&media->media_flags, &other_media->media_flags, MEDIA_FLAG_RTCP_MUX);

		return;
	}

	if (flags->opmode != OP_OFFER)
		return;

	/* default is to pass through the client's choice, unless our peer is already
	 * talking rtcp-mux, then we stick to that */
	if (!MEDIA_ISSET(media, RTCP_MUX))
		bf_copy_same(&media->media_flags, &other_media->media_flags, MEDIA_FLAG_RTCP_MUX);
	else {
		// mux already in use - unless we were instructed to do something else,
		// keep using it and don't offer a fallback choice: this is needed as the
		// fallback port might already be closed
		flags->rtcp_mux_require = 1;
	}
	/* in our offer, we can override the client's choice */
	__rtcp_mux_set(flags, media);

	/* we can also control what's going to happen in the answer. it
	 * depends on what was offered, but by default we go with the other
	 * client's choice */
	MEDIA_CLEAR(media, RTCP_MUX_OVERRIDE);
	if (MEDIA_ISSET(other_media, RTCP_MUX)) {
		if (!MEDIA_ISSET(media, RTCP_MUX)) {
			/* rtcp-mux was offered, but we don't offer it ourselves.
			 * the answer will not accept rtcp-mux (wasn't offered).
			 * the default is to accept the offer, unless we want to
			 * explicitly reject it. */
			MEDIA_SET(media, RTCP_MUX_OVERRIDE);
			if (flags->rtcp_mux_reject)
				MEDIA_CLEAR(other_media, RTCP_MUX);
		}
		else {
			/* rtcp-mux was offered and we offer it too. default is
			 * to go with the other client's choice, unless we want to
			 * either explicitly accept it (possibly demux) or reject
			 * it (possible reverse demux). */
			if (flags->rtcp_mux_accept)
				MEDIA_SET(media, RTCP_MUX_OVERRIDE);
			else if (flags->rtcp_mux_reject) {
				MEDIA_SET(media, RTCP_MUX_OVERRIDE);
				MEDIA_CLEAR(other_media, RTCP_MUX);
			}
		}
	}
	else {
		/* rtcp-mux was not offered. we may offer it, but since it wasn't
		 * offered to us, we must not accept it. */
		MEDIA_SET(media, RTCP_MUX_OVERRIDE);
	}
}

static void __dtls_restart(struct call_media *m) {
	IQUEUE_FOREACH(&m->streams, ps) {
		PS_CLEAR(ps, FINGERPRINT_VERIFIED);
		dtls_shutdown(ps);
		__init_stream(ps);
	}

	call_media_reset_crypto_roc(m);
}

static void __fingerprint_changed(struct call_media *m) {
	if (!m->fingerprint.hash_func || !m->fingerprint.digest_len)
		return;

	ilogs(crypto, LOG_INFO, "DTLS fingerprint changed, restarting DTLS");
	__dtls_restart(m);
}

static void __set_all_tos(call_t *c) {
	for (__auto_type l = c->stream_fds.head; l; l = l->next) {
		stream_fd *sfd = l->data;
		if (sfd->socket.fd == -1)
			continue;
		set_tos(&sfd->socket, c->tos);
	}
}

static void __tos_change(call_t *call, const sdp_ng_flags *flags) {
	unsigned char new_tos;

	/* Handle TOS= parameter. Negative value = no change, not present or too large =
	 * revert to default, otherwise set specified value. We only do it in an offer, but
	 * then for both directions. */
	if (flags && (flags->opmode != OP_OFFER || flags->tos < 0))
		return;

	if (!flags || flags->tos > 255)
		new_tos = rtpe_config.default_tos;
	else
		new_tos = flags->tos;

	if (new_tos == call->tos)
		return;

	call->tos = new_tos;
	__set_all_tos(call);
}

static bool media_interface_matches(const struct call_media *media, const str *ifname) {
	const struct logical_intf *intf = media->logical_intf;
	return intf && intf->preferred_family == media->desired_family
		&& (!ifname || !ifname->s || !str_cmp_str(&intf->name, ifname)
				|| t_hash_table_lookup(intf->rr_specs, ifname));
}

static void __init_interface(struct call_media *media, const str *ifname, int num_ports) {
	if (!media->logical_intf)
		media->logical_intf = media->monologue->logical_intf;
	if (!media->desired_family)
		media->desired_family = media->monologue->desired_family;
	if (media_interface_matches(media, ifname))
		return;
	media->logical_intf = get_logical_interface(ifname, media->desired_family, num_ports);
	if (G_UNLIKELY(!media->logical_intf)) {
		/* legacy support */
		if (!str_cmp(ifname, "internal"))
			media->desired_family = get_socket_family_enum(SF_IP4);
		else if (!str_cmp(ifname, "external"))
			media->desired_family = get_socket_family_enum(SF_IP6);
		else
			ilog(LOG_WARNING, "Interface '"STR_FORMAT"' not found, using default", STR_FMT(ifname));
		media->logical_intf = get_logical_interface(NULL, media->desired_family, num_ports);
		if (!media->logical_intf) {
			ilog(LOG_WARNING, "Requested address family (%s) not supported",
					media->desired_family->name);
			media->logical_intf = get_logical_interface(NULL, NULL, 0);
		}
	}
	media->monologue->logical_intf = media->logical_intf;
	media->monologue->desired_family = media->desired_family;
}


// process received a=setup and related attributes
__attribute__((nonnull(1, 2, 3)))
static void __dtls_logic(const sdp_ng_flags *flags,
		struct call_media *other_media, const struct stream_params *sp)
{
	uint64_t tmp;

	/* active and passive are from our POV */
	tmp = atomic64_get_na(&other_media->media_flags);
	bf_copy(&other_media->media_flags, MEDIA_FLAG_SETUP_PASSIVE,
			&sp->sp_flags, SP_FLAG_SETUP_ACTIVE);
	bf_copy(&other_media->media_flags, MEDIA_FLAG_SETUP_ACTIVE,
			&sp->sp_flags, SP_FLAG_SETUP_PASSIVE);

	/* Allow overriding preference of DTLS over SDES */
	if ((flags->opmode == OP_OFFER || flags->opmode == OP_PUBLISH)
			&& flags->sdes_prefer
			&& MEDIA_ISSET(other_media, SDES))
	{
		MEDIA_CLEAR(other_media, DTLS);
		MEDIA_CLEAR(other_media, SETUP_ACTIVE);
		MEDIA_CLEAR(other_media, SETUP_PASSIVE);
	}

	// resolve setup=actpass for offers
	if ((flags->opmode == OP_OFFER || flags->opmode == OP_PUBLISH)
			&& MEDIA_ARESET2(other_media, SETUP_ACTIVE, SETUP_PASSIVE))
	{
		// if passive mode is requested, honour it
		if (flags->dtls_passive)
			MEDIA_CLEAR(other_media, SETUP_ACTIVE);
		// if we were previously passive, retain that role
		else if ((tmp & (MEDIA_FLAG_SETUP_ACTIVE | MEDIA_FLAG_SETUP_PASSIVE))
			== MEDIA_FLAG_SETUP_PASSIVE)
			MEDIA_CLEAR(other_media, SETUP_ACTIVE);
		// in all other cases: we are active
		else
			MEDIA_CLEAR(other_media, SETUP_PASSIVE);
	}

	// restart DTLS?
	if (memcmp(&other_media->fingerprint, &sp->fingerprint, sizeof(sp->fingerprint))) {
		__fingerprint_changed(other_media);
		other_media->fingerprint = sp->fingerprint;
	}
	else if (other_media->tls_id.len && (sp->tls_id.len == 0 || str_cmp_str(&other_media->tls_id, &sp->tls_id))) {
		// previously seen tls-id and new tls-id is different or not present
		ilogs(crypto, LOG_INFO, "TLS-ID changed, restarting DTLS");
		__dtls_restart(other_media);
	}
	else if (ice_is_restart(other_media->ice_agent, sp) && !other_media->tls_id.len && !sp->tls_id.len) {
		// Skip DTLS restart if no-tls-id flag is active (user opted out of TLS-ID handling)
		if (!flags->no_tls_id) {
			ilogs(crypto, LOG_INFO, "ICE restart without TLS-ID, restarting DTLS");
			__dtls_restart(other_media);
		} else {
			ilogs(crypto, LOG_INFO, "ICE restart without TLS-ID detected, but no-tls-id flag is active - skipping DTLS restart");
		}
	}

	memory_arena_str_cpy_free(&other_media->tls_id, &sp->tls_id);

	MEDIA_CLEAR(other_media, DTLS);
	if (MEDIA_ISSET2(other_media, SETUP_PASSIVE, SETUP_ACTIVE)
			&& other_media->fingerprint.hash_func)
		MEDIA_SET(other_media, DTLS);
}


static void __ice_init(struct call_media *media) {
	if (!MEDIA_ISSET(media, ICE) || MEDIA_ISSET(media, PASSTHRU)) {
		/* for the ice part: not doing ICE anymore with this peer,
		 * discard this agent, so that ice offered again later starts afresh */
		ice_shutdown(&media->ice_agent);
		return;
	}

	ice_agent_init(&media->ice_agent, media);
}

__attribute__((nonnull(1, 2)))
static void media_loop_protect(const struct stream_params *sp, struct call_media *media) {
	struct intf_address intf_addr;

	/* check if the advertised endpoint is one of our own addresses. this can
	 * happen by mistake, or it's expected when ICE is in use and passthrough
	 * mode is enabled (in particular when using ICE=force-relay). we still
	 * accept such an endpoint, but flag it for potential loop, which we will
	 * check for later.
	 * */

	intf_addr.type = socktype_udp;
//	if (other_media->protocol && other_media->protocol->tcp)
//		intf_addr.type = socktype_tcp;
	intf_addr.addr = sp->rtp_endpoint.address;
	if (!intf_addr.addr.family) // dummy/empty address
		return;
	if (!is_local_endpoint(&intf_addr, sp->rtp_endpoint.port)) {
		if (MEDIA_ISSET(media, LOOP_CHECK))
			ilog(LOG_DEBUG, "Remote endpoint is no longer local, disabling loop checking");
		MEDIA_CLEAR(media, LOOP_CHECK);
		return;
	}

#if RTP_LOOP_PROTECT
	ilog(LOG_DEBUG, "Detected local endpoint advertised by remote client, "
			"enabling loop checking");

	MEDIA_SET(media, LOOP_CHECK);
#else
	ilog(LOG_DEBUG | LOG_FLAG_LIMIT, "Detected local endpoint advertised by remote client, "
			"but loop checking is not available");
#endif
}

static void generate_mid(struct call_media *media, unsigned int idx) {
	char buf[64];
	snprintf(buf, sizeof(buf), "%u", idx);
	memory_arena_str_cpy_c_free(&media->media_id, buf);
}

__attribute__((nonnull(1, 2)))
static void media_update_media_id(struct call_media *media, const struct stream_params *sp) {
	struct call_monologue *ml = media->monologue;

	if (!media->media_id.len) {
		// incoming side: we copy what we received
		if (sp->media_id.len)
			memory_arena_str_cpy_free(&media->media_id, &sp->media_id);
		if (media->media_id.s)
			t_hash_table_insert(ml->media_ids, &media->media_id,
					media);
	}
	else {
		// RFC 5888 allows changing the media ID in a re-invite
		// (section 9.1), so handle this here.
		if (sp->media_id.len) {
			if (str_cmp_str(&media->media_id, &sp->media_id)) {
				// mismatch - update
				t_hash_table_remove(ml->media_ids, &media->media_id);
				memory_arena_str_cpy_free(&media->media_id, &sp->media_id);
				t_hash_table_insert(ml->media_ids, &media->media_id,
						media);
			}
		}
		else {
			;
		}
	}
}

__attribute__((nonnull(1, 2)))
static void media_answer_media_id(struct call_media *media, const struct stream_params *sp) {
	if (!sp->media_id.len)
		return;

	// in normal cases, if the answer contains a media ID, it must match
	// the media ID previously sent in the offer, as the order of the media
	// sections must remain intact (RFC 5888 section 9.1). check this.
	if (!media->media_id.len)
		ilog(LOG_INFO, "Received answer SDP with media ID ('"
				STR_FORMAT "') when no media ID was offered",
			STR_FMT(&sp->media_id));
	else if (str_cmp_str(&media->media_id, &sp->media_id))
		ilog(LOG_WARN, "Received answer SDP with mismatched media ID ('"
				STR_FORMAT "') when the offered media ID was '"
				STR_FORMAT "'",
			STR_FMT(&sp->media_id), STR_FMT(&media->media_id));
}


__attribute__((nonnull(1, 2)))
static void media_gen_media_id(struct call_media *media, const sdp_ng_flags *flags) {
	struct call_monologue *ml = media->monologue;

	if (!media->media_id.len && flags->generate_mid)
		generate_mid(media, media->index);
	if (media->media_id.len)
		t_hash_table_insert(ml->media_ids, &media->media_id, media);
}

__attribute__((nonnull(1, 2, 3)))
static void media_copy_media_id(struct call_media *media, struct call_media *other_media,
		const sdp_ng_flags *flags)
{
	// we already have a media ID. keep what we have and ignore what's
	// happening on the other side.
	if (media->media_id.len)
		return;

	// outgoing side: we copy from the other side
	if (other_media->media_id.len)
		memory_arena_str_cpy_free(&media->media_id, &other_media->media_id);

	media_gen_media_id(media, flags);
}

static void __t38_reset(struct call_media *media, struct call_media *other_media) {
	ilog(LOG_DEBUG, "Stopping T.38 gateway and resetting %s/" STR_FORMAT " to %s/" STR_FORMAT,
			media->protocol->name,
			STR_FMT(&media->format_str),
			other_media->protocol->name,
			STR_FMT(&other_media->format_str));

	media->protocol = other_media->protocol;
	media->type_id = other_media->type_id;
	memory_arena_str_cpy_free(&media->type, &other_media->type);
	memory_arena_str_cpy_free(&media->format_str, &other_media->format_str);
}

__attribute__((nonnull(1, 2)))
static void media_update_protocol(struct call_media *media, const struct stream_params *sp) {
	memory_arena_str_cpy_free(&media->protocol_str, &sp->protocol_str);
	media->protocol = sp->protocol;
}

__attribute__((nonnull(1, 2, 3, 4)))
static void media_set_protocol(struct call_media *media, struct call_media *other_media,
		const struct stream_params *sp, const sdp_ng_flags *flags)
{
	/* deduct protocol from stream parameters received */
	memory_arena_str_cpy_free(&other_media->protocol_str, &sp->protocol_str);

	if (other_media->protocol != sp->protocol) {
		other_media->protocol = sp->protocol;
		/* If the endpoint changes the protocol, we reset the other side's
		 * protocol as well. this lets us remember our previous overrides,
		 * but also lets endpoints re-negotiate.
		 * Answers are a special case: handle OSRTP answer/accept, but otherwise
		 * answer with the same protocol that was offered, unless we're instructed
		 * not to. */
		if (flags->opmode == OP_ANSWER) {
			// OSRTP?
			if (other_media->protocol && other_media->protocol->rtp
					&& !other_media->protocol->srtp
					&& media->protocol && media->protocol->osrtp)
			{
				// accept it?
				if (flags->osrtp_accept_rfc)
					;
				else
					media->protocol = NULL; // reject
			}
			// pass through any other protocol change?
			else if (!flags->protocol_accept) {
				if (media->protocol && sp->protocol && !media->protocol->osrtp && sp->protocol->osrtp) {
					ilog(LOG_WARNING, "Ignore OSRTP answer since this was not offered");
					other_media->protocol = media->protocol;
				}
			}
			else
				media->protocol = NULL;
		}
		else
			media->protocol = NULL;
	}
	/* default is to leave the protocol unchanged */
	if (!media->protocol)
		media->protocol = other_media->protocol;

	if (!media->protocol_str.s)
		memory_arena_str_cpy_free(&media->protocol_str, &other_media->protocol_str);

	// handler overrides requested by the user

	/* allow override of outgoing protocol even if we know it already */
	/* but only if this is an RTP-based protocol */
	if (flags->transport_protocol
			&& proto_is_rtp(other_media->protocol))
		media->protocol = flags->transport_protocol;

	// OSRTP offer requested?
	if (media->protocol && media->protocol->rtp && !media->protocol->srtp
			&& media->protocol->osrtp_proto && flags->osrtp_offer && flags->opmode == OP_OFFER)
	{
		media->protocol = &transport_protocols[media->protocol->osrtp_proto];
	}

	// T.38 decoder?
	if (other_media->type_id == MT_IMAGE && proto_is(other_media->protocol, PROTO_UDPTL)
			&& flags->t38_decode)
	{
		media->protocol = flags->transport_protocol;
		if (!media->protocol)
			media->protocol = &transport_protocols[PROTO_RTP_AVP];
		media->type_id = MT_AUDIO;
		memory_arena_str_cpy_c_free(&media->type, "audio");
		return;
	}

	// T.38 encoder?
	if (other_media->type_id == MT_AUDIO && proto_is_rtp(other_media->protocol)
			&& flags->t38_force)
	{
		media->protocol = &transport_protocols[PROTO_UDPTL];
		media->type_id = MT_IMAGE;
		memory_arena_str_cpy_c_free(&media->type, "image");
		memory_arena_str_cpy_c_free(&media->format_str, "t38");
		return;
	}

	// previous T.38 gateway but now stopping?
	if (flags->t38_stop) {
		if (other_media->type_id == MT_AUDIO && proto_is_rtp(other_media->protocol)
				&& media->type_id == MT_IMAGE
				&& proto_is(media->protocol, PROTO_UDPTL))
			__t38_reset(media, other_media);
		else if (media->type_id == MT_AUDIO && proto_is_rtp(media->protocol)
				&& other_media->type_id == MT_IMAGE
				&& proto_is(other_media->protocol, PROTO_UDPTL))
			__t38_reset(media, other_media);
	}
}

__attribute__((nonnull(1, 2, 3, 4)))
static void codecs_offer(struct call_media *receiver, struct call_media *sender,
		struct stream_params *sp, sdp_ng_flags *flags)
{
	ilogs(codec, LOG_DEBUG, "Updating codecs for offerer " STR_FORMAT " #%u",
			STR_FMT(&sender->monologue->tag),
			sender->index);

	if (flags->reuse_codec)
		codec_store_populate_reuse(&sender->codecs, &sp->codecs,
				.codec_set = flags->codec_set);
	else
		codec_store_populate(&sender->codecs, &sp->codecs,
				.codec_set = flags->codec_set,
				.allow_asymmetric = !!flags->allow_asymmetric_codecs);
	codec_store_strip(&sender->codecs, &flags->codec_ignore, flags->codec_except);
	if (sp->rtp_endpoint.port != 0)
		codec_store_check_empty(&sender->codecs, &sp->codecs, flags);
	codec_store_accept(&sender->codecs, &flags->codec_accept, NULL);
	codec_store_accept(&sender->codecs, &flags->codec_consume, &sp->codecs);
	codec_store_track(&sender->codecs, &flags->codec_mask);

	// we don't update the answerer side if the offer is not RTP but is going
	// to RTP (i.e. T.38 transcoding) - instead we leave the existing codec list
	// intact
	bool update_answerer = true;
	if (proto_is_rtp(receiver->protocol) && !proto_is_rtp(sender->protocol))
		update_answerer = false;

	if (update_answerer) {
		// update/create answer/receiver side
		ilogs(codec, LOG_DEBUG, "Updating offer codecs for answerer " STR_FORMAT " #%u",
				STR_FMT(&receiver->monologue->tag),
				receiver->index);
		if ((flags->static_codecs) && receiver->codecs.codec_prefs.length)
			ilogs(codec, LOG_DEBUG, "Leaving answerer codecs alone");
		else if (flags->reuse_codec)
			codec_store_populate_reuse(&receiver->codecs, &sp->codecs,
					.merge_cs = &sp->codecs);
		else
			codec_store_populate(&receiver->codecs, &sp->codecs,
					.allow_asymmetric = !!(flags->allow_asymmetric_codecs),
					.merge_cs = &sp->codecs);
	}

	codec_store_strip(&receiver->codecs, &flags->codec_strip, flags->codec_except);
	codec_store_strip(&receiver->codecs, &flags->codec_consume, flags->codec_except);
	codec_store_strip(&receiver->codecs, &flags->codec_mask, flags->codec_except);
	codec_store_offer(&receiver->codecs, &flags->codec_offer, &sp->codecs);
	codec_store_transcode(&receiver->codecs, &flags->codec_transcode, &sp->codecs);
	if (sp->rtp_endpoint.port != 0)
		codec_store_check_empty(&receiver->codecs, &sp->codecs, flags);
	codec_store_synthesise(&receiver->codecs, &sender->codecs);

	// update supp codecs based on actions so far
	codec_tracker_update(&receiver->codecs, &sp->codecs, true);

	// set up handlers
	bool preserve_dtx = SP_ISSET(sp, DTX_REFRESH);
	codec_handlers_update(receiver, sender, .preserve_dtx = preserve_dtx, .flags = flags, .sp = sp,
			.allow_asymmetric = !!(flags->allow_asymmetric_codecs));

	// updating the handlers may have removed some codecs, so run update the supp codecs again
	codec_tracker_update(&receiver->codecs, &sp->codecs, true);

	// finally set up handlers again based on final results

	codec_handlers_update(receiver, sender, .preserve_dtx = preserve_dtx, .flags = flags, .sp = sp,
			.allow_asymmetric = !!(flags->allow_asymmetric_codecs),
			.reset_transcoding = true);

	// keep a copy of the final list of what was offered
	codec_store_copy(&sender->offered_codecs, &sender->codecs);
	codec_store_copy(&receiver->offered_codecs, &receiver->codecs);

	if (flags->early_media)
		audio_player_activate(sender);
}

__attribute__((nonnull(1, 2, 3, 4)))
static void codecs_answer(struct call_media *receiver, struct call_media *sender,
		struct stream_params *sp, sdp_ng_flags *flags)
{
	ilogs(codec, LOG_DEBUG, "Updating codecs for answerer " STR_FORMAT " #%u",
			STR_FMT(&sender->monologue->tag),
			sender->index);

	// reset to codecs that were offered
	codec_store_copy(&sender->codecs, &sender->offered_codecs);

	const struct codec_store *answer_cs = &receiver->offered_codecs;
	// don't do codec answer for a rejected media section
	if (sender->streams.length == 0)
		answer_cs = NULL;
	else if (sp->rtp_endpoint.port == 0)
		answer_cs = NULL;

	if (flags->reuse_codec)
		codec_store_populate_reuse(&sender->codecs, &sp->codecs,
				.codec_set = flags->codec_set,
				.answer_cs = answer_cs);
	else
		codec_store_populate(&sender->codecs, &sp->codecs,
				.codec_set = flags->codec_set,
				.answer_cs = answer_cs,
				.allow_asymmetric = !!flags->allow_asymmetric_codecs);
	codec_store_strip(&sender->codecs, &flags->codec_strip, flags->codec_except);
	codec_store_offer(&sender->codecs, &flags->codec_offer, &sp->codecs);
	if (sp->rtp_endpoint.port != 0)
		codec_store_check_empty(&sender->codecs, &sp->codecs, flags);

	// restore list of originally offered codecs
	codec_store_copy(&receiver->codecs, &receiver->offered_codecs);

	// update callee side codec handlers again (second pass after the offer) as we
	// might need to update some handlers, e.g. when supplemental codecs have been
	// rejected
	bool preserve_dtx = SP_ISSET(sp, DTX_REFRESH);
	codec_handlers_update(sender, receiver, .preserve_dtx = preserve_dtx,
			.allow_asymmetric = !!flags->allow_asymmetric_codecs);

	// finally set up our caller side codecs
	ilogs(codec, LOG_DEBUG, "Codec answer for " STR_FORMAT " #%u",
			STR_FMT(&sender->monologue->tag),
			sender->index);
	codec_store_answer(&receiver->codecs, &sender->codecs, flags,
			.allow_asymmetric = !!flags->allow_asymmetric_codecs);

	// set up handlers
	codec_handlers_update(receiver, sender, .preserve_dtx = preserve_dtx, .flags = flags, .sp = sp,
			.allow_asymmetric = !!flags->allow_asymmetric_codecs,
			.offered_dtmf = true);

	// updating the handlers may have removed some codecs, so run update the supp codecs again
	codec_tracker_update(&receiver->codecs, NULL, true);
	codec_tracker_update(&sender->codecs, NULL, false);

	// finally set up handlers again based on final results

	codec_handlers_update(receiver, sender, .preserve_dtx = preserve_dtx, .flags = flags, .sp = sp,
			.allow_asymmetric = !!flags->allow_asymmetric_codecs,
			.reset_transcoding = true,
			.offered_dtmf = true);
	codec_handlers_update(sender, receiver, .preserve_dtx = preserve_dtx,
			.allow_asymmetric = !!flags->allow_asymmetric_codecs,
			.reset_transcoding = true);

	// activate audio player if needed (not done by codec_handlers_update without `flags`)
	audio_player_activate(sender);
	audio_player_activate(receiver);
}

void codecs_offer_answer(struct call_media *receiver, struct call_media *sender,
		struct stream_params *sp,
		sdp_ng_flags *flags)
{
	if (flags->opmode != OP_ANSWER)
		codecs_offer(receiver, sender, sp, flags);
	else
		codecs_answer(receiver, sender, sp, flags);
}

__attribute__((nonnull(1)))
static void monologue_media_start(struct call_monologue *ml) {
	for (unsigned int i = 0; i < ml->medias->len; i++) {
		__auto_type media = ml->medias->pdata[i];
		if (!media)
			continue;

		IQUEUE_FOREACH(&media->streams, ps)
			__init_stream(ps);

		if (media->bundle && media->bundle != media && MEDIA_ISSET(media, BUNDLE_ONLY))
			continue;

		ice_start(media->ice_agent);
		call_media_state_machine(media);
	}
}

/* called with call->master_lock held in W */
__attribute__((nonnull(1)))
static void __update_init_subscribers(struct call_media *media, struct stream_params *sp,
		const sdp_ng_flags *flags, enum ng_opmode opmode, unsigned int iter)
{
	if (media->update_iter == iter)
		return;
	media->update_iter = iter;

	recording_setup_media(media);

	/* should be set on media directly? Currently absent */
	if (flags && flags->block_short)
		ML_SET(media->monologue, BLOCK_SHORT);

	__ice_init(media);

	if (!__init_streams(media, sp, flags))
		ilog(LOG_WARN, "Error setting stream flags");

	/* update all subscribers */
	__reset_streams(media);

	IQUEUE_FOREACH(&media->media_subscribers, ms) {
		struct call_media *sub_media = ms->media;
		if (!__streams_set_sinks(media, sub_media, flags, &ms->attrs))
			ilog(LOG_WARN, "Error initialising streams");
		__update_init_subscribers(sub_media, NULL, NULL, opmode, iter);
	}
	IQUEUE_FOREACH(&media->media_subscriptions, ms) {
		struct call_media *sub_media = ms->media;
		__update_init_subscribers(sub_media, NULL, NULL, opmode, iter);
	}

	/* we are now ready to fire up ICE if so desired and requested */
	ice_update(media->ice_agent, sp, opmode == OP_OFFER); /* sp == NULL: update in case rtcp-mux changed */

	if (sp) {
		// take over and store received ICE candidates
		ice_candidates_free(&media->ice_candidates);
		media->ice_candidates = sp->ice_candidates;
		t_queue_init(&sp->ice_candidates);
	}

	recording_setup_media(media);
	t38_gateway_start(media->t38_gateway, flags ? flags->codec_set : str_case_value_ht_null());
	audio_player_start(media);

	if (mqtt_publish_scope() == MPS_MEDIA)
		mqtt_timer_start(&media->mqtt_timer, media->call, media);
}

void update_init_subscribers(struct call_media *media, struct stream_params *sp,
		const sdp_ng_flags *flags, enum ng_opmode opmode)
{
	__update_init_subscribers(media, sp, flags, opmode, ++media->call->update_iter);
}

/* called with call->master_lock held in W */
void update_init_monologue_subscribers(struct call_monologue *ml, enum ng_opmode opmode) {
	unsigned int update_iter = ++ml->call->update_iter;

	for (unsigned int i = 0; i < ml->medias->len; i++)
	{
		struct call_media *media = ml->medias->pdata[i];
		if (!media)
			continue;
		__update_init_subscribers(media, NULL, NULL, opmode, update_iter);
	}
}

/* called with call->master_lock held in W */
static void __update_init_medias(const medias_q *medias, enum ng_opmode opmode) {
	if (!medias->length)
		return;

	unsigned int update_iter = ++medias->head->data->call->update_iter;

	for (auto_iter(l, medias->head); l; l = l->next)
		__update_init_subscribers(l->data, NULL, NULL, opmode, update_iter);
}

/* called with call->master_lock held in W */
static void __medias_unconfirm(medias_q *medias, const char *reason) {
	for (auto_iter(l, medias->head); l; l = l->next)
		__media_unconfirm(l->data, reason);
}

__attribute__((nonnull(1, 3)))
static void __call_monologue_init_from_flags(struct call_monologue *ml, struct call_monologue *other_ml,
		sdp_ng_flags *flags)
{
	call_t *call = ml->call;

	call->signal_seq++;
	call->deleted_us = 0;
	if (flags->force_strip_extmap)
		CALL_SET(call, FORCE_STRIP_EXTMAP);
	call->media_rec_slots = (flags->media_rec_slots > 0 && call->media_rec_slots == 0)
								? flags->media_rec_slots
								: call->media_rec_slots;

	// consume session attributes
	t_queue_clear_full(&ml->generic_attributes, sdp_attr_free);
	t_queue_clear_full(&ml->all_attributes, sdp_attr_free);
	ml->generic_attributes = flags->generic_attributes;
	t_queue_init(&flags->generic_attributes);
	ml->all_attributes = flags->all_attributes;
	t_queue_init(&flags->all_attributes);

	/* set moh flags for future processing */
	if (flags->moh_sendrecv)
		ML_SET(ml, MOH_SENDRECV);
	if (flags->moh_zero_connection)
		ML_SET(ml, MOH_ZEROCONN);
	if (flags->moh_blob.len)
		memory_arena_str_cpy_free(&ml->moh_blob, &flags->moh_blob);
	if (flags->moh_file.len)
		memory_arena_str_cpy_free(&ml->moh_file, &flags->moh_file);
	if (flags->moh_db_id > 0)
		/* only set when defined by flags, must be kept then for future offer/answer exchanges */
		ml->moh_db_id = flags->moh_db_id;

	/* consume sdp session parts */
	/* origin (name, version etc.) */
	if (flags->session_sdp_orig.parsed)
		sdp_orig_dup(&ml->sdp_orig_in, &flags->session_sdp_orig);

	/* sdp session name */
	if (flags->session_sdp_name.len &&
		(!ml->sdp_session_name.len || /* if not set yet */
		(ml->sdp_session_name.len && !flags->replace_sess_name))) /* replace_sess_name = do not replace if possible*/
	{
		memory_arena_str_cpy_free(&ml->sdp_session_name, &flags->session_sdp_name);
	}
	memory_arena_str_cpy_free(&ml->sdp_session_timing, &flags->session_timing);
	/* sdp bandwidth per session level
	 * 0 value is supported (e.g. b=RR:0 and b=RS:0), to be able to disable rtcp */
	ml->sdp_session_bandwidth.as = flags->session_bandwidth.as;
	ml->sdp_session_bandwidth.rr = flags->session_bandwidth.rr;
	ml->sdp_session_bandwidth.rs = flags->session_bandwidth.rs;
	ml->sdp_session_bandwidth.ct = flags->session_bandwidth.ct;
	ml->sdp_session_bandwidth.tias = flags->session_bandwidth.tias;

	t_queue_clear_full(&ml->groups_other, memory_arena_str_dup_free_lw);
	for (__auto_type ll = flags->groups_other.head; ll; ll = ll->next)
		t_queue_push_tail(&ml->groups_other, memory_arena_str_dup_lw(ll->data));

	if (t_hash_table_is_set(flags->bundles) && flags->bundle_accept)
		ML_SET(ml, BUNDLE);
	else if (flags->bundle_reject)
		ML_CLEAR(ml, BUNDLE);

	memory_arena_str_cpy_free(&ml->sdp_session_uri, &flags->session_uri);
	memory_arena_str_cpy_free(&ml->sdp_session_email, &flags->session_email);
	memory_arena_str_cpy_free(&ml->sdp_session_phone, &flags->session_phone);
	memory_arena_str_cpy_free(&ml->sdp_session_information, &flags->session_information);

	// reset offer ipv4/ipv6/mixed media stats
	if (flags->opmode == OP_OFFER) {
		statistics_update_ip46_inc_dec(call, CMC_DECREMENT);
		CALL_CLEAR(call, IPV4_OFFER);
		CALL_CLEAR(call, IPV6_OFFER);

	// reset answer ipv4/ipv6/mixed media stats
	} else if (flags->opmode == OP_ANSWER) {
		statistics_update_ip46_inc_dec(call, CMC_DECREMENT);
		CALL_CLEAR(call, IPV4_ANSWER);
		CALL_CLEAR(call, IPV6_ANSWER);
	}

	__tos_change(call, flags);

	if (flags->label.s) {
		t_hash_table_remove(call->labels, &ml->label);
		memory_arena_str_cpy_free(&ml->label, &flags->label);
		t_hash_table_replace(call->labels, &ml->label, ml);
	}

	if (flags->recording_vsc) {
#define SET_VSC(x,t) \
		if (flags->vsc_ ## x ## _rec.len) \
			dtmf_trigger_set(ml, DTMF_TRIGGER_ ## t ## _REC, &flags->vsc_ ## x ## _rec, false); \
		else \
			dtmf_trigger_set(ml, DTMF_TRIGGER_ ## t ## _REC, &rtpe_config.vsc_ ## x ## _rec, false);
		SET_VSC(start, START)
		SET_VSC(stop, STOP)
		SET_VSC(pause, PAUSE)
		SET_VSC(start_stop, START_STOP)
		SET_VSC(pause_resume, PAUSE_RESUME)
		SET_VSC(start_pause_resume, START_PAUSE_RESUME)
#undef SET_VSC
	}

#ifdef WITH_TRANSCODING
	if (flags->recording_announcement) {
		media_player_opts_t opts = MPO(
				.repeat = flags->repeat_times,
				.duration_spent = flags->repeat_duration,
				.start_pos = flags->start_pos,
				.block_egress = !!flags->block_egress,
				.codec_set = flags->codec_set,
				.file = flags->file,
				.blob = flags->blob,
				.db_id = flags->db_id,
			);

		const char *err = call_play_media_for_ml(ml, MP_REC, &opts, NULL);

		if (err)
			ilog(LOG_WARN, "Failed to add media player for recording announcement (%s)", err);
	}
#endif
}

__attribute__((nonnull(1, 2)))
static void media_set_siprec_label(struct call_media *media, const sdp_ng_flags *flags, unsigned int id)
{
	if (!flags->siprec)
		return;

	if (media->label.len)
		return;

	char buf[64];
	snprintf(buf, sizeof(buf), "%u", id);
	memory_arena_str_cpy_c_free(&media->label, buf);
}

__attribute__((nonnull(1, 2)))
static void media_update_label(struct call_media *media, const sdp_ng_flags *flags, const str *label)
{
	if (flags->siprec) // we generate our own
		return;

	memory_arena_str_cpy_free(&media->label, label);
}

__attribute__((nonnull(1)))
static unsigned int media_bundle_extmap_id(struct call_media *media) {
	__auto_type ml = media->monologue;

	// XXX slow search?
	for (unsigned int i = 1; i < 255; i++) {
		if (media->extmap_ops->lookup(media, i))
			continue;

		// used by any other media in the bundle?
		bool good = true;
		// XXX even worse search
		for (unsigned int j = 0; j < ml->medias->len; j++) {
			__auto_type bundle_media = ml->medias->pdata[j];
			if (!bundle_media)
				continue;
			if (bundle_media == media)
				continue;
			if (bundle_media->bundle != media->bundle)
				continue;
			if (bundle_media->extmap_ops->lookup(bundle_media, i)) {
				good = false;
				break;
			}
		}

		if (good)
			return i;
	}

	return -1u;
}

__attribute__((nonnull(1)))
static void media_reset_extmap(struct call_media *media,
		bool (*exclude)(struct rtp_extension *),
		extmap_ht *orig)
{
	// reset basic tables
	memset(media->extmap_a, 0, sizeof(media->extmap_a));
	memset(media->extmap_id, 0, sizeof(media->extmap_id));
	media->extmap_ops = &extmap_ops_short;

	if (!exclude) {
		if (!orig) {
			// shortcut, reset everything
			t_queue_clear_full(&media->extmap, rtp_extension_free);

			t_hash_table_remove_all(media->extmap_ht);
		}
		else {
			// the HT becomes the container and is returned
			t_queue_clear(&media->extmap);

			*orig = media->extmap_ht;
			media->extmap_ht = extmap_ht_new();
		}

		return;
	}

	// empty out old queue
	__auto_type ele = media->extmap.head;
	while (ele) {
		__auto_type ext = ele->data;

		if (exclude(ext)) {
			// return to table, check lookup function
			if (ext->id > 0 && ext->id <= 14)
				media->extmap_a[ext->id - 1] = ext;
			else
				media->extmap_ops = &extmap_ops_long;

			if (ext->handler.id < RTP_EXT_NUM)
				media->extmap_id[ext->handler.id] = ext;

			ele = ele->next;
			continue;
		}

		// remove from tables
		t_hash_table_remove(media->extmap_ht, GUINT_TO_POINTER(ext->id));

		if (ext->id > 0 && ext->id <= 14)
			media->extmap_a[ext->id - 1] = NULL;

		// remove from list and free
		__auto_type next = ele->next;
		t_queue_delete_link(&media->extmap, ele);
		ele = next;

		rtp_extension_free(ext);
	}
}

__attribute__((nonnull(1, 2)))
static void media_init_extmap(struct call_media *media, struct rtp_extension *ext) {
	ext->name = call_str_cpy(&ext->name);

	t_hash_table_insert(media->extmap_ht, GUINT_TO_POINTER(ext->id), ext);

	if (!ext->handler.set)
		ext->handler = rtp_extension_get_handler(&ext->name);

	if (ext->id > 0 && ext->id <= 14)
		media->extmap_a[ext->id - 1] = ext;
	else
		media->extmap_ops = &extmap_ops_long;

	if (ext->handler.id < RTP_EXT_NUM)
		media->extmap_id[ext->handler.id] = ext;
}

__attribute__((nonnull(1, 2)))
static bool media_extmap_strip(const str *name, const sdp_ng_flags *flags) {
	if (t_hash_table_is_set(flags->rtpext_strip)) {
		if (t_hash_table_lookup(flags->rtpext_strip, STR_PTR("all")))
			return false;
		if (t_hash_table_lookup(flags->rtpext_strip, name))
			return false;
	}
	return true;
}

__attribute__((nonnull(1, 2)))
static bool media_extmap_strip_mask(const str *name, const sdp_ng_flags *flags) {
	if (!media_extmap_strip(name, flags))
		return false;
	if (t_hash_table_is_set(flags->rtpext_mask)) {
		if (t_hash_table_lookup(flags->rtpext_mask, STR_PTR("all")))
			return false;
		if (t_hash_table_lookup(flags->rtpext_mask, name))
			return false;
	}
	return true;
}

__attribute__((nonnull(1, 2)))
static void media_extmap_accept(struct rtp_extension *ext, const sdp_ng_flags *flags) {
	if (flags->bundle_accept && ext->handler.id == RTP_EXT_MID) {
		ext->accepted = true;
		return;
	}

	if (t_hash_table_is_set(flags->rtpext_mask)) {
		if (t_hash_table_lookup(flags->rtpext_mask, &ext->name)
				|| t_hash_table_lookup(flags->rtpext_mask, STR_PTR("all")))
			ext->accepted = true;
	}
}

__attribute__((nonnull(1, 2, 4)))
static void media_update_extmap(struct call_media *media, struct stream_params *sp,
		void (*manip)(struct rtp_extension *, const sdp_ng_flags *),
		const sdp_ng_flags *flags)
{
	extmap_ht orig;
	media_reset_extmap(media, NULL, &orig);

	// take over from `sp`
	media->extmap = sp->extmap;
	t_queue_init(&sp->extmap);

	// init entries
	for (extmap_list *ll = media->extmap.head, *next; ll; ll = next) {
		next = ll->next;
		__auto_type ext = ll->data;

		// duplicate ID?
		__auto_type dup_ext = t_hash_table_lookup(media->extmap_ht, GUINT_TO_POINTER(ext->id));
		if (dup_ext) {
			t_queue_delete_link(&media->extmap, ll);
			rtp_extension_free(ext);
			continue;
		}

		// previously present?
		__auto_type orig_ext = t_hash_table_lookup(orig, GUINT_TO_POINTER(ext->id));
		if (orig_ext && !str_cmp_str(&orig_ext->name, &ext->name)) {
			// swap with original object, remove from HT, free new one
			ll->data = orig_ext;
			t_hash_table_remove(orig, GUINT_TO_POINTER(ext->id));
			rtp_extension_free(ext);
			ext = orig_ext;
		}

		media_init_extmap(media, ext);

		if (manip)
			manip(ext, flags);
	}

	// clean up of orig table
	__auto_type iter = t_hash_table_iter(orig);
	struct rtp_extension *ext;
	while (t_hash_table_iter_next(&iter, NULL, &ext))
		rtp_extension_free(ext);
	t_hash_table_destroy(orig);
}

__attribute__((nonnull(1)))
static bool media_extmap_exclude_accepted(struct rtp_extension *ext) {
	if (ext->accepted)
		return true;
	return false;
}

__attribute__((nonnull(1, 2, 4)))
static void media_set_extmap(struct call_media *media, const extmap_q *emq,
		bool (*manip)(const str *, const sdp_ng_flags *), const sdp_ng_flags *flags)
{
	media_reset_extmap(media, media_extmap_exclude_accepted, NULL);

	// copy entries
	for (auto_iter(ll, emq->head); ll; ll = ll->next) {
		__auto_type ext_o = ll->data;
		if (ext_o->synthetic)
			continue;
		if (manip && !manip(&ext_o->name, flags))
			continue;

		// already present?
		if (media->extmap_ops->lookup(media, ext_o->id))
			continue;

		__auto_type ext = g_new(__typeof(*ext_o), 1);
		*ext = *ext_o;
		t_queue_push_tail(&media->extmap, ext);

		media_init_extmap(media, ext);
	}
}

__attribute__((nonnull(1, 2)))
static void media_set_audio_player(struct call_media *media, const sdp_ng_flags *flags) {
	if (flags->audio_player == AP_FORCE || rtpe_config.use_audio_player == UAP_ALWAYS) {
		MEDIA_SET(media, AUDIO_PLAYER);
		MEDIA_CLEAR(media, AUDIO_PLAYER_IMPLICIT);
	}
	else if (flags->audio_player == AP_OFF)
		MEDIA_CLEAR(media, AUDIO_PLAYER);
}

static void media_make_audio_player(struct call_media *media, rtp_payload_type *pref_dest_codec,
		const sdp_ng_flags *flags)
{
	if (!MEDIA_ARESET2(media, AUDIO_PLAYER, SEND))
		return;

	if (media->type_id != MT_AUDIO)
		return;

	audio_player_setup(media, pref_dest_codec, rtpe_config.audio_buffer_length,
			rtpe_config.audio_buffer_delay,
			flags->codec_set);

}

__attribute__((nonnull(1, 2)))
static void media_init_from_flags(struct call_media *media, const sdp_ng_flags *flags) {
	if (flags->opmode == OP_OFFER && flags->reset) {
		MEDIA_CLEAR(media, INITIALIZED);
		if (media->ice_agent)
			ice_restart(media->ice_agent);
	}

	if (flags->generate_rtcp)
		MEDIA_SET(media, RTCP_GEN);
	else if (flags->generate_rtcp_off)
		MEDIA_CLEAR(media, RTCP_GEN);

	if (flags->recrypt)
		MEDIA_SET(media, RECRYPT);

	if (flags->fixed_egress_ssrc) {
		while (!media->fixed_egress_ssrc)
			media->fixed_egress_ssrc = ssl_random();
	}
}

__attribute__((nonnull(1, 2)))
static void media_set_echo(struct call_media *media, const sdp_ng_flags *flags) {
	switch (flags->media_echo) {
		case MEO_FWD:
			MEDIA_SET(media, BLACKHOLE);
			MEDIA_CLEAR(media, ECHO);
			break;
		case MEO_BKW:
			MEDIA_SET(media, ECHO);
			MEDIA_CLEAR(media, BLACKHOLE);
			break;
		case MEO_BOTH:
			MEDIA_SET(media, ECHO);
			MEDIA_CLEAR(media, BLACKHOLE);
			break;
		case MEO_BLACKHOLE:
			MEDIA_SET(media, BLACKHOLE);
			MEDIA_CLEAR(media, ECHO);
		case MEO_DEFAULT:
			break;
	}
}

__attribute__((nonnull(1, 2)))
static void media_set_echo_reverse(struct call_media *media, const sdp_ng_flags *flags) {
	switch (flags->media_echo) {
		case MEO_FWD:
			MEDIA_SET(media, ECHO);
			MEDIA_CLEAR(media, BLACKHOLE);
			break;
		case MEO_BKW:
			MEDIA_SET(media, BLACKHOLE);
			MEDIA_CLEAR(media, ECHO);
			break;
		case MEO_BOTH:
			MEDIA_SET(media, ECHO);
			MEDIA_CLEAR(media, BLACKHOLE);
			break;
		case MEO_BLACKHOLE:
			MEDIA_SET(media, BLACKHOLE);
			MEDIA_CLEAR(media, ECHO);
		case MEO_DEFAULT:
			break;
	}
}

__attribute__((nonnull(1, 2)))
static bool media_update_type(struct call_media *media, const struct stream_params *sp) {
	// is the media type still the same?
	if (!str_cmp_str(&media->type, &sp->type))
		return false;

	ilog(LOG_DEBUG, "Updating media type from '" STR_FORMAT "' to '" STR_FORMAT "'",
			STR_FMT(&media->type), STR_FMT(&sp->type));
	memory_arena_str_cpy_free(&media->type, &sp->type);
	media->type_id = codec_get_type(&media->type);

	return true;
}

__attribute__((nonnull(1, 2)))
static void media_copy_type(struct call_media *dst, struct call_media *src) {
	memory_arena_str_cpy_free(&dst->type, &src->type);
	dst->type_id = src->type_id;
}


__attribute__((nonnull(1, 2)))
static void media_update_flags(struct call_media *media, struct stream_params *sp) {
	/* deduct address family from stream parameters received */
	if (!media->desired_family || !MEDIA_ISSET(media, ICE))
		media->desired_family = sp->rtp_endpoint.address.family;

	if (!sp->rtp_endpoint.port)
		return;

	/* copy parameters advertised by the sender of this message */
	bf_copy_same(&media->media_flags, &sp->sp_flags,
			SHARED_FLAG_RTCP_MUX | SHARED_FLAG_ASYMMETRIC | SHARED_FLAG_UNIDIRECTIONAL |
			SHARED_FLAG_EXTMAP_SHORT |
			SHARED_FLAG_RTCP_FB | SHARED_FLAG_LEGACY_OSRTP | SHARED_FLAG_LEGACY_OSRTP_REV);
}


__attribute__((nonnull(1, 2, 3)))
static void media_set_address_family(struct call_media *media, struct call_media *src,
		const sdp_ng_flags *flags)
{
	/* for outgoing SDP, use "direction"/DF or default to what was offered */
	if (!media->desired_family || !MEDIA_ISSET(media, ICE)) {
		if (!media->desired_family)
			media->desired_family = src->desired_family;
		if (flags->address_family)
			media->desired_family = flags->address_family;
	}
}


__attribute__((nonnull(1, 2, 3)))
static void media_update_crypto(struct call_media *media, struct stream_params *sp, const sdp_ng_flags *flags) {
	if (!sp->rtp_endpoint.port)
		return;

	// duplicate the entire queue of offered crypto params
	crypto_params_sdes_queue_clear(&media->sdes_in);
	crypto_params_sdes_queue_copy(&media->sdes_in, &sp->sdes_params);

	if (media->sdes_in.length) {
		MEDIA_SET(media, SDES);
		__sdes_accept(media, flags);
	}
}

__attribute__((nonnull(1, 2)))
static void media_update_attrs(struct call_media *media, struct stream_params *sp) {
	/* moved as plain text attributes, required later by sdp_create()
	 * extmap
	 * other (unknown type)
	 */
	t_queue_clear_full(&media->generic_attributes, sdp_attr_free);
	t_queue_clear_full(&media->all_attributes, sdp_attr_free);
	media->generic_attributes = sp->generic_attributes;
	t_queue_init(&sp->generic_attributes);
	media->all_attributes = sp->all_attributes;
	t_queue_init(&sp->all_attributes);

	/* bandwidth */
	media->sdp_media_bandwidth = sp->media_session_bandwidth;
	memory_arena_str_cpy_free(&media->sdp_information, &sp->sdp_information);
}

__attribute__((nonnull(1, 2)))
static void media_update_format(struct call_media *media, struct stream_params *sp) {
	if (str_cmp_str(&media->format_str, &sp->format_str))
		memory_arena_str_cpy_free(&media->format_str, &sp->format_str);
}

__attribute__((nonnull(1, 2)))
static void media_copy_format(struct call_media *media, struct call_media *src) {
	if (!str_cmp_str(&media->format_str, &src->format_str))
		return;

	// update opposite side format string only if protocols match
	if (media->protocol == src->protocol)
		memory_arena_str_cpy_free(&media->format_str, &src->format_str);
}

__attribute__((nonnull(1, 2)))
static void media_set_ptime(struct call_media *media, struct stream_params *sp, int ptime, int ptime_rev) {
	if (sp->ptime > 0) {
		if (!MEDIA_ISSET(media, PTIME_OVERRIDE))
			media->ptime = sp->ptime;
	}
	media->maxptime = sp->maxptime;
	if (ptime > 0) {
		media->ptime = ptime;
		MEDIA_SET(media, PTIME_OVERRIDE);
	}
	if (ptime_rev > 0)
		MEDIA_SET(media, PTIME_OVERRIDE);
}


unsigned int proto_num_ports(unsigned int sp_ports, struct call_media *media, const sdp_ng_flags *flags,
		bool allow_offer_split)
{
	if (sp_ports == 0)
		return 2;
	if (sp_ports != 2)
		return sp_ports;
	if (!proto_is_rtp(media->protocol))
		return sp_ports;
	if (!MEDIA_ISSET(media, RTCP_MUX))
		return sp_ports;
	if (!flags)
		return sp_ports;
	if (flags->opmode == OP_ANSWER || flags->opmode == OP_PUBLISH)
		return sp_ports / 2;
	if (flags->opmode == OP_OFFER) {
		if (allow_offer_split)
			return sp_ports / 2;
		return sp_ports;
	}
	return sp_ports;
}


static bool __sub_is_transcoding(const struct media_subscription *ms) {
	return ms->attrs.transcoding ? true : false;
}

bool call_media_is_transcoding(const struct call_media *m) {
	return i_queue_find(&m->media_subscribers, __sub_is_transcoding) ? true : false;
}


/**
 * For handling sdp media level manipulations (media sessions remove).
 * This function just adds a fictitious media for this side, pretending it had 0 port.
 */
static struct call_media *monologue_add_zero_media(struct call_monologue *sender_ml, struct stream_params *sp,
	unsigned int *num_ports_other, const sdp_ng_flags *flags, str_ht tracker)
{
	struct call_media *sender_media = NULL;
	sp->rtp_endpoint.port = 0; /* pretend it was a zero stream */
	sender_media = __get_media(sender_ml, sp, flags, 0, tracker);
	if (!sender_media)
		return NULL;
	sender_media->media_sdp_id = sp->media_sdp_id;
	media_update_type(sender_media, sp);
	media_update_protocol(sender_media, sp);
	media_update_media_id(sender_media, sp);
	media_loop_protect(sp, sender_media);
	media_update_flags(sender_media, sp);
	media_update_crypto(sender_media, sp, flags);
	media_update_attrs(sender_media, sp);
	media_update_format(sender_media, sp);
	media_set_ptime(sender_media, sp, flags->rev_ptime, flags->ptime);
	media_set_extmap(sender_media, &sp->extmap, NULL, flags);
	*num_ports_other = proto_num_ports(sp->num_ports, sender_media, flags,
			(flags->rtcp_mux_demux || flags->rtcp_mux_accept) ? true : false);
	__disable_streams(sender_media, *num_ports_other);
	__init_interface(sender_media, &sp->direction[0], *num_ports_other);
	return sender_media;
}

struct packet_stream *get_media_component(struct call_media *media, unsigned int component) {
	// XXX maybe turn into array?
	IQUEUE_FOREACH(&media->streams, ps) {
		if (ps->component == component)
			return ps;
	}
	return NULL;
}

// reset all bundle state
__attribute__((nonnull(1)))
static void monologue_bundle_reset(struct call_monologue *ml) {
	for (unsigned int i = 0; i < ml->medias->len; i++) {
		__auto_type media = ml->medias->pdata[i];
		if (!media)
			continue;

		if (t_hash_table_is_set(media->pt_media))
			t_hash_table_remove_all(media->pt_media);

		media->bundle = NULL;
	}
}

__attribute__((nonnull(1)))
static void track_bundle_media_pt(struct call_media *media, pt_media_ht tracker) {
	__auto_type bundle = media->bundle;

	// fill PT to media mapping
	if (!t_hash_table_is_set(bundle->pt_media))
		bundle->pt_media = pt_media_ht_new();

	for (__auto_type l = media->codecs.codec_prefs.head; l; l = l->next) {
		__auto_type pt = l->data;

		// previous duplicate?
		if (t_hash_table_lookup(tracker, GINT_TO_POINTER(pt->payload_type)))
			continue;

		ilog(LOG_DEBUG, "Associating payload type %d with media #%u",
				pt->payload_type, media->index);

		if (t_hash_table_insert(bundle->pt_media, GINT_TO_POINTER(pt->payload_type), media))
			continue;

		// new duplicate
		ilog(LOG_DEBUG, "Payload type %d is not unique, forgetting about it", pt->payload_type);

		t_hash_table_remove(bundle->pt_media, GINT_TO_POINTER(pt->payload_type));
		t_hash_table_insert(tracker, GINT_TO_POINTER(pt->payload_type), media);
	}
}

// check to see if all bundled media can actually be bundled
__attribute__((nonnull(1)))
static void monologue_bundle_check_consistency(struct call_monologue *ml) {
	for (unsigned int i = 0; i < ml->medias->len; i++) {
		__auto_type media = ml->medias->pdata[i];
		if (!media)
			continue;
		__auto_type bundle = media->bundle;
		if (!bundle)
			continue;

		// same number of streams?
		if (media->streams.length != bundle->streams.length) {
			ilog(LOG_WARN, "Mismatched number of streams (%u vs %u), cannot bundle media",
					media->streams.length, bundle->streams.length);
			media->bundle = NULL;
			continue;
		}

		// rejected/disabled stream?
		if (!media->endpoint_map) {
			if (media->bundle == media)
				ilog(LOG_WARN, "Bundle head has been rejected/disabled");
			media->bundle = NULL;
			continue;
		}

		// MID extension available?
		if (media->extmap_id[RTP_EXT_MID]) {
			if (media->media_id.len > 255) {
				ilog(LOG_WARN, "Media ID too long, rejecting bundle");
				media->bundle = NULL;
				break;
			}
			if (!bundle->extmap_id[RTP_EXT_MID]) {
				ilog(LOG_WARN, "Bundle head does not advertise MID extension, rejecting bundle");
				media->bundle = NULL;
				break;
			}
			if (media->extmap_id[RTP_EXT_MID]->id != bundle->extmap_id[RTP_EXT_MID]->id) {
				ilog(LOG_WARN, "Mismatched identifier for MID extension, rejecting bundle");
				media->bundle = NULL;
				break;
			}
			if (media->media_id.len == 0) {
				ilog(LOG_WARN, "MID header extension advertised, but no media ID present, "
						"rejecting bundle");
				media->bundle = NULL;
				break;
			}
			continue; // skip PT uniqueness test for this media
		}

		// are PTs unique?
		for (__auto_type l = media->codecs.codec_prefs.head; l; l = l->next) {
			__auto_type pt = l->data;
			if (!t_hash_table_lookup(bundle->pt_media, GINT_TO_POINTER(pt->payload_type))) {
				ilog(LOG_WARN, "Payload type %d of media #%u cannot be uniquely associated, "
						"therefore cannot bundle media", pt->payload_type,
						media->index);
				media->bundle = NULL;
				break;
			}
		}
	}
}

// check to see if all bundle heads are also bundled
__attribute__((nonnull(1)))
static void monologue_bundle_check_heads(struct call_monologue *ml) {
	for (unsigned int i = 0; i < ml->medias->len; i++) {
		__auto_type media = ml->medias->pdata[i];
		if (!media)
			continue;
		if (!media->bundle)
			continue;
		if (!media->bundle->bundle)
			media->bundle = NULL;
	}
}

// assigns sockets to be shared
__attribute__((nonnull(1)))
static void monologue_bundle_set_fds(struct call_monologue *ml) {
	for (unsigned int i = 0; i < ml->medias->len; i++) {
		__auto_type media = ml->medias->pdata[i];
		if (!media)
			continue;
		if (!media->bundle)
			continue;
		if (!MEDIA_ISSET(media, BUNDLE_ONLY))
			continue;
		__auto_type bundle = media->bundle;
		if (bundle == media)
			continue;

		if (media->ice_agent)
			ice_shutdown(&media->ice_agent);

		__auto_type ms = media->streams.head;
		__auto_type bs = bundle->streams.head;

		while (ms) {
			dtls_shutdown(ms);

			// XXX close sockets that are not needed?
			t_queue_clear_full(&ms->sfds, stream_fd_dec);

			for (__auto_type sl = bs->sfds.head; sl; sl = sl->next) {
				stream_fd_inc(sl->data);
				t_queue_push_tail(&ms->sfds, sl->data);
			}

			ms->selected_sfd = bs->selected_sfd;

			ms = IQUEUE_NEXT(&media->streams, ms);
			bs = IQUEUE_NEXT(&bundle->streams, bs);
		}
	}
}

// reset/assign handler sinks
__attribute__((nonnull(1)))
static void monologue_bundle_set_sink_handlers(sink_handler_q *q) {
	for (__auto_type l = q->head; l; l = l->next) {
		__auto_type sh = l->data;
		__auto_type sink = sh->sink;
		__auto_type media = sink->media;
		__auto_type bundle = media->bundle;
		if (!bundle)
			continue;
		__auto_type ps = get_media_component(bundle, sink->component);
		if (ps)
			sh->bundle_sink = ps;
		else
			ilog(LOG_WARN, "No matching bundle stream for component #%u found", sink->component);
	}
}

// reset/assign handler sinks
__attribute__((nonnull(1)))
static void monologue_bundle_set_sinks(struct call_monologue *ml) {
	for (unsigned int i = 0; i < ml->medias->len; i++) {
		__auto_type media = ml->medias->pdata[i];
		if (!media)
			continue;
		IQUEUE_FOREACH(&media->streams, ps) {
			monologue_bundle_set_sink_handlers(&ps->rtp_sinks);
			monologue_bundle_set_sink_handlers(&ps->rtcp_sinks);
			monologue_bundle_set_sink_handlers(&ps->rtp_mirrors);
		}
	}
}

// see if any other media in a bundle has the extension already
static struct rtp_extension *monologue_ext_any_bundle(struct call_media *media, unsigned int id) {
	__auto_type ml = media->monologue;
	__auto_type bundle = media->bundle;
	// XXX bit silly to do this in a loop
	for (unsigned int i = 0; i < ml->medias->len; i++) {
		__auto_type bundle_media = ml->medias->pdata[i];
		if (!bundle_media)
			continue;
		if (bundle_media->bundle != bundle)
			continue;
		if (bundle_media->extmap_id[id])
			return bundle_media->extmap_id[id];
	}
	return NULL;
}

__attribute__((nonnull(1)))
static void monologue_bundle_mid(struct call_monologue *ml) {
	for (unsigned int i = 0; i < ml->medias->len; i++) {
		__auto_type media = ml->medias->pdata[i];
		if (!media)
			continue;
		if (!media->bundle)
			continue;
		if (media->extmap_id[RTP_EXT_MID])
			continue;

		struct rtp_extension *new_ext;

		__auto_type ext = monologue_ext_any_bundle(media, RTP_EXT_MID);
		if (ext) {
			__auto_type ext_exist = media->extmap_ops->lookup(media, ext->id);
			if (ext_exist) {
				// XXX ideally we would support extension renumbering here
				ilog(LOG_WARN, "RTP header extension collision for MID (%u vs "
					"%u/'" STR_FORMAT "'), removing it in favour of MID",
					ext->id, ext_exist->id, STR_FMT(&ext_exist->name));
				t_hash_table_remove(media->extmap_ht, GUINT_TO_POINTER(ext_exist->id));
				if (ext_exist->id > 0 && ext_exist->id <= 14)
					media->extmap_a[ext_exist->id - 1] = NULL;
				t_queue_remove(&media->extmap, ext_exist); // XXX also not ideal
				rtp_extension_free(ext_exist);
			}

			new_ext = g_new(struct rtp_extension, 1);
			*new_ext = *ext;
		}
		else {
			unsigned int id = media_bundle_extmap_id(media);
			if (id == -1u) {
				ilog(LOG_WARN, "Out of IDs for RTP header extension");
				continue;
			}

			new_ext = g_new(struct rtp_extension, 1);
			*new_ext = media_rtp_ext_mid;
			new_ext->id = id;
		}

		new_ext->synthetic = true;
		new_ext->accepted = true;
		t_queue_push_tail(&media->extmap, new_ext);
		media_init_extmap(media, new_ext);
	}
}

__attribute__((nonnull(1, 2)))
static void monologue_bundle_offer(struct call_monologue *ml, const sdp_ng_flags *flags) {
	if (!flags->bundle_offer)
		return;

	ML_SET(ml, BUNDLE);

	// track PTs that appear in multiple medias
	g_auto(pt_media_ht) exclude_pt = pt_media_ht_new();

	struct call_media *bundle = NULL;

	// iterate all medias and set up bundle groups as requested
	for (unsigned int i = 0; i < ml->medias->len; i++) {
		__auto_type media = ml->medias->pdata[i];
		if (!media)
			continue;

		if (!media->endpoint_map)
			continue; // disabled stream

		// we should have a MID, but check anyway
		if (!media->media_id.len)
			continue;

		if (media->bundle) {
			// already bundled
			if (!bundle)
				bundle = media->bundle;
			continue;
		}

		// first media to bundle is the head
		if (!bundle)
			bundle = media;

		// set bundle group
		media->bundle = bundle;

		if (flags->bundle_require)
			MEDIA_SET(media, BUNDLE_ONLY);

		track_bundle_media_pt(media, exclude_pt);
	}

	// make sure MID is offered for all medias in a bundle
	monologue_bundle_mid(ml);
}

__attribute__((nonnull(1, 2)))
static void monologue_bundle_accept(struct call_monologue *ml, const sdp_ng_flags *flags) {
	if (!ML_ISSET(ml, BUNDLE))
		return;

	monologue_bundle_reset(ml);

	if (!t_hash_table_is_set(flags->bundles))
		return;

	// track PTs that appear in multiple medias
	g_auto(pt_media_ht) exclude_pt = pt_media_ht_new();

	// iterate all medias and set up bundle groups as requested
	for (unsigned int i = 0; i < ml->medias->len; i++) {
		__auto_type media = ml->medias->pdata[i];
		if (!media)
			continue;

		// set bundle group
		media->bundle = NULL;

		if (!media->media_id.len)
			continue;

		str *bundle_head = t_hash_table_lookup(flags->bundles, &media->media_id);
		if (!bundle_head)
			continue;

		__auto_type bundle = media->bundle = t_hash_table_lookup(ml->media_ids, bundle_head);
		if (!bundle) {
			ilog(LOG_WARN, "Tagged media '" STR_FORMAT "' from BUNDLE group "
					"doesn't exist",
					STR_FMT(bundle_head));
			continue;
		}

		// remember as accepted
		MEDIA_SET(media, BUNDLE_ONLY);

		track_bundle_media_pt(media, exclude_pt);
	}

	monologue_bundle_check_consistency(ml);
	monologue_bundle_check_heads(ml);
	monologue_bundle_set_fds(ml);
}

static bool media_open_ports(struct call_media *media) {
	struct endpoint_map *em = media->endpoint_map;
	const str *label = &media->call->callid;

	if (media->bundle && media->bundle != media && MEDIA_ISSET(media, BUNDLE_ONLY))
		return true; // no ports needed, will be shared from bundle head

	for (__auto_type l = em->intf_sfds.head; l; l = l->next) {
		struct sfd_intf_list *em_il = l->data;
		if (em_il->list.length)
			continue; // not empty, we can use these

		dbg_int("allocating stream_fds for %u ports", em->num_ports);
		MEDIA_CLEAR(media, PUBLIC);

		socket_port_q q = IQUEUE_INIT;
		if (em->wanted_port) {
			if (!get_specific_ports(&q, em->num_ports, em->wanted_port, em_il->local_intf, label))
				return false;
		}
		else if (!get_consecutive_ports(&q, em->num_ports, em_il->local_intf, label))
			return false;

		struct socket_port_link *spl;
		while ((spl = i_queue_pop_head(&q))) {
			set_tos(&spl->socket, media->call->tos);
			if (media->call->cpu_affinity >= 0) {
				if (socket_cpu_affinity(&spl->socket, media->call->cpu_affinity))
					ilog(LOG_ERR | LOG_FLAG_LIMIT, "Failed to set socket CPU "
							"affinity: %s", strerror(errno));
			}
			__auto_type sfd = stream_fd_new(spl, media->call, em_il->local_intf);
			t_queue_push_tail(&em_il->list, sfd); // not referenced
			stream_fd_inc(sfd);
			g_free(spl); // XXX eliminate this
		}
	}

	__assign_stream_fds(media, &media->endpoint_map->intf_sfds);

	return true;
}

static bool monologue_open_ports(struct call_monologue *ml) {
	for (unsigned int i = 0; i < ml->medias->len; i++) {
		__auto_type media = ml->medias->pdata[i];
		if (!media)
			continue;
		if (!media->endpoint_map)
			continue; // disabled media

		if (!media_open_ports(media))
			return false;
	}

	return true;
}

/**
 * Require the answer to contain exactly the same m= lines as the offer.
 *
 * Some answerers just leave out the media they don't support, instead of
 * rejecting it with a zero port (actually this is against RFC).
 *
 * Workadound such misbehaving answerers, by handling these medias as rejected,
 * so that the offerer gets them back with a zero port.
 *
 * Important, only the offerer's side gets disabled and nothing gets released,
 * because a later answer can still bring the media back (e.g. a final answer after
 * a provisional one, another branch, or a re-INVITE that goes elsewhere):
 *
 * - offerer's side: its endpoint maps keep the sockets, so the next answer
 *   with this media finds the same map again and the offerer gets the same port
 * - answerer's side: left untouched. Answers never re-attach its endpoint map,
 *   so disabling it would loose the media for any later answer on this branch.
 *
 * Medias present in the answer have been marked with an `update_iter`
 * of at least `answer_iter` (values only grow within a call).
 */
__attribute__((nonnull(1, 2)))
static void monologue_reject_unanswered_medias(struct call_monologue *sender_ml,
		struct call_monologue *receiver_ml, unsigned int answer_iter)
{
	for (unsigned int i = 0; i < sender_ml->medias->len; i++)
	{
		struct call_media *sender_media = sender_ml->medias->pdata[i];
		if (!sender_media || sender_media->update_iter >= answer_iter)
			continue;

		IQUEUE_FOREACH(&sender_media->media_subscriptions, ms)
		{
			struct call_media *receiver_media = ms->media;
			if (receiver_media->monologue != receiver_ml)
				continue;

			ilog(LOG_INFO, "Media #%u (" STR_FORMAT ") is missing in the answer, rejecting it (with media 0)",
					sender_media->index, STR_FMT(&sender_media->type));
			__disable_streams(receiver_media, receiver_media->streams.length);
			/* leave the sender untouched */
			break;
		}
	}
}

// Queued media includes a snapshot of the sink. Only retain it on an
// established, bidirectional plain RTP route with unchanged packetisation.
static bool dtx_refresh_media(const struct call_media *m, const str *direction) {
	return m->type_id == MT_AUDIO && proto_is(m->protocol, PROTO_RTP_AVP)
		&& MEDIA_ISSET(m, INITIALIZED) && MEDIA_ARESET2(m, SEND, RECV)
		&& !MEDIA_ISSET2(m, ICE, DTLS) && !MEDIA_ISSET2(m, SDES, AUDIO_PLAYER)
		&& !MEDIA_ISSET2(m, FAKE_SENDRECV, BLOCK_EGRESS) && !MEDIA_ISSET2(m, PTIME_OVERRIDE, UNIDIRECTIONAL)
		&& !MEDIA_ISSET2(m, ECHO, BLACKHOLE) && !m->bundle && !m->extmap.length
		&& !m->buffer_delay && !m->sp.sdes_params.length
		&& m->sp.protocol == m->protocol && !SP_ISSET(&m->sp, ICE)
		&& media_interface_matches(m, direction);
}

// Check the old route before applying the new SDP. For an answer the
// corresponding offer must also have qualified.
static bool dtx_refresh_route(const struct call_media *sender, const struct call_media *receiver,
		const struct stream_params *sp, const sdp_ng_flags *flags)
{
	const struct stream_params *prev = &sender->sp;
	return rtpe_config.dtx_delay_us && (flags->opmode == OP_OFFER ||
				(flags->opmode == OP_ANSWER && SP_ISSET(&receiver->sp, DTX_REFRESH)))
		&& dtx_refresh_media(sender, &sp->direction[0]) && dtx_refresh_media(receiver, &sp->direction[1])
		&& SP_ISSET(sp, SEND) && SP_ISSET(sp, RECV) && !SP_ISSET(sp, ICE)
		&& sp->rtp_endpoint.port && !is_addr_unspecified(&sp->rtp_endpoint.address)
		&& endpoint_eq(&prev->rtp_endpoint, &sp->rtp_endpoint)
		&& prev->protocol == sp->protocol && !sp->sdes_params.length
		&& prev->num_ports == sp->num_ports && SP_ISSET(prev, RTCP_MUX) == SP_ISSET(sp, RTCP_MUX)
		&& prev->ptime == sp->ptime && prev->maxptime == sp->maxptime
		&& !flags->ptime && !flags->rev_ptime && !flags->reset && !flags->new_branch
		&& (!flags->local_ports || !flags->local_ports->len)
		&& (!flags->from_local_ports || !flags->from_local_ports->len)
		&& (flags->ice_option == ICE_DEFAULT || flags->ice_option == ICE_REMOVE)
		&& !flags->bundle_offer && !flags->bundle_require && !flags->bundle_accept
		&& !flags->rtcp_mux_offer && !flags->rtcp_mux_require && !flags->rtcp_mux_demux
		&& !flags->rtcp_mux_accept && !flags->rtcp_mux_reject;
}

/* called with call->master_lock held in W */
int monologue_offer_answer(struct call_monologue *monologues[2], sdp_streams_q *streams,
		sdp_ng_flags *flags)
{
	struct call_media *receiver_media, *sender_media = NULL;
	struct endpoint_map *em;
	struct call_monologue *sender_ml = monologues[0];
	struct call_monologue *receiver_ml = monologues[1];
	unsigned int num_ports_this, num_ports_other;
	bool is_offer = (flags->opmode == OP_OFFER);
	unsigned int medias_offset = 0; /* media indexes offset for case with media manipulations */

	/* we must have a complete dialogue, even though the to-tag (monologue->tag)
	 * may not be known yet */
	if (!sender_ml) {
		ilog(LOG_ERROR, "Incomplete dialogue association");
		return -1;
	}

	__call_monologue_init_from_flags(sender_ml, receiver_ml, flags);

	if (flags->exclude_recording) {
		ML_SET(receiver_ml, NO_RECORDING);
		ML_SET(sender_ml, NO_RECORDING);
	}

	dbg_int("this=" STR_FORMAT " other="STR_FORMAT, STR_FMT(&receiver_ml->tag), STR_FMT(&sender_ml->tag));

	if (flags->opmode == OP_OFFER)
		ML_CLEAR(receiver_ml, FINAL_RESPONSE);
	else if (flags->opmode == OP_ANSWER && flags->message_type == SIP_REPLY && flags->code >= 200)
		ML_SET(sender_ml, FINAL_RESPONSE);
	else
		ML_CLEAR(sender_ml, FINAL_RESPONSE);

	g_auto(str_ht) mid_tracker_sender = str_ht_new();
	g_auto(str_ht) mid_tracker_receiver = str_ht_new();

	/* answerer's medias present in the answer get marked with (at least) this value */
	unsigned int answer_iter = ++sender_ml->call->update_iter;

	for (__auto_type sp_iter = streams->head; sp_iter; sp_iter = sp_iter->next) {
		struct stream_params *sp = sp_iter->data;
		dbg_int("processing media stream #%u", sp->index);
		assert(sp->index > 0);

		/**
		 * for an offer, a sequence in which sender_media->media_subscriptions.head medias are gotten by index, matters.
		 * This affects later the sequencing of medias, e.g. for subscribe requests.
		 */

		/* handling of media sessions level manipulations (media sessions remove) */
		if (is_offer && flags->sdp_media_remove[sp->type_id]) {
			sender_media = monologue_add_zero_media(sender_ml, sp, &num_ports_other, flags,
					mid_tracker_sender);
			medias_offset++;

			if (sender_media->logical_intf == NULL)
				goto error_intf;

			ilog(LOG_DEBUG, "Media type '" STR_FORMAT "' is to be removed by SDP manipulations.", STR_FMT(&sp->type));
			continue;
		}

		/* sender's side, get by index */
		sender_media = __get_media(sender_ml, sp, flags, 0, mid_tracker_sender);
		if (!sender_media)
			continue;
		sender_media->media_sdp_id = sp->media_sdp_id;

		/* keep it for future inconsistency checks (medias ignored/removed by the answerer) */
		sender_media->update_iter = answer_iter;

		/* receiver's side, try media subscriptions lookup, fall back to index-based lookup */
		receiver_media = NULL;
		IQUEUE_FOREACH(&sender_media->media_subscriptions, ms) {
			__auto_type r_media = ms->media;
			if (r_media->monologue != receiver_ml)
				continue;
			/* check type, it must match */
			if (str_cmp_str(&r_media->type, &sender_media->type))
				continue;
			/* check a=mid, it must match if present */
			if (sender_media->media_id.len && r_media->media_id.len
					&& str_cmp_str(&sender_media->media_id, &r_media->media_id))
				continue;
			/* found it */
			receiver_media = r_media;
			break;
		}
		if (!receiver_media) {
			ilog(LOG_DEBUG, "No matching media (index: %d) using subscription, just use an index.", sp->index);
			receiver_media = __get_media(receiver_ml, sp, flags, sp->index - medias_offset,
					mid_tracker_receiver);
			if (!receiver_media)
				continue;
		}
		receiver_media->media_sdp_id = sp->media_sdp_id;

		/* SDP parameters in "sp" are advertised by sender side.
		 * Parameters sent to receiver side may be overridden by
		 * what's in "flags". If this is an answer, or if we have talked to
		 * receiver's side before, then the structs will be populated with
		 * details already. */

		/* if medias still not subscribed to each other, do it now */
		g_auto(medias_q) old_medias = TYPED_GQUEUE_INIT;
		__auto_type ms = __subscribe_medias_both_ways(sender_media, receiver_media, is_offer, &old_medias);

		ms->attrs.transcoding = false;

		bool refresh = dtx_refresh_route(sender_media, receiver_media, sp, flags);

		media_init_from_flags(sender_media, flags);
		media_init_from_flags(receiver_media, flags);
		media_set_audio_player(sender_media, flags);
		media_set_echo(sender_media, flags);
		media_set_echo_reverse(receiver_media, flags);
		if (media_update_type(sender_media, sp))
			media_copy_type(receiver_media, sender_media);
		media_set_protocol(receiver_media, sender_media, sp, flags);
		if (flags->opmode == OP_OFFER) {
			media_update_media_id(sender_media, sp);
			media_copy_media_id(receiver_media, sender_media, flags);
		}
		else
			media_answer_media_id(sender_media, sp);
		media_update_label(receiver_media, flags, &sp->label);
		media_loop_protect(sp, sender_media);
		media_update_flags(sender_media, sp);
		media_update_crypto(sender_media, sp, flags);
		media_update_attrs(sender_media, sp);
		media_update_format(sender_media, sp);
		media_copy_format(receiver_media, sender_media);
		media_set_address_family(receiver_media, sender_media, flags);
		media_set_ptime(sender_media, sp, flags->rev_ptime, flags->ptime);
		media_set_ptime(receiver_media, sp, flags->ptime, flags->rev_ptime);
		media_update_extmap(sender_media, sp,
				flags->opmode == OP_OFFER ? media_extmap_accept : NULL, flags);
		media_set_extmap(receiver_media, &sender_media->extmap,
				flags->opmode == OP_OFFER ? media_extmap_strip_mask : media_extmap_strip, flags);

		if (flags->opmode == OP_OFFER) {
			ilog(LOG_DEBUG, "Setting media recording slots to %d/%d",
					flags->media_rec_slot_offer, flags->media_rec_slot_answer);
			sender_media->media_rec_slot = flags->media_rec_slot_offer;
			receiver_media->media_rec_slot = flags->media_rec_slot_answer;
		}

		if (refresh && dtx_refresh_media(sender_media, &sp->direction[0])
				&& dtx_refresh_media(receiver_media, &sp->direction[1]))
			SP_SET(sp, DTX_REFRESH);
		codecs_offer_answer(receiver_media, sender_media, sp, flags);

		/* send and recv are from our POV */
		bf_copy_same(&receiver_media->media_flags, &sp->sp_flags,
				SP_FLAG_SEND | SP_FLAG_RECV);
		bf_copy(&sender_media->media_flags, MEDIA_FLAG_RECV, &sp->sp_flags, SP_FLAG_SEND);
		bf_copy(&sender_media->media_flags, MEDIA_FLAG_SEND, &sp->sp_flags, SP_FLAG_RECV);

		if (sp->rtp_endpoint.port) {
			/* DTLS stuff */
			__dtls_logic(flags, sender_media, sp);

			/* control rtcp-mux */
			__rtcp_mux_logic(flags, receiver_media, sender_media);

			/* SDES and DTLS */
			__generate_crypto(flags, receiver_media, sender_media);

			/* set `a=setup:` for the message media type */
			if (sender_media->type_id == MT_MESSAGE) {
				/* not from our POV, but from POV of media sent further to destination */
				bf_copy(&receiver_media->media_flags, MEDIA_FLAG_SETUP_ACTIVE,
						&sp->sp_flags, SP_FLAG_SETUP_ACTIVE);
				bf_copy(&receiver_media->media_flags, MEDIA_FLAG_SETUP_PASSIVE,
						&sp->sp_flags, SP_FLAG_SETUP_PASSIVE);
			}
		}

		if (receiver_media->desired_family->af == AF_INET) {
			if (flags->opmode == OP_OFFER) {
				CALL_SET(receiver_media->call, IPV4_OFFER);
			} else if (flags->opmode == OP_ANSWER) {
				CALL_SET(receiver_media->call, IPV4_ANSWER);
			}
		} else if (receiver_media->desired_family->af == AF_INET6) {
			if (flags->opmode == OP_OFFER) {
				CALL_SET(receiver_media->call, IPV6_OFFER);
			} else if (flags->opmode == OP_ANSWER) {
				CALL_SET(receiver_media->call, IPV6_ANSWER);
			}
		}

		num_ports_this = proto_num_ports(sp->num_ports, receiver_media, flags,
				flags->rtcp_mux_require ? true : false);
		num_ports_other = proto_num_ports(sp->num_ports, sender_media, flags,
				(flags->rtcp_mux_demux || flags->rtcp_mux_accept) ? true : false);

		/* local interface selection */
		__init_interface(receiver_media, &sp->direction[1], num_ports_this);
		__init_interface(sender_media, &sp->direction[0], num_ports_other);

		if (receiver_media->logical_intf == NULL || sender_media->logical_intf == NULL) {
			goto error_intf;
		}

		/* ICE stuff - must come after interface and address family selection */
		ice_accept(flags, sender_media, sp);
		ice_set_options(flags, receiver_media, MEDIA_ISSET(sender_media, ICE));
		ice_passthrough(sender_media, receiver_media, flags);

		/* we now know what's being advertised by the other side */
		MEDIA_SET(sender_media, INITIALIZED);


		if (!sp->rtp_endpoint.port) {
			/* Zero port: stream has been rejected.
			 * RFC 3264, chapter 6:
			 * If a stream is rejected, the offerer and answerer MUST NOT
			 * generate media (or RTCP packets) for that stream. */
			__disable_streams(receiver_media, num_ports_this);
			__disable_streams(sender_media, num_ports_other);
			continue;
		}
		if (is_addr_unspecified(&sp->rtp_endpoint.address) && !MEDIA_ISSET(sender_media, TRICKLE_ICE)) {
			/* Zero endpoint address, equivalent to setting the media stream
			 * to sendonly or inactive */
			MEDIA_CLEAR(receiver_media, RECV);
			MEDIA_CLEAR(sender_media, SEND);
		}


		/* get that many ports for each side, and one packet stream for each port, then
		 * assign the ports to the streams */
		em = __get_endpoint_map(receiver_media, num_ports_this, &sp->rtp_endpoint, flags,
				sender_media->bundle ? true : false);
		if (!em)
			goto error_ports;

		if (flags->disable_jb && receiver_media->call)
			CALL_SET(receiver_media->call, DISABLE_JB);

		__num_media_streams(receiver_media, num_ports_this);

		if (__num_media_streams(sender_media, num_ports_other)) {
			/* new streams created on OTHER side. normally only happens in
			 * initial offer. create a wildcard endpoint_map to be filled in
			 * when the answer comes. */
			if (!__wildcard_endpoint_map(sender_media, num_ports_other))
				goto error_ports;
		}

		__endpoint_map_want_port(sender_media->endpoint_map, flags->from_local_ports, sp->index - 1);

		update_init_subscribers(sender_media, sp, flags, flags->opmode);
		__update_init_medias(&old_medias, flags->opmode);

		sdp_sp_move(&sender_media->sp, sp);
	}

	/* make sure to keep media 0 for those medias simply removed from SDP answer by answerer */
	if (flags->opmode == OP_ANSWER)
		monologue_reject_unanswered_medias(sender_ml, receiver_ml, answer_iter);

	monologue_bundle_accept(sender_ml, flags);
	if (flags->opmode == OP_OFFER)
		monologue_bundle_offer(receiver_ml, flags);
	monologue_bundle_check_consistency(receiver_ml);
	monologue_bundle_check_heads(receiver_ml);

	if (!monologue_open_ports(receiver_ml))
		goto error_ports;
	if (!monologue_open_ports(sender_ml))
		goto error_ports;

	monologue_bundle_set_fds(receiver_ml);
	monologue_bundle_set_sinks(sender_ml);
	monologue_bundle_set_sinks(receiver_ml);

	monologue_media_start(sender_ml);
	monologue_media_start(receiver_ml);

	// set ipv4/ipv6/mixed media stats
	statistics_update_ip46_inc_dec(receiver_ml->call, CMC_INCREMENT);

	return 0;

error_ports:
	ilog(LOG_ERR, "Error allocating media ports");
	return ERROR_NO_FREE_PORTS;

error_intf:
	ilog(LOG_ERR, "Error finding logical interface with free ports");
	return ERROR_NO_FREE_LOGS;
}


void media_subscriptions_clear(subscription_q *q) {
	i_queue_clear_full(q, media_subscription_free);
}


__attribute__((nonnull(1, 2, 3, 4)))
static inline void __remove_sub_link_store(struct call_media *which, struct media_subscription *ms,
		struct call_media *from, struct media_subscription *rev_ms,
		subscription_store_ht ht, const sdp_ng_flags *flags)
{
	ilog(LOG_DEBUG, "Unsubscribing media with monologue tag '" STR_FORMAT_M "' (index: %d) "
			"from media with monologue tag '" STR_FORMAT_M "' (index: %d)",
			STR_FMT_M(&which->monologue->tag), which->index,
			STR_FMT_M(&from->monologue->tag), from->index);

	i_queue_delete(&which->media_subscriptions, ms);
	i_queue_delete(&from->media_subscribers, rev_ms);

	t_hash_table_remove(which->media_subscriptions_ht, ms->media);
	t_hash_table_remove(from->media_subscribers_ht, rev_ms->media);

	g_free(ms);

	if (t_hash_table_is_set(ht))
		t_hash_table_insert(ht, from, rev_ms);
	else
		g_free(rev_ms);
}


__attribute__((nonnull(1, 2)))
static inline void __unsubscribe_media_link_store(struct call_media *which, struct media_subscription *ms,
		subscription_store_ht ht)
{
	__remove_sub_link_store(which, ms, ms->media, ms->reverse, ht, NULL);
}

__attribute__((nonnull(1, 2)))
static inline void __unsubscribe_subscriber_media_link(struct call_media *from, struct media_subscription *rev_ms,
		const sdp_ng_flags *flags)
{
	__remove_sub_link_store(rev_ms->media, rev_ms->reverse, from, rev_ms, subscription_store_ht_null(), flags);
}

__attribute__((nonnull(1, 2)))
static void __unsubscribe_media_link(struct call_media *which, struct media_subscription *ms,
		const sdp_ng_flags *flags)
{
	__remove_sub_link_store(which, ms, ms->media, ms->reverse, subscription_store_ht_null(), flags);
}

/**
 * Unsubscribe one particular media subscriber from this call media.
 */
bool unsubscribe_media(struct call_media *which, struct call_media *from)
{
	if (!t_hash_table_is_set(which->media_subscriptions_ht)
			|| !t_hash_table_is_set(from->media_subscribers_ht))
		return true; // can happen during shutdown

	struct media_subscription *ms = t_hash_table_lookup(which->media_subscriptions_ht, from);

	if (!ms) {
		ilog(LOG_DEBUG, "Media with monologue tag '" STR_FORMAT_M "' (index: %d) "
				"is not subscribed to media with monologue tag '" STR_FORMAT_M "' "
				"(index: %d). Cannot remove this media subscriber.",
				STR_FMT_M(&which->monologue->tag), which->index,
				STR_FMT_M(&from->monologue->tag), from->index);

		return false;
	}

	__unsubscribe_media_link(which, ms, NULL);
	return true;
}
/**
 * Deletes all offer/answer media subscriptions.
 */
__attribute__((nonnull(1, 2)))
static void __unsubscribe_all_offer_answer_medias(struct call_media *cm, medias_q *medias) {
	IQUEUE_FOREACH_SAFE(&cm->media_subscribers, ms) {
		if (!ms->attrs.offer_answer)
			continue;

		struct call_media *other_cm = ms->media;

		t_queue_push_tail(medias, other_cm);

		unsubscribe_media(other_cm, cm);
		unsubscribe_media(cm, other_cm);
	}
}

__attribute__((nonnull(1)))
INLINE void __unsubscribe_media_from_all(struct call_media *media, subscription_store_ht ht)
{
	IQUEUE_FOREACH_SAFE(&media->media_subscriptions, subscription)
		__unsubscribe_media_link_store(media, subscription, ht);
}

__attribute__((nonnull(1)))
INLINE void __unsubscribe_all_from_media(struct call_media *media)
{
	while (media->media_subscribers.head)
		__unsubscribe_subscriber_media_link(media, media->media_subscribers.head, NULL);
}

__attribute__((nonnull(1)))
INLINE void unsubscribe_media_from_all(struct call_media *media)
{
	__unsubscribe_media_from_all(media, subscription_store_ht_null());
}

__attribute__((nonnull(1)))
INLINE void unsubscribe_all_from_media(struct call_media *media)
{
	__unsubscribe_all_from_media(media);
}

__attribute__((nonnull(1)))
INLINE void __unsubscribe_monologue_from_all(struct call_monologue *ml, subscription_store_ht ht)
{
	for (unsigned int i = 0; i < ml->medias->len; i++)
	{
		struct call_media *media = ml->medias->pdata[i];
		if (!media)
			continue;

		__unsubscribe_media_from_all(media, ht);
	}
}

__attribute__((nonnull(1)))
INLINE void __unsubscribe_all_from_monologue(struct call_monologue *ml)
{
	for (unsigned int i = 0; i < ml->medias->len; i++)
	{
		struct call_media *media = ml->medias->pdata[i];
		if (!media)
			continue;

		__unsubscribe_all_from_media(media);
	}
}

void unsubscribe_monologue_from_all(struct call_monologue *ml) {
	__unsubscribe_monologue_from_all(ml, subscription_store_ht_null());
}

void unsubscribe_all_from_monologue(struct call_monologue *ml) {
	__unsubscribe_all_from_monologue(ml);
}


// XXX consolidate with __unsubscribe_all_offer_answer_medias etc
__attribute__((nonnull(1, 2, 5)))
static bool __media_do_unsubscribe(struct call_media *media,
		subscription_q *subs,
		enum ng_opmode opmode, const char *reason,
		void (*unsub_fn)(struct call_media *, struct media_subscription *, const sdp_ng_flags *),
		bool (*check)(struct media_subscription *, struct call_monologue *),
		struct call_monologue *check_arg)
{
	bool ret = false;

	IQUEUE_FOREACH_SAFE(subs, ms) {
		if (check && !check(ms, check_arg))
			continue;

		__auto_type other = ms->media;

		__media_unconfirm(media, reason);
		unsub_fn(media, ms, NULL);
		update_init_subscribers(other, NULL, NULL, opmode);

		codec_update_media_source_handlers(other, .reset_transcoding = true);
		codec_update_media_handlers(other);

		ret = true;
	}

	return ret;
}


__attribute__((nonnull(1, 4)))
static bool media_do_unsubscribe_subscriptions(struct call_media *media,
		enum ng_opmode opmode, const char *reason,
		bool (*check)(struct media_subscription *, struct call_monologue *),
		struct call_monologue *check_arg)
{
	return __media_do_unsubscribe(media, &media->media_subscriptions,
			opmode, reason, __unsubscribe_media_link, check, check_arg);
}


__attribute__((nonnull(1, 4)))
static bool media_do_unsubscribe_subscribers(struct call_media *media,
		enum ng_opmode opmode, const char *reason,
		bool (*check)(struct media_subscription *, struct call_monologue *),
		struct call_monologue *check_arg)
{
	return __media_do_unsubscribe(media, &media->media_subscribers,
			opmode, reason, __unsubscribe_subscriber_media_link, check, check_arg);
}



/**
 * Check whether this monologue medias are subscribed to a single other monologue medias.
 */
struct call_monologue *ml_medias_subscribed_to_single_ml(struct call_monologue *ml) {
	/* detect monologues multiplicity */
	struct call_monologue *return_ml = NULL;
	for (unsigned int i = 0; i < ml->medias->len; i++)
	{
		struct call_media *media = ml->medias->pdata[i];
		if (!media)
			continue;
		IQUEUE_FOREACH(&media->media_subscriptions, ms) {
			if (!return_ml)
				return_ml = ms->monologue;
			else if (ms->monologue != return_ml)
				return NULL;
		}
	}
	return return_ml;
}
struct media_subscription *add_media_subscription(struct call_media *which, struct call_media *to,
		const struct sink_attrs *attrs)
{
	struct media_subscription *ret;

	if ((ret = t_hash_table_lookup(which->media_subscriptions_ht, to))) {
		ilog(LOG_DEBUG, "Media with monologue tag '" STR_FORMAT_M "' (index: %d) is already subscribed"
				" to media with monologue tag '" STR_FORMAT_M "' (index: %d)",
				STR_FMT_M(&which->monologue->tag), which->index,
				STR_FMT_M(&to->monologue->tag), to->index);
		return ret;
	}

	ilog(LOG_DEBUG, "Subscribing media with monologue tag '" STR_FORMAT_M "' (index: %d) "
			"to media with monologue tag '" STR_FORMAT_M "' (index: %d)",
			STR_FMT_M(&which->monologue->tag), which->index,
			STR_FMT_M(&to->monologue->tag), to->index);

	struct media_subscription *which_ms = g_new0(__typeof(*which_ms), 1);
	struct media_subscription *to_rev_ms = g_new0(__typeof(*to_rev_ms), 1);

	which_ms->media = to;
	to_rev_ms->media = which;

	which_ms->monologue = to->monologue;
	to_rev_ms->monologue = which->monologue;

	/* preserve attributes if they were present previously */
	if (attrs) {
		which_ms->attrs = *attrs;
		to_rev_ms->attrs = *attrs;
	}

	/* keep offer-answer subscriptions first in the list */
	if (!attrs || !attrs->offer_answer) {
		i_queue_push_tail(&which->media_subscriptions, which_ms);
		i_queue_push_tail(&to->media_subscribers, to_rev_ms);
		which_ms->reverse = to_rev_ms;
		to_rev_ms->reverse = which_ms;
	} else {
		i_queue_push_head(&which->media_subscriptions, which_ms);
		i_queue_push_head(&to->media_subscribers, to_rev_ms);
		which_ms->reverse = to_rev_ms;
		to_rev_ms->reverse = which_ms;
	}

	t_hash_table_insert(which->media_subscriptions_ht, to, which_ms);
	t_hash_table_insert(to->media_subscribers_ht, which, to_rev_ms);

	return to_rev_ms;
}
/**
 * Subscribe medias to each other.
 * Returns B's subscription to A, i.e. the same as
 * call_get_media_subscription(B->media_subscribers_ht, A) would return.
 */
static struct media_subscription *__subscribe_medias_both_ways(struct call_media *a, struct call_media *b,
		bool is_offer, medias_q *medias)
{
	/* retrieve previous subscriptions to retain attributes */
	struct media_subscription *a_ms = call_get_media_subscription(a->media_subscriptions_ht, b);
	struct media_subscription *b_ms = call_get_media_subscription(b->media_subscriptions_ht, a);

	/* copy out attributes */
	struct sink_attrs a_attrs = {0,};
	struct sink_attrs b_attrs = {0,};

	if (a_ms)
		a_attrs = a_ms->attrs;
	if (b_ms)
		b_attrs = b_ms->attrs;

	/* override/reset some attributes */
	a_attrs.offer_answer = b_attrs.offer_answer = true;
	a_attrs.egress = b_attrs.egress = false;
	a_attrs.rtcp_only = b_attrs.rtcp_only = false;

	/* Release existing subscriptions both ways.
	 * But leave those for SDP offer, if there are any,
	 * because can be a branched offer. */
	if (!is_offer)
		__unsubscribe_all_offer_answer_medias(a, medias);
	__unsubscribe_all_offer_answer_medias(b, medias);

	/* (re)create, preserving existing attributes if there have been any */
	add_media_subscription(b, a, &b_attrs);
	return add_media_subscription(a, b, &a_attrs);
}

/**
 * Retrieve existing media subscriptions for a call monologue.
 * Checks if given media is in subscriptions/subscribers HT of opposite media.
 */
struct media_subscription *call_get_media_subscription(subscription_ht ht, struct call_media * cm) {
	return t_hash_table_lookup(ht, cm);
}

/**
 * Retrieve top most media subscription of given media.
 */
struct media_subscription *call_media_get_top_ms(struct call_media *cm) {
	return cm->media_subscriptions.head;
}

/**
 * Retrieve top most media subscription of top media for a given call monologue.
 * It's useful for offer/answer model cases,
 * where most of cases single-to-single subscription model is used.
 */
struct media_subscription *call_ml_get_top_ms(struct call_monologue *ml) {
	for (int i = 0; i < ml->medias->len; i++)
	{
		struct call_media * media = ml->medias->pdata[i];
		if (!media)
			continue;
		__auto_type subscription = media->media_subscriptions.head;
		if (subscription)
			return subscription;
	}
	return NULL;
}

/**
 * Checks if any present audio medias are sendonly/inactive.
 * Should only be used when medias are already initialized with flags.
 */
bool call_ml_sendonly_inactive(struct call_monologue *ml) {
	for (int i = 0; i < ml->medias->len; i++)
	{
		struct call_media * media = ml->medias->pdata[i];
		if (!media || media->type_id != MT_AUDIO)
			continue;
		/* sendonly media for rtpengine means: receive from this media, but don't send to it
		 * sendonly: !MEDIA_ISSET(media, SEND) && MEDIA_ISSET(media, RECV)
		 * inactive: !MEDIA_ISSET(media, SEND) && !MEDIA_ISSET(media, RECV)
		 */
		if (!MEDIA_ISSET(media, SEND)) {
			if (!MEDIA_ISSET(media, RECV))
				ilog(LOG_DEBUG, "Coming SDP offer puts on hold using inactive type.");
			else
				ilog(LOG_DEBUG, "Coming SDP offer puts on hold using sendonly type.");
			return true;
		}
	}
	return false;
}

/* called with call->master_lock held in W */
__attribute__((nonnull(1, 2, 3)))
bool monologue_publish(struct call_monologue *ml, sdp_streams_q *streams, sdp_ng_flags *flags) {
	__call_monologue_init_from_flags(ml, NULL, flags);

	if (flags->exclude_recording)
		ML_SET(ml, NO_RECORDING);

	g_auto(str_ht) mid_tracker = str_ht_new();

	for (__auto_type l = streams->head; l; l = l->next) {
		struct stream_params *sp = l->data;
		struct call_media *media = __get_media(ml, sp, flags, 0, mid_tracker);
		if (!media)
			continue;

		media_init_from_flags(media, flags);
		media_set_audio_player(media, flags);
		media_update_type(media, sp);
		media_update_protocol(media, sp);
		media_update_media_id(media, sp);
		media_update_label(media, flags, &sp->label);
		media_loop_protect(sp, media);
		media_update_flags(media, sp);
		media_update_crypto(media, sp, flags);
		media_update_attrs(media, sp);
		media_update_format(media, sp);
		media_set_ptime(media, sp, flags->ptime, 0);
		media_update_extmap(media, sp, media_extmap_accept, flags);

		codec_store_populate(&media->codecs, &sp->codecs,
				.allow_asymmetric = !!flags->allow_asymmetric_codecs);
		if (codec_store_accept_one(&media->codecs, &flags->codec_accept, !!flags->accept_any))
			return false;

		// we can definitely receive if needed
		bf_copy(&media->media_flags, MEDIA_FLAG_RECV, &sp->sp_flags, SP_FLAG_SEND);
		// and also send if so desired
		if (flags->bidirectional)
			bf_copy(&media->media_flags, MEDIA_FLAG_SEND, &sp->sp_flags, SP_FLAG_RECV);

		if (sp->rtp_endpoint.port) {
			__dtls_logic(flags, media, sp);
			__generate_crypto(flags, media, NULL);
		}

		unsigned int num_ports = proto_num_ports(sp->num_ports, media, flags, true);

		/* local interface selection */
		__init_interface(media, &flags->interface, num_ports);

		if (media->logical_intf == NULL)
			return false;

		ice_accept(flags, media, sp);

		MEDIA_SET(media, INITIALIZED);

		if (!sp->rtp_endpoint.port) {
			/* Zero port: stream has been rejected.
			 * RFC 3264, chapter 6:
			 * If a stream is rejected, the offerer and answerer MUST NOT
			 * generate media (or RTCP packets) for that stream. */
			__disable_streams(media, num_ports);
			continue;
		}

		struct endpoint_map *em = __get_endpoint_map(media, num_ports, NULL, flags, true);
		if (!em)
			goto error_ports;

		__num_media_streams(media, num_ports);

		rtp_payload_type *pref_dest_codec = NULL;
		g_auto(supp_ht) supplemental_sinks;
		check_codec_list(&supplemental_sinks, &pref_dest_codec, media);

		media_make_audio_player(media, pref_dest_codec, flags);

		update_init_subscribers(media, sp, flags, flags->opmode);

		codec_update_media_source_handlers(media, .flags = flags);
		codec_update_media_handlers(media);

		audio_player_activate(media);

		sdp_sp_move(&media->sp, sp);
	}

	if (!monologue_open_ports(ml))
		goto error_ports;

	monologue_bundle_accept(ml, flags);

	monologue_bundle_set_sinks(ml);

	monologue_media_start(ml);

	return true;

error_ports:
	ilog(LOG_ERR, "Error allocating media ports");
	return false;
}

/* called with call->master_lock held in W */
__attribute__((nonnull(1, 2, 3)))
static bool monologue_subscribe_request1(struct call_media *src_media, struct call_monologue *dst_ml,
		sdp_ng_flags *flags, subscription_store_ht ht)
{
	unsigned int idx_diff = 0, rev_idx_diff = 0;
	g_auto(str_ht) mid_tracker_dst = str_ht_new();
	g_auto(str_ht) mid_tracker_src = str_ht_new();

	struct stream_params *sp = &src_media->sp;

	// check if we have a matching existing subscription
	struct call_media *dst_media = NULL;
	__auto_type ms = t_hash_table_lookup(ht, src_media);
	if (ms)
		dst_media = ms->media;
	if (!dst_media) {
		if (flags->mix) {
			// find existing matching media
			for (unsigned int i = 0; i < dst_ml->medias->len; i++) {
				struct call_media *m = dst_ml->medias->pdata[i];
				if (!m)
					continue;
				if (m->type_id != src_media->type_id)
					continue;
				if (str_cmp_str(&m->type, &src_media->type))
					continue;
				dst_media = m;
				break;
			}
		}
		if (!dst_media) {
			// new media needed
			dst_media = call_get_media(dst_ml, &src_media->type, src_media->type_id,
					NULL, false, dst_ml->medias->len + 1, mid_tracker_dst);
		}
		if (!dst_media)
			return false;
	}

	/* subscribe dst_ml (subscriber) to src_ml, don't forget to carry the egress flag, if required */
	add_media_subscription(dst_media, src_media, &(struct sink_attrs) { .egress = !!flags->egress });
	/* mirroring, so vice-versa: src_media gets subscribed to dst_media (subscriber) */
	if (flags->rtcp_mirror)
		add_media_subscription(src_media, dst_media,
			&(struct sink_attrs) { .egress = !!flags->egress, .rtcp_only = true });

	// track media index difference if one ml is subscribed to multiple other mls
	if (idx_diff == 0 && dst_media->index > src_media->index)
		idx_diff = dst_media->index - src_media->index;
	if (rev_idx_diff == 0 && src_media->index > dst_media->index)
		rev_idx_diff = src_media->index - dst_media->index;

	media_init_from_flags(src_media, flags);
	media_init_from_flags(dst_media, flags);
	media_set_audio_player(dst_media, flags);
	media_set_echo(src_media, flags);
	media_set_echo_reverse(dst_media, flags);
	media_set_siprec_label(dst_media, flags, src_media->unique_id);
	media_update_label(dst_media, flags, &src_media->label);
	media_update_type(dst_media, sp);
	media_set_protocol(dst_media, src_media, sp, flags);
	media_gen_media_id(dst_media, flags);
	media_update_flags(dst_media, sp);
	media_update_crypto(dst_media, sp, flags);
	media_copy_format(dst_media, src_media);
	media_set_address_family(dst_media, src_media, flags);
	media_set_ptime(src_media, sp, flags->rev_ptime, flags->ptime);
	media_set_ptime(dst_media, sp, flags->ptime, flags->rev_ptime);
	media_set_extmap(dst_media, &src_media->extmap, media_extmap_strip, flags);

	codec_store_populate(&dst_media->codecs, &src_media->codecs,
			.allow_asymmetric = !!flags->allow_asymmetric_codecs);
	codec_store_strip(&dst_media->codecs, &flags->codec_strip, flags->codec_except);
	codec_store_strip(&dst_media->codecs, &flags->codec_consume, flags->codec_except);
	codec_store_strip(&dst_media->codecs, &flags->codec_mask, flags->codec_except);
	codec_store_offer(&dst_media->codecs, &flags->codec_offer, &sp->codecs);
	codec_store_transcode(&dst_media->codecs, &flags->codec_transcode, &sp->codecs);
	codec_store_synthesise(&dst_media->codecs, &src_media->codecs);

	codec_handlers_update(dst_media, src_media, .flags = flags, .sp = sp,
			.allow_asymmetric = !!flags->allow_asymmetric_codecs);

	if (!flags->inactive)
		bf_copy(&dst_media->media_flags, MEDIA_FLAG_SEND, &src_media->media_flags, SP_FLAG_RECV);
	else
		MEDIA_CLEAR(dst_media, SEND);

	if (flags->bidirectional)
		bf_copy(&dst_media->media_flags, MEDIA_FLAG_RECV, &src_media->media_flags, SP_FLAG_SEND);
	else
		MEDIA_CLEAR(dst_media, RECV);

	__rtcp_mux_set(flags, dst_media);
	__generate_crypto(flags, dst_media, src_media);

	unsigned int num_ports = proto_num_ports(sp->num_ports, dst_media, flags, false);

	// interface selection
	__init_interface(dst_media, &flags->interface, num_ports);
	if (dst_media->logical_intf == NULL)
		return false;

	ice_set_options(flags, dst_media, MEDIA_ISSET(src_media, ICE));

	struct endpoint_map *em = __get_endpoint_map(dst_media, num_ports, NULL, flags, true);
	if (!em)
		return false;

	__num_media_streams(dst_media, num_ports);

	if (!__init_streams(dst_media, NULL, flags))
		return false;

	update_init_subscribers(src_media, NULL, NULL, flags->opmode);

	return true;
}

/* called with call->master_lock held in W */
__attribute__((nonnull(1, 2, 3)))
bool monologue_subscribe_request(const medias_q *medias, struct call_monologue *dst_ml, sdp_ng_flags *flags) {
	g_auto(subscription_store_ht) ht = subscription_store_ht_new();

	__unsubscribe_monologue_from_all(dst_ml, ht);
	__call_monologue_init_from_flags(dst_ml, NULL, flags);

	for (auto_iter(l, medias->head); l; l = l->next) {
		struct call_media *src_media = l->data;
		if (!src_media)
			continue;

		bool ret = monologue_subscribe_request1(src_media, dst_ml, flags, ht);
		if (!ret)
			return false;
	}

	monologue_bundle_offer(dst_ml, flags);
	monologue_bundle_check_consistency(dst_ml);
	monologue_bundle_check_heads(dst_ml);

	if (!monologue_open_ports(dst_ml)) {
		ilog(LOG_ERR, "Error allocating media ports");
		return false;
	}

	monologue_bundle_set_fds(dst_ml);
	monologue_bundle_set_sinks(dst_ml);

	monologue_media_start(dst_ml);

	return true;
}

/* called with call->master_lock held in W */
__attribute__((nonnull(1, 2, 3)))
bool monologue_subscribe_answer(struct call_monologue *dst_ml, sdp_ng_flags *flags, sdp_streams_q *streams) {
	struct media_subscription *rev_ms = NULL;
	g_auto(str_ht) mid_tracker = str_ht_new();

	for (__auto_type l = streams->head; l; l = l->next)
	{
		struct stream_params *sp = l->data;
		struct call_media *dst_media = __get_media(dst_ml, sp, flags, 0, mid_tracker);

		if (!dst_media)
			continue;

		/* set src_media based on subscription (assuming it is one-to-one)
		 * TODO: this should probably be reworked to support one-to-multi subscriptions.
		 */
		__auto_type ms = dst_media->media_subscriptions.head;
		if (!ms)
			continue;
		struct call_media *src_media = ms->media;

		rev_ms = call_get_media_subscription(src_media->media_subscribers_ht, dst_media);
		if (rev_ms)
			rev_ms->attrs.transcoding = false;

		media_init_from_flags(dst_media, flags);
		media_set_audio_player(dst_media, flags);
		media_update_protocol(dst_media, sp);
		media_answer_media_id(dst_media, sp);
		media_loop_protect(sp, dst_media);
		media_update_flags(dst_media, sp);
		media_update_crypto(dst_media, sp, flags);
		media_update_format(dst_media, sp);
		media_set_ptime(dst_media, sp, flags->ptime, 0);
		media_update_extmap(dst_media, sp, NULL, flags);

		if (flags->allow_transcoding) {
			codec_store_populate(&dst_media->codecs, &sp->codecs,
					.codec_set = flags->codec_set,
					.answer_cs = &src_media->codecs,
					.allow_asymmetric = !!flags->allow_asymmetric_codecs);
			codec_store_strip(&dst_media->codecs, &flags->codec_strip, flags->codec_except);
			codec_store_offer(&dst_media->codecs, &flags->codec_offer, &sp->codecs);
		} else {
			codec_store_populate(&dst_media->codecs, &sp->codecs,
					.answer_cs = &src_media->codecs,
					.allow_asymmetric = !!flags->allow_asymmetric_codecs);
			if (!codec_store_is_full_answer(&src_media->codecs, &dst_media->codecs))
				return false;
		}

		codec_handlers_update(src_media, dst_media, .flags = flags,
				.allow_asymmetric = !!flags->allow_asymmetric_codecs);
		codec_handlers_update(dst_media, src_media, .flags = flags, .sp = sp,
				.allow_asymmetric = !!flags->allow_asymmetric_codecs,
				.reset_transcoding = true);

		if (flags->early_media)
			audio_player_activate(dst_media);

		__dtls_logic(flags, dst_media, sp);

		if (!__init_streams(dst_media, sp, flags))
			return false;

		MEDIA_CLEAR(dst_media, RECV);
		bf_copy(&dst_media->media_flags, MEDIA_FLAG_SEND, &sp->sp_flags, SP_FLAG_RECV);

		/* TODO: check answer SDP parameters */
		MEDIA_SET(dst_media, INITIALIZED);

		update_init_subscribers(dst_media, sp, flags, flags->opmode);
		update_init_subscribers(src_media, NULL, NULL, flags->opmode);

		__media_unconfirm(dst_media, "subscribe answer event");
		__media_unconfirm(src_media, "subscribe answer event");

		sdp_sp_move(&dst_media->sp, sp);

		codec_update_media_source_handlers(dst_media, .flags = flags);
		codec_update_media_source_handlers(src_media);
		codec_update_media_handlers(src_media);
		codec_update_media_handlers(dst_media);
	}

	monologue_media_start(dst_ml);

	return true;
}


__attribute__((nonnull(1)))
static bool do_unsub_ml_only(struct media_subscription *ms, struct call_monologue *ml) {
	return !ml || ms->monologue == ml;
}


__attribute__((nonnull(1)))
static bool do_unsub_ml_not_offer_answer(struct media_subscription *ms, struct call_monologue *ml) {
	return !ms->attrs.offer_answer && ms->monologue == ml;
}


/* called with call->master_lock held in W */
__attribute__((nonnull(1, 3, 4)))
static bool __monologue_unsubscribe(struct call_monologue *dst_ml, struct call_monologue *src_ml,
		sdp_ng_flags *flags,
		bool (*check)(struct media_subscription *, struct call_monologue *))
{
	bool ok = false;

	for (unsigned int i = 0; i < dst_ml->medias->len; i++)
	{
		struct call_media *media = dst_ml->medias->pdata[i];
		if (!media)
			continue;

		__media_unconfirm(media, "media unsubscribe");

		ok |= media_do_unsubscribe_subscriptions(media, flags->opmode, "media unsubscribe",
				check, src_ml);

		if (flags->bidirectional)
			ok |= media_do_unsubscribe_subscribers(media, flags->opmode, "media unsubscribe",
					check, src_ml);

		codec_update_media_source_handlers(media, .flags = flags, .reset_transcoding = true);
		update_init_subscribers(media, NULL, NULL, flags->opmode);
		codec_update_media_handlers(media);
	}

	return ok;
}

/* called with call->master_lock held in W */
bool monologue_unsubscribe(struct call_monologue *dst_ml, struct call_monologue *src_ml, sdp_ng_flags *flags) {
	bool ok = __monologue_unsubscribe(dst_ml, src_ml, flags, do_unsub_ml_only);

	if (!src_ml)
		monologue_destroy(dst_ml);

	return ok;
}

/**
 * Removes the subscriptions from the given source other than offer/answer ones,
 * mirroring `inject start`, which refuses only an existing offer/answer subscription.
 * Called with call->master_lock held in W
 */
bool monologue_inject_stop(struct call_monologue *dst_ml, struct call_monologue *src_ml, sdp_ng_flags *flags) {
	return __monologue_unsubscribe(dst_ml, src_ml, flags, do_unsub_ml_not_offer_answer);
}


bool media_has_inject_subscriptions(const struct call_media *media) {
	IQUEUE_FOREACH(&media->media_subscriptions, ms) {
		if (ms->attrs.inject)
			return true;
	}
	return false;
}

//
// XXX could use a callback function instead of bools/attrs
__attribute__((nonnull(1, 2, 5, 6, 7, 8)))
static bool subscriber_connect1(struct call_media *src_media, struct call_monologue *dst_ml,
		bool directional, bool bidirectional,
		medias_q *upd_src_medias, medias_q *upd_dst_medias, medias_q *unconf_medias,
		const struct sink_attrs *attrs)
{
	// avoid connect to self XXX allow in some cases?
	if (src_media->monologue == dst_ml)
		return false;

	struct call_media *dst_media = NULL;

	// try a=mid first if there is one
	if (src_media->media_id.len) {
		dst_media = t_hash_table_lookup(dst_ml->media_ids, &src_media->media_id);
		// type must still match
		if (dst_media && str_cmp_str(&dst_media->type, &src_media->type))
			dst_media = NULL;
	}

	// otherwise try by index
	if (!dst_media) {
		for (unsigned int j = 0; j < dst_ml->medias->len; j++) {
			unsigned int dx = (j + src_media->index - 1) % dst_ml->medias->len;
			dst_media = dst_ml->medias->pdata[dx];
			if (!dst_media)
				continue;
			// XXX avoid duplicate dst_media from same src_ml?
			// if type matches, we can connect
			if (!str_cmp_str(&dst_media->type, &src_media->type))
				break;
			dst_media = NULL;
		}
	}

	// anything found?
	if (!dst_media) {
		ilog(LOG_WARN, "Unable to find usable media (type '" STR_FORMAT "') to connect call",
				STR_FMT(&src_media->type));
		return false;
	}

	__media_unconfirm(src_media, "connect");
	__media_unconfirm(dst_media, "connect");

	if (!directional)
		__subscribe_medias_both_ways(src_media, dst_media, false, unconf_medias);
	else {
		__auto_type ms = call_get_media_subscription(dst_media->media_subscriptions_ht,
				src_media);
		if (!ms)
			add_media_subscription(dst_media, src_media, attrs);
		else if (!attrs->offer_answer && ms->attrs.offer_answer) {
			ilog(LOG_WARN, "Connect failed for destination tag '" STR_FORMAT_M "': "
					"media pair %d <- %d already has offer/answer subscription",
					STR_FMT_M(&dst_ml->tag), dst_media->index, src_media->index);
			return false;
		}

		if (bidirectional) {
			ms = call_get_media_subscription(src_media->media_subscriptions_ht,
					dst_media);
			if (!ms)
				add_media_subscription(src_media, dst_media, attrs);
		}
	}

	t_queue_push_tail(upd_src_medias, src_media);
	t_queue_push_tail(upd_dst_medias, dst_media);

	return true;
}


bool monologue_connect(struct call_monologue *src_ml, struct call_monologue *dst_ml,
		sdp_ng_flags *flags,
		const struct sink_attrs *attrs)
{
	bool ok = false;
	g_auto(medias_q) upd_src_medias = TYPED_GQUEUE_INIT;
	g_auto(medias_q) upd_dst_medias = TYPED_GQUEUE_INIT;
	g_auto(medias_q) unconf_medias = TYPED_GQUEUE_INIT;

	for (unsigned int i = 0; i < src_ml->medias->len; i++) {
		__auto_type src_media = src_ml->medias->pdata[i];
		if (!src_media)
			continue;

		bool y = subscriber_connect1(src_media, dst_ml,
				flags->directional, flags->bidirectional,
				&upd_src_medias, &upd_dst_medias, &unconf_medias,
				attrs);
		if (y)
			ok = true;
	}

	subscriber_connect_finish(&upd_src_medias, &upd_dst_medias, &unconf_medias, flags);

	return ok;
}


bool subscriber_connect(const medias_q *src_medias, struct call_monologue *dst_ml,
		bool directional, bool bidirectional, medias_q *upd_src_medias, medias_q *upd_dst_medias, medias_q *unconf_medias,
		const struct sink_attrs *attrs)
{
	bool ok = false;

	// for each source media, find a usable destination media
	for (auto_iter(l, src_medias->head); l; l = l->next) {
		if (subscriber_connect1(l->data, dst_ml, directional, bidirectional, upd_src_medias, upd_dst_medias, unconf_medias,
					attrs))
			ok = true;
	}

	return ok;
}


void subscriber_connect_finish(medias_q *upd_src_medias, medias_q *upd_dst_medias, medias_q *unconf_medias,
		sdp_ng_flags *flags)
{
	__medias_unconfirm(unconf_medias, "connect");
	codec_update_medias_handlers(unconf_medias);

	for (auto_iter(l, upd_src_medias->head); l; l = l->next) {
		__auto_type src_media = l->data;
		codec_update_media_source_handlers(src_media);
		codec_update_media_handlers(src_media);
		update_init_subscribers(src_media, NULL, NULL, flags->opmode);
	}

	for (auto_iter(l, upd_dst_medias->head); l; l = l->next) {
		__auto_type dst_media = l->data;
		media_set_audio_player(dst_media, flags);
		codec_update_media_source_handlers(dst_media, .flags = flags, .reset_transcoding = true);
		codec_update_media_handlers(dst_media);
		audio_player_activate(dst_media);
	}

	__update_init_medias(unconf_medias, flags->opmode);
}


bool dialogue_connect(const medias_q *src_medias, struct call_monologue *dst_ml, sdp_ng_flags *flags, const struct sink_attrs *attrs) {
	g_auto(medias_q) upd_src_medias = TYPED_GQUEUE_INIT;
	g_auto(medias_q) upd_dst_medias = TYPED_GQUEUE_INIT;
	g_auto(medias_q) unconf_medias = TYPED_GQUEUE_INIT;

	bool ok = subscriber_connect(src_medias, dst_ml, flags->directional, flags->bidirectional, &upd_src_medias,
			&upd_dst_medias, &unconf_medias, attrs);

	subscriber_connect_finish(&upd_src_medias, &upd_dst_medias, &unconf_medias, flags);

	return ok;
}


static int __rtp_stats_sort(const struct rtp_stats *a, const struct rtp_stats *b) {
	/* descending order */
	if (atomic64_get(&a->packets) > atomic64_get(&b->packets))
		return -1;
	if (atomic64_get(&a->packets) < atomic64_get(&b->packets))
		return 1;
	return 0;
}

const rtp_payload_type *__rtp_stats_codec(struct call_media *m) {
	struct packet_stream *ps;
	const rtp_payload_type *rtp_pt = NULL;

	/* we only use the primary packet stream for the time being */
	if (!m->streams.head)
		return NULL;

	ps = m->streams.head;

	__auto_type iter = t_hash_table_iter(ps->rtp_stats);
	struct rtp_stats *rs, *top = NULL;
	while (t_hash_table_iter_next(&iter, NULL, &rs)) {
		if (!top || __rtp_stats_sort(rs, top) < 0)
			top = rs;
	}
	if (!top)
		return NULL;

	/* payload type with the most packets */
	if (atomic64_get(&top->packets) == 0)
		goto out;

	rtp_pt = get_rtp_payload_type(top->payload_type, &m->codecs);

out:
	return rtp_pt; /* may be NULL */
}

void add_total_calls_duration_in_interval(int64_t interval_tv) {
	int64_t ongoing_calls_dur = add_ongoing_calls_dur_in_interval(
			rtpe_latest_graphite_interval_start, interval_tv);
	RTPE_STATS_ADD(total_calls_duration_intv, ongoing_calls_dur);
}

static int64_t add_ongoing_calls_dur_in_interval(int64_t interval_start,
		int64_t interval_duration)
{
	int64_t call_duration, res = 0;
	struct call_monologue *ml;

	ITERATE_CALL_LIST_START(CALL_ITERATOR_GRAPHITE, call);

		if (!call->monologues.head || IS_FOREIGN_CALL(call))
			goto next;
		ml = call->monologues.head;
		if (interval_start > ml->started) {
			res += interval_duration;
		} else {
			call_duration = rtpe_now - ml->started;
			res += call_duration;
		}
next:
		;
	ITERATE_CALL_LIST_NEXT_END(call);

	return res;
}

static void __call_cleanup(call_t *c) {
	IQUEUE_FOREACH(&c->streams, ps) {
		send_timer_put(&ps->send_timer);
		jb_put(&ps->jb);
		__unkernelize(ps, "final call cleanup");
		dtls_shutdown(ps);
		ps->selected_sfd = NULL;
		t_queue_clear(&ps->sfds);
		crypto_cleanup(&ps->crypto);
		mutex_destroy(&ps->lock);

		t_queue_clear_full(&ps->rtp_sinks, free_sink_handler);
		t_queue_clear_full(&ps->rtcp_sinks, free_sink_handler);
		t_queue_clear_full(&ps->rtp_mirrors, free_sink_handler);
	}

	IQUEUE_FOREACH(&c->medias, md) {
		ice_shutdown(&md->ice_agent);
		call_media_stop(md);
		t38_gateway_put(&md->t38_gateway);
#ifdef WITH_TRANSCODING
		media_player_put(&md->players[MP_DEFAULT]);
		media_player_put(&md->players[MP_REC]);
#endif
		audio_player_free(md);
		mutex_destroy(&md->dtmf_lock);
		sdp_sp_clear(&md->sp);
	}

	IQUEUE_FOREACH(&c->monologues, ml) {
		if (ml->tone_freqs)
			g_array_free(ml->tone_freqs, true);
		obj_release(ml->janus_session);
	}

	while (c->stream_fds.head) {
		stream_fd *sfd = t_queue_pop_head(&c->stream_fds);
		stream_fd_release(sfd);
		obj_release(sfd);
	}

	recording_finish(c, false);
	rwlock_destroy(&c->master_lock);
}

// rtpe_callhash_lock must be held
// returns true if call ID was removed
static bool __remove_call_id_from_hash(str *callid, call_t *c) {
	str *id_ht;
	call_t *call_ht = NULL;
	t_hash_table_steal_extended(rtpe_callhash, callid, &id_ht, &call_ht);
	if (!call_ht)
		return false;
	if (call_ht == c)
		return true;
	t_hash_table_insert(rtpe_callhash, id_ht, call_ht);
	return false;
}

/* called lock-free, but must hold a reference to the call */
void call_destroy(call_t *c) {
	struct call_media *md;
	GList *k;
	const rtp_payload_type *rtp_pt;

	if (!c)
		return;

	rwlock_lock_w(&rtpe_callhash_lock);
	bool removed = __remove_call_id_from_hash(&c->callid, c);

	rwlock_lock_w(&c->master_lock);

	while (c->callid_aliases.length) {
		__auto_type alias = t_queue_pop_head(&c->callid_aliases);
		if (__remove_call_id_from_hash(alias, c))
			obj_put(c);
		memory_arena_str_dup_free_lw(alias);
	}

	rwlock_unlock_w(&c->master_lock);
	rwlock_unlock_w(&rtpe_callhash_lock);

	// if call not found in callhash => previously deleted
	if (!removed)
		return;

	RTPE_GAUGE_DEC(total_sessions);
	obj_put(c);


	statistics_update_ip46_inc_dec(c, CMC_DECREMENT);
	statistics_update_foreignown_dec(c);

	redis_delete(c, rtpe_redis_write);

	__call_iterator_remove(c);

	rwlock_lock_w(&c->master_lock);
	/* at this point, no more packet streams can be added */

	mqtt_timer_stop(&c->mqtt_timer);

	if (IS_FOREIGN_CALL(c))
		goto no_stats_output;

	///// stats output

	ilog(LOG_INFO, "Final packet stats:");

	IQUEUE_FOREACH(&c->monologues, ml) {
		// stats output only - no cleanups

		ilog(LOG_INFO, "--- Tag '" STR_FORMAT_M "'%s" STR_FORMAT "%s, created "
				"%u:%02u ago for branch '" STR_FORMAT_M "'",
				STR_FMT_M(&ml->tag),
				ml->label.s ? " (label '" : "",
				STR_FMT(ml->label.s ? &ml->label : &STR_EMPTY),
				ml->label.s ? "')" : "",
				(unsigned int) ((rtpe_now - ml->created_us) / 1000000LL) / 60,
				(unsigned int) ((rtpe_now - ml->created_us) / 1000000LL) % 60,
				STR_FMT_M(&ml->viabranch));

		for (__auto_type alias = ml->tag_aliases.head; alias; alias = alias->next)
			ilog(LOG_INFO, "---     Alias: '" STR_FORMAT "'", STR_FMT(alias->data));

		for (unsigned int m = 0; m < ml->medias->len; m++) {
			md = ml->medias->pdata[m];
			if (!md)
				continue;

			IQUEUE_FOREACH(&md->media_subscriptions, ms) {
				ilog(LOG_INFO, "---     subscribed to media with monologue tag '" STR_FORMAT_M "' (index: %d)",
						STR_FMT_M(&ms->monologue->tag), ms->media->index);
			}

			IQUEUE_FOREACH(&md->media_subscribers, ms) {
				ilog(LOG_INFO, "---     subscription for media with monologue tag '" STR_FORMAT_M "' (index: %d)",
						STR_FMT_M(&ms->monologue->tag), ms->media->index);
			}

			// stats output only - no cleanups

#define MLL_PREFIX "------ Media #%u ("STR_FORMAT" over %s) using " /* media log line prefix */
#define MLL_COMMON /* common args */						\
				md->index,				\
				STR_FMT(&md->type),			\
				md->protocol ? md->protocol->name : "(unknown)"

			if (proto_is_rtp(md->protocol)) {
				rtp_pt = __rtp_stats_codec(md);
				if (!rtp_pt)
					ilog(LOG_INFO, MLL_PREFIX "unknown codec", MLL_COMMON);
				else
					ilog(LOG_INFO, MLL_PREFIX STR_FORMAT, MLL_COMMON,
							STR_FMT(&rtp_pt->encoding_with_params));
			}
			else {
				ilog(LOG_INFO, MLL_PREFIX STR_FORMAT, MLL_COMMON,
						STR_FMT(&md->format_str));
			}

			IQUEUE_FOREACH(&md->streams, ps) {
				// stats output only - no cleanups

				if (PS_ISSET(ps, FALLBACK_RTCP))
					continue;

				char *addr = sockaddr_print_buf(&ps->endpoint.address);
				endpoint_t *local_endpoint = packet_stream_local_addr(ps);
				char *local_addr = sockaddr_print_buf(&local_endpoint->address);
				struct ssrc_entry_call *se = call_get_first_ssrc(&ps->media->ssrc_hash_in);

				ilog(LOG_INFO, "--------- Port %15s:%-5u <> %s%15s:%-5u%s%s, SSRC %s%" PRIx32 "%s, in "
						"%" PRIu64 " p, %" PRIu64 " b, %" PRIu64 " e, %" PRIu64 " ts, "
						"out %" PRIu64 " p, %" PRIu64 " b, %" PRIu64 " e",
						local_addr,
						(unsigned int) local_endpoint->port,
						FMT_M(addr, ps->endpoint.port),
						(!PS_ISSET(ps, RTP) && PS_ISSET(ps, RTCP)) ? " (RTCP)" : "",
						FMT_M(se ? se->h.ssrc : 0),
						atomic64_get_na(&ps->stats_in->packets),
						atomic64_get_na(&ps->stats_in->bytes),
						atomic64_get_na(&ps->stats_in->errors),
						(rtpe_now - packet_stream_last_packet(ps)) / 1000000L,
						atomic64_get_na(&ps->stats_out->packets),
						atomic64_get_na(&ps->stats_out->bytes),
						atomic64_get_na(&ps->stats_out->errors));
			}

			for (k = md->ssrc_hash_in.nq.head; k; k = k->next) {
				struct ssrc_entry_call *se = k->data;

				// stats output only - no cleanups

				if (!se->stats_blocks.length || !se->lowest_mos || !se->highest_mos)
					continue;
				int mos_samples = se->mos_samples;
				if (mos_samples < 1) mos_samples = 1;

				ilog(LOG_INFO, "--- SSRC %s%" PRIx32 "%s", FMT_M(se->h.ssrc));
				ilog(LOG_INFO, "------ Average MOS %" PRIu64 ".%" PRIu64 ", "
						"lowest MOS %" PRIu64 ".%" PRIu64 " (at %" PRId64 ":%02" PRId64 "), "
						"highest MOS %" PRIu64 ".%" PRIu64 " (at %" PRId64 ":%02" PRId64 ") lost:%u",
					se->average_mos.mos / mos_samples / 10,
					se->average_mos.mos / mos_samples % 10,
					se->lowest_mos->mos / 10,
					se->lowest_mos->mos % 10,
					((se->lowest_mos->reported - c->created) / 1000000L) / 60,
					((se->lowest_mos->reported - c->created) / 1000000L) % 60,
					se->highest_mos->mos / 10,
					se->highest_mos->mos % 10,
					((se->highest_mos->reported - c->created) / 1000000L) / 60,
					((se->highest_mos->reported - c->created) / 1000000L) % 60,
					ssrc_packets_lost(se));
				ilog(LOG_INFO, "------ respective (avg/min/max) jitter %" PRIu64 "/%" PRIu64 "/%" PRIu64 " ms, "
						"RTT-e2e %" PRIu64 ".%" PRIu64 "/%" PRIu64 ".%" PRIu64
						"/%" PRIu64 ".%" PRIu64 " ms, "
						"RTT-dsct %" PRIu32 ".%" PRIu32 "/%" PRIu32 ".%" PRIu32
						"/%" PRIu32 ".%" PRIu32 " ms, "
						"packet loss %" PRIu64 "/%" PRIu64 "/%" PRIu64 "%%",
						se->average_mos.jitter / mos_samples,
						se->lowest_mos->jitter,
						se->highest_mos->jitter,
						se->average_mos.rtt / mos_samples / 1000,
						(se->average_mos.rtt / mos_samples / 100) % 10,
						se->lowest_mos->rtt / 1000,
						(se->lowest_mos->rtt / 100) % 10,
						se->highest_mos->rtt / 1000,
						(se->highest_mos->rtt / 100) % 10,
						se->average_mos.rtt_leg / mos_samples / 1000,
						(se->average_mos.rtt_leg / mos_samples / 100) % 10,
						se->lowest_mos->rtt_leg / 1000,
						(se->lowest_mos->rtt_leg / 100) % 10,
						se->highest_mos->rtt_leg / 1000,
						(se->highest_mos->rtt_leg / 100) % 10,
						se->average_mos.packetloss / mos_samples,
						se->lowest_mos->packetloss,
						se->highest_mos->packetloss);
			}
		}
	}


no_stats_output:
	// cleanups

	statistics_update_oneway(c);

	cdr_update_entry(c);

	__call_cleanup(c);

	rwlock_unlock_w(&c->master_lock);
}


int call_stream_address(GString *s, struct packet_stream *ps, enum stream_address_format format,
		const struct local_intf *ifa, bool keep_unspec)
{
	const struct intf_address *ifa_addr;

	if (!ifa) {
		if (ps->selected_sfd)
			ifa = ps->selected_sfd->local_intf;
		else
			ifa = get_any_interface_address(ps->media->logical_intf, ps->media->desired_family);
	}
	ifa_addr = &ifa->spec->local_address;

	if (format == SAF_NG) {
		g_string_append(s, ifa_addr->addr.family->rfc_name);
		g_string_append_c(s, ' ');
	}

	if (PS_ISSET(ps, ZERO_ADDR) && keep_unspec)
		g_string_append(s, ifa_addr->addr.family->unspec_string);
	else
		sockaddr_print_gstring(s, &ifa->advertised_address.addr);

	return ifa_addr->addr.family->af;
}

void media_subscription_free(struct media_subscription *p) {
	g_free(p);
}

void call_media_free(struct call_media *md) {
	crypto_params_sdes_queue_clear(&md->sdes_in);
	crypto_params_sdes_queue_clear(&md->sdes_out);
	codec_store_cleanup(&md->codecs);
	codec_store_cleanup(&md->offered_codecs);
	t_queue_clear_full(&md->generic_attributes, sdp_attr_free);
	t_queue_clear_full(&md->all_attributes, sdp_attr_free);
	t_queue_clear_full(&md->dtmf_recv, dtmf_event_free);
	t_queue_clear_full(&md->dtmf_send, dtmf_event_free);
	t_hash_table_destroy_ptr(&md->media_subscribers_ht);
	t_hash_table_destroy_ptr(&md->media_subscriptions_ht);
	i_queue_clear_full(&md->media_subscribers, media_subscription_free);
	i_queue_clear_full(&md->media_subscriptions, media_subscription_free);
	codec_handlers_free(md);
	codec_handler_free(&md->t38_handler);
	t38_gateway_put(&md->t38_gateway);
	ice_candidates_free(&md->ice_candidates);
	mutex_destroy(&md->dtmf_lock);
	ssrc_hash_destroy(&md->ssrc_hash_in);
	ssrc_hash_destroy(&md->ssrc_hash_out);
	t_hash_table_destroy(md->extmap_ht);
	t_queue_clear_full(&md->extmap, rtp_extension_free);
	t_hash_table_destroy_ptr(&md->pt_media);

	memory_arena_free_lw(md->type.s);
	memory_arena_free_lw(md->protocol_str.s);
	memory_arena_free_lw(md->format_str.s);
	memory_arena_free_lw(md->media_id.s);
	memory_arena_free_lw(md->label.s);
	memory_arena_free_lw(md->tls_id.s);
	memory_arena_free_lw(md->sdp_information.s);

	memory_arena_free_lw(md);
}

void __monologue_free(struct call_monologue *m) {
	t_ptr_array_free(m->medias, true);
	g_hash_table_destroy(m->associated_tags);
	t_hash_table_destroy(m->media_ids);
	if (m->last_out_sdp)
		g_string_free(m->last_out_sdp, TRUE);
	t_queue_clear_full(&m->generic_attributes, sdp_attr_free);
	t_queue_clear_full(&m->all_attributes, sdp_attr_free);
	t_queue_clear_full(&m->tag_aliases, memory_arena_str_dup_free_lw);
	t_queue_clear_full(&m->groups_other, memory_arena_str_dup_free_lw);
	sdp_orig_free(&m->sdp_orig_in);
	sdp_orig_free(&m->sdp_orig_out);
	memory_arena_free_lw(m->sdp_session_name.s);
	memory_arena_free_lw(m->sdp_session_timing.s);
	memory_arena_free_lw(m->sdp_session_uri.s);
	memory_arena_free_lw(m->sdp_session_email.s);
	memory_arena_free_lw(m->sdp_session_phone.s);
	memory_arena_free_lw(m->sdp_session_information.s);
	memory_arena_free_lw(m->moh_blob.s);
	memory_arena_free_lw(m->moh_file.s);
	memory_arena_free_lw(m->label.s);
	memory_arena_free_lw(m->metadata.s);
	memory_arena_free_lw(m->tag.s);
	memory_arena_free_lw(m->call_id.s);
	memory_arena_free_lw(m->viabranch.s);

	memory_arena_free_lw(m);
}

static void __call_free(call_t *c) {
	struct call_monologue *m;
	struct call_media *md;
	struct packet_stream *ps;
	struct endpoint_map *em;

	//ilog(LOG_DEBUG, "freeing main call struct");

	memory_arena = &c->buffer;

	call_checkpoint_free_all(c);
	obj_release(c->dtls_cert);
	mqtt_timer_stop(&c->mqtt_timer);

	while (c->monologues.head) {
		m = i_queue_pop_head(&c->monologues);
		__monologue_free(m);
	}

	while (c->medias.head) {
		md = i_queue_pop_head(&c->medias);
		call_media_free(md);
	}

	while (c->endpoint_maps.head) {
		em = i_queue_pop_head(&c->endpoint_maps);
		t_queue_clear_full(&em->intf_sfds, free_sfd_intf_list);
		memory_arena_free_lw(em);
	}

	t_hash_table_destroy(c->tags);
	t_hash_table_destroy(c->viabranches);
	t_hash_table_destroy(c->labels);
	t_hash_table_destroy(c->sdps);
	t_hash_table_destroy(c->endpoints);
	t_queue_clear_full(&c->callid_aliases, memory_arena_str_dup_free_lw);

	while (c->streams.head) {
		ps = i_queue_pop_head(&c->streams);
		crypto_cleanup(&ps->crypto);
		t_queue_clear(&ps->sfds);
		t_hash_table_destroy(ps->rtp_stats);
		bufferpool_unref(ps->stats_in);
		bufferpool_unref(ps->stats_out);
		memory_arena_free_lw(ps);
	}

	memory_arena_free_lw(c->callid.s);
	memory_arena_free_lw(c->created_from.s);
	memory_arena_free_lw(c->xmlrpc_callback.s);

	memory_arena = NULL;
	arena_free(&c->buffer);

	ice_fragments_cleanup(c->sdp_fragments, true);
	t_hash_table_destroy(c->sdp_fragments);
	rwlock_destroy(&c->master_lock);

	assert(c->stream_fds.head == NULL);
}

static call_t *call_create(const str *callid) {
	call_t *c;

	ilog(LOG_NOTICE, "Creating new call");
	c = obj_alloc0(call_t, __call_free);
	arena_init(&c->buffer, memory_arena_malloc, memory_arena_free);
	rwlock_init(&c->master_lock);
	mutex_init(&c->kernelize_lock);
	c->tags = str_ml_ht_new();
	c->viabranches = str_ml_ht_new();
	c->labels = str_ml_ht_new();
	c->sdps = alloc_str_ml_ht_new();
	c->endpoints = endpoint_ml_ht_new();
	call_memory_arena_set(c);
	c->callid = memory_arena_str_cpy_lw(callid);
	c->created = rtpe_now;
	c->dtls_cert = dtls_cert();
	c->tos = rtpe_config.default_tos;
	c->poller = rtpe_get_poller();
	c->sdp_fragments = fragments_ht_new();
	c->redis_hosted_db = -1;
	if (rtpe_config.cpu_affinity)
		c->cpu_affinity = call_socket_cpu_affinity++ % rtpe_config.cpu_affinity;
	else
		c->cpu_affinity = -1;

	for (int i = 0; i < NUM_CALL_ITERATORS; i++) {
		mutex_init(&c->iterator[i].next_lock);
		mutex_init(&c->iterator[i].prev_lock);
	}

	return c;
}

/* returns call with master_lock held in W */
call_t *call_get_or_create(const str *callid, bool exclusive) {
	call_t *c;

restart:
	rwlock_lock_r(&rtpe_callhash_lock);
	c = t_hash_table_lookup(rtpe_callhash, callid);
	if (!c) {
		rwlock_unlock_r(&rtpe_callhash_lock);
		/* completely new call-id, create call */
		c = call_create(callid);
		rwlock_lock_w(&rtpe_callhash_lock);
		if (t_hash_table_lookup(rtpe_callhash, callid)) {
			/* preempted */
			rwlock_unlock_w(&rtpe_callhash_lock);
			obj_release(c);
			goto restart;
		}
		t_hash_table_insert(rtpe_callhash, &c->callid, obj_get(c));
		RTPE_GAUGE_INC(total_sessions);

		rwlock_lock_w(&c->master_lock);
		rwlock_unlock_w(&rtpe_callhash_lock);

		for (int i = 0; i < NUM_CALL_ITERATORS; i++) {
			c->iterator[i].link.data = obj_get(c);
			call_t *first_call;
			while (1) {
				// lock the list
				mutex_lock(&rtpe_call_iterators[i].lock);
				// if there is a first entry, lock that
				first_call = NULL;
				if (rtpe_call_iterators[i].first) {
					first_call = rtpe_call_iterators[i].first->data;
					// coverity[lock_order : FALSE]
					if (mutex_trylock(&first_call->iterator[i].prev_lock)) {
						mutex_unlock(&rtpe_call_iterators[i].lock);
						continue; // retry
					}
				}
				// we can insert now
				break;
			}
			rtpe_call_iterators[i].first
				= t_list_insert_before_link(rtpe_call_iterators[i].first,
					rtpe_call_iterators[i].first, &c->iterator[i].link);
			if (first_call)
				mutex_unlock(&first_call->iterator[i].prev_lock);
			mutex_unlock(&rtpe_call_iterators[i].lock);
		}

		if (mqtt_publish_scope() == MPS_CALL)
			mqtt_timer_start(&c->mqtt_timer, c, NULL);
	}
	else {
		if (exclusive)
			c = NULL;
		else {
			obj_hold(c);
			rwlock_lock_w(&c->master_lock);
		}
		rwlock_unlock_r(&rtpe_callhash_lock);
	}

	if (c)
		log_info_call(c);
	return c;
}

/** returns call with master_lock held in W, or NULL if not found
 * 
 * The lookup of a call is performed via its call-ID.
 * A reference to the call object is returned with
 * the reference-count increased by one.
 * 
 * Therefore the code must use obj_put() on the call after call_get()
 * and after it's done operating on the object.
 */
call_t *call_get(const str *callid) {
	call_t *ret;

	rwlock_lock_r(&rtpe_callhash_lock);
	ret = t_hash_table_lookup(rtpe_callhash, callid);
	if (!ret) {
		rwlock_unlock_r(&rtpe_callhash_lock);
		return NULL;
	}

	rwlock_lock_w(&ret->master_lock);
	obj_hold(ret);
	rwlock_unlock_r(&rtpe_callhash_lock);

	log_info_call(ret);
	return ret;
}


// rtpe_callhash_lock must be held in either R or W
// list of call IDs must be non empty
// returns all calls with lock and reference held
// returned list might be shorter if duplicate objects were found
// return false on error, true with non-empty list on success, true with empty list for retry
// return queue must be initialised
// log info and memory arena point to the first call in the list
bool calls_try_get(call_q *ret, const str_q *call_ids) {
	for (auto_iter(l, call_ids->head); l; l = l->next) {
		const str *callid = l->data;

		__auto_type call = t_hash_table_lookup(rtpe_callhash, callid);
		if (!call) {
			call_q_unlock_release(ret);
			return false;
		}

		// O(n^2)
		if (t_queue_find(ret, call))
			continue;

		if (rwlock_trylock_w(&call->master_lock)) {
			call_q_unlock_release(ret);
			return true;
		}

		obj_hold(call);
		t_queue_push_tail(ret, call);
	}

	log_info_call(ret->head->data);

	return true;
}


// list of call IDs must be non empty
// returns all calls with lock and reference held
// returns empty list on failure
// returned list might be shorter if duplicate objects were found
// log info and memory arena point to the returned call
call_t *calls_get_merge(const str_q *call_ids) {
	if (!call_ids->length)
		return NULL;

	g_auto(call_q) calls = TYPED_GQUEUE_INIT;

	while (true) {
		RWLOCK_W(&rtpe_callhash_lock);

		if (!calls_try_get(&calls, call_ids))
			return NULL;

		if (!calls.length)
			continue; // retry

		call_t *ret = calls_merge(&calls);
		return ret;
	}
}


static gboolean fragment_move(str *key, fragment_q *q, void *c) {
	call_t *call = c;
	t_hash_table_insert(call->sdp_fragments, key, q);
	return TRUE;
}

// both calls must be locked and a reference held. call2 reference will be released if successful
// rtpe_callhash_lock must be held in W
__attribute__((nonnull(1, 2)))
static bool call_merge(call_t *call, call_t *call2) {
	if (call == call2) {
		obj_release(call2);
		return true;
	}

	// chcek for tag collisions: duplicate tags are a failure
	IQUEUE_FOREACH(&call2->monologues, ml) {
		if (t_hash_table_lookup(call->tags, &ml->tag))
			return false;
	}

	ilog(LOG_DEBUG, "Merging call " STR_FORMAT_M " into " STR_FORMAT_M,
			STR_FMT_M(&call2->callid), STR_FMT_M(&call->callid));

	// recording + merged calls are not supported
	recording_stop(call);
	recording_stop(call2);

	call_memory_arena_set(call);

	// move buffers
	arena_merge(&call->buffer, &call2->buffer);

	// the ids below are about to be renumbered, and a snapshot is keyed on them
	call_checkpoint_free_all(call2);

	// move all contained objects: we have to renumber all unique IDs, and redirect any
	// `call` pointers

	while (call2->monologues.head) {
		__auto_type ml = i_queue_pop_head(&call2->monologues);
		ml->unique_id = call->monologues.length;
		ml->call = call;
		i_queue_push_tail(&call->monologues, ml);
		t_hash_table_insert(call->tags, &ml->tag, ml);
		for (auto_iter(l, ml->tag_aliases.head); l; l = l->next)
			t_hash_table_insert(call->tags, l->data, ml);
		if (ml->viabranch.len)
			t_hash_table_insert(call->viabranches, &ml->viabranch, ml);
		if (ml->label.len)
			t_hash_table_insert(call->labels, &ml->label, ml);
	}

	while (call2->medias.head) {
		__auto_type media = i_queue_pop_head(&call2->medias);
		media->unique_id = call->medias.length;
		media->call = call;
		i_queue_push_tail(&call->medias, media);

#ifdef WITH_TRANSCODING
		for (unsigned int i = 0; i < MP_COUNT; i++) {
			if (media->players[i] && media->players[i]->call) {
				obj_put(media->players[i]->call);
				media->players[i]->call = obj_get(call);
			}
		}
#endif

		if (media->ice_agent && media->ice_agent->call) {
			obj_put(media->ice_agent->call);
			media->ice_agent->call = obj_get(call);
		}
	}

	t_hash_table_foreach_remove(call2->sdp_fragments, fragment_move, call);

	while (call2->streams.head) {
		__auto_type stream = i_queue_pop_head(&call2->streams);
		stream->unique_id = call->streams.length;
		stream->call = call;
		i_queue_push_tail(&call->streams, stream);

		if (stream->send_timer && stream->send_timer->call) {
			obj_put(stream->send_timer->call);
			stream->send_timer->call = obj_get(call);
		}

		if (stream->jb && stream->jb->call) {
			obj_put(stream->jb->call);
			stream->jb->call = obj_get(call);
		}
	}

	while (call2->stream_fds.head) {
		__auto_type sfd = t_queue_pop_head(&call2->stream_fds);
		sfd->unique_id = call->stream_fds.length;
		// call objects are held by reference here
		if (sfd->call) {
			obj_release(sfd->call);
			sfd->call = obj_get(call);
		}
		t_queue_push_tail(&call->stream_fds, sfd);
	}

	while (call2->endpoint_maps.head) {
		__auto_type endpoint_map = i_queue_pop_head(&call2->endpoint_maps);
		endpoint_map->unique_id = call->endpoint_maps.length;
		i_queue_push_tail(&call->endpoint_maps, endpoint_map);
	}

	// redirect hash table entry for old ID. store old ID in new call

	t_queue_push_tail(&call->callid_aliases, memory_arena_str_dup_lw(&call2->callid));

	while (call2->callid_aliases.length)
		t_queue_push_tail(&call->callid_aliases, t_queue_pop_head(&call2->callid_aliases));

	int refs = 0;

	for (auto_iter(l, call->callid_aliases.head); l; l = l->next) {
		str *old_id = l->data;
		if (!__remove_call_id_from_hash(old_id, call2))
			continue;
		// insert a new reference under the old call ID
		t_hash_table_insert(rtpe_callhash, old_id, obj_get(call));
		RTPE_GAUGE_DEC(total_sessions);
		refs++;
	}

	obj_put_n(call2, refs);

	mqtt_timer_stop(&call2->mqtt_timer);

	rwlock_unlock_w(&call2->master_lock);

	__call_iterator_remove(call2);
	__call_cleanup(call2);

	obj_release(call2);

	call_memory_arena_set(call);

	return true;
}


// all calls must be unique, locked, with a reference held
// returns a single merged call on success, with the list having been cleared out
// rtpe_callhash_lock must be held in W
call_t *calls_merge(call_q *calls) {
	__auto_type ret = t_queue_pop_head(calls);
	if (!ret)
		return NULL;

	while (calls->length) {
		__auto_type call = t_queue_pop_head(calls);
		bool ok = call_merge(ret, call);
		if (!ok) {
			// return to list and bail
			t_queue_push_head(calls, call);
			t_queue_push_head(calls, ret);
			return NULL;
		}
	}

	return ret;
}


/* returns call with master_lock held in W, or possibly NULL iff opmode == OP_ANSWER */
call_t *call_get_opmode(const str *callid, enum ng_opmode opmode) {
	if (opmode == OP_OFFER)
		return call_get_or_create(callid, false);
	return call_get(callid);
}

/**
 * Create a new monologue, without assigning a tag to that.
 * Allocate all required hash tables for it.
 *
 * Also give the non reference-counted ptr to the call it belongs to.
 *
 * Must be called with call->master_lock held in W.
 */
struct call_monologue *__monologue_create(call_t *call, const str *callid) {
	struct call_monologue *ret;

	dbg_int("creating new monologue");
	ret = iuid_alloc(&call->monologues);

	ret->call = call;
	ret->call_id = memory_arena_str_cpy_lw(callid);
	ret->created_us = rtpe_now;
	ret->associated_tags = g_hash_table_new(g_direct_hash, g_direct_equal);
	ret->medias = medias_arr_new();
	ret->media_ids = media_id_ht_new();
	ret->sdp_attr_print = sdp_insert_monologue_attributes;
	/* explicitly set b=RR/b=RS to -1 so it's not considered as 0 inadvertently */
	RESET_BANDWIDTH(ret->sdp_session_bandwidth, -1);

	ret->started = rtpe_now;

	return ret;
}

/**
 * Assign a new tag to the given monologue.
 * Additionally, remove older monologue tag from the correlated call tags,
 * and add a newer one.
 *
 * Must be called with call->master_lock held in W.
 */
void __monologue_tag(struct call_monologue *ml, const str *tag) {
	call_t *call = ml->call;

	if (!ml->tag.s) {
		dbg_int("tagging monologue with '" STR_FORMAT "'", STR_FMT(tag));
		ml->tag = memory_arena_str_cpy_lw(tag);
		t_hash_table_insert(call->tags, &ml->tag, ml);
		return;
	}

	if (!str_cmp_str(&ml->tag, tag))
		return; // no change

	// to-tag has changed, save previous as alias
	dbg_int("tagging monologue with '" STR_FORMAT "', saving previous '" STR_FORMAT "' as alias",
			STR_FMT(tag), STR_FMT(&ml->tag));
	// remove old entry first, as `ml->tag` will be changed
	t_hash_table_remove(call->tags, &ml->tag);
	// duplicate string and save as alias
	str *old_tag = memory_arena_str_dup_lw(&ml->tag);
	t_queue_push_tail(&ml->tag_aliases, old_tag);
	// add duplicated old tag into hash table
	t_hash_table_insert(call->tags, old_tag, ml);
	// update tag to new one
	memory_arena_str_cpy_free(&ml->tag, tag);
	// and add new one to hash table
	t_hash_table_insert(call->tags, &ml->tag, ml);
}

void __monologue_viabranch(struct call_monologue *ml, const str *viabranch) {
	call_t *call = ml->call;

	if (!viabranch || !viabranch->len)
		return;

	dbg_int("tagging monologue with viabranch '" STR_FORMAT "'", STR_FMT(viabranch));
	if (ml->viabranch.s)
		t_hash_table_remove(call->viabranches, &ml->viabranch);
	memory_arena_str_cpy_free(&ml->viabranch, viabranch);
	t_hash_table_insert(call->viabranches, &ml->viabranch, ml);
}

static void __unconfirm_sinks(sink_handler_q *q, const char *reason) {
	for (__auto_type l = q->head; l; l = l->next) {
		struct sink_handler *sh = l->data;
		__stream_unconfirm(sh->sink, reason);
	}
}
/**
 * Unconfirms sinks and streams of all monologue medias.
 * must be called with call->master_lock held in W
 */
void __monologue_unconfirm(struct call_monologue *monologue, const char *reason) {
	if (!monologue)
		return;

	for (unsigned int i = 0; i < monologue->medias->len; i++) {
		struct call_media *media = monologue->medias->pdata[i];
		if (!media)
			continue;
		__media_unconfirm(media, reason);
		IQUEUE_FOREACH(&media->media_subscriptions, ms)
			__media_unconfirm(ms->media, reason);
		IQUEUE_FOREACH(&media->media_subscribers, ms)
			__media_unconfirm(ms->media, reason);
	}
}
/**
 * Unconfirms sinks and streams of given media.
 * must be called with call->master_lock held in W
 */
void __media_unconfirm(struct call_media *media, const char *reason) {
	if (!media)
		return;

	IQUEUE_FOREACH(&media->streams, stream) {
		__stream_unconfirm(stream, reason);
		__unconfirm_sinks(&stream->rtp_sinks, reason);
		__unconfirm_sinks(&stream->rtcp_sinks, reason);
	}
}

static void __unkernelize_sinks(sink_handler_q *q, const char *reason) {
	for (__auto_type l = q->head; l; l = l->next) {
		struct sink_handler *sh = l->data;
		unkernelize(sh->sink, reason);
	}
}
/**
 * Unkernelizes sinks and streams of given media.
 * call locked in R
 */
void call_media_unkernelize(struct call_media *media, const char *reason) {
	if (!media)
		return;
	IQUEUE_FOREACH(&media->streams, stream) {
		unkernelize(stream, reason);
		__unkernelize_sinks(&stream->rtp_sinks, reason);
		__unkernelize_sinks(&stream->rtcp_sinks, reason);
	}
}

/* must be called with call->master_lock held in W */
static void __tags_unassociate_all(struct call_monologue *a) {
	GHashTableIter iter;
	g_hash_table_iter_init(&iter, a->associated_tags);
	struct call_monologue *b;
	while (g_hash_table_iter_next(&iter, (void **) &b, NULL))
		g_hash_table_remove(b->associated_tags, a);
	g_hash_table_remove_all(a->associated_tags);
}

/**
 * Shutdown a media, releasing everything what has been allocated for it, namely
 * kernel forwarding, players and timers, codec handlers, ICE and DTLS states
 * and ofc those local ports/sockets of all its endpoint maps.
 *
 * Must be called with call->master_lock held in W.
 */
__attribute__((nonnull(1, 2)))
static void __media_release(struct call_media *media, const char *reason) {
	__media_unconfirm(media, reason);
	call_media_stop(media);
	codec_handlers_free(media);
	ice_shutdown(&media->ice_agent);

	IQUEUE_FOREACH(&media->streams, ps)
	{
		dtls_shutdown(ps);
		/* keep reporting the local endpoint (CDR, stats, cli) once the socket is gone */
		if (ps->selected_sfd && ps->selected_sfd->socket.local.port)
			ps->last_local_endpoint = ps->selected_sfd->socket.local;
		ps->selected_sfd = NULL;
		t_queue_clear_full(&ps->sfds, stream_fd_dec);
	}

	/* sockets get closed, once the last user (e.g. a bundled media) drops them */
	media->endpoint_map = NULL;
	IQUEUE_FOREACH(&media->endpoint_maps, em)
	{
		t_queue_clear_full(&em->intf_sfds, free_release_sfd_intf_list);
	}
}

void monologue_destroy(struct call_monologue *monologue) {
	call_t *call;

	call = monologue->call;

	ilog(LOG_DEBUG, "Destroying monologue '" STR_FORMAT "' (" STR_FORMAT ")",
			STR_FMT(&monologue->tag),
			STR_FMT0(&monologue->viabranch));

	__monologue_unconfirm(monologue, "destroying monologue");
	__tags_unassociate_all(monologue);

	t_hash_table_remove(call->tags, &monologue->tag);
	if (monologue->viabranch.s)
		t_hash_table_remove(call->viabranches, &monologue->viabranch);

	// shut medias down and close sockets
	for (unsigned int i = 0; i < monologue->medias->len; i++) {
		struct call_media *m = monologue->medias->pdata[i];
		if (!m)
			continue;
		__media_release(m, "destroying monologue");
	}

	monologue->deleted_us = 0;
}

/* must be called with call->master_lock held in W */
static void __tags_unassociate(struct call_monologue *a, struct call_monologue *b) {
	g_hash_table_remove(a->associated_tags, b);
	g_hash_table_remove(b->associated_tags, a);
}


__attribute__((nonnull(1)))
static bool do_unsub_not_offer_answer(struct media_subscription *ms, struct call_monologue *ml) {
	return !ms->attrs.offer_answer;
}

/**
 * Marks the monologue for destruction, or destroys it immediately.
 * It also iterates through the associated monologues and does the same for them.
 */
static void monologue_delete_iter(struct call_monologue *a, int64_t delete_delay_us) {
	call_t *call = a->call;
	if (!call)
		return;

	for (unsigned int i = 0; i < a->medias->len; i++) {
		struct call_media *media = a->medias->pdata[i];
		if (!media)
			continue;

		bool ok = false;

		ok |= media_do_unsubscribe_subscriptions(media, OP_DELETE, "delete branch",
				do_unsub_not_offer_answer, NULL);
		ok |= media_do_unsubscribe_subscribers(media, OP_DELETE, "delete branch",
				do_unsub_not_offer_answer, NULL);

		if (ok) {
			update_init_subscribers(media, NULL, NULL, OP_DELETE);

			codec_update_media_source_handlers(media, .reset_transcoding = true);
			codec_update_media_handlers(media);
		}
	}

	GList *associated = g_hash_table_get_values(a->associated_tags);

	if (delete_delay_us > 0) {
		ilog(LOG_INFO, "Scheduling deletion of call branch '" STR_FORMAT_M "' "
				"(via-branch '" STR_FORMAT_M "') in %" PRId64 " seconds",
				STR_FMT_M(&a->tag), STR_FMT0_M(&a->viabranch), delete_delay_us / 1000000L);
		a->deleted_us = rtpe_now + delete_delay_us;
		if (!call->ml_deleted_us || call->ml_deleted_us > a->deleted_us)
			call->ml_deleted_us = a->deleted_us;
	}
	else {
		ilog(LOG_INFO, "Deleting call branch '" STR_FORMAT_M "' (via-branch '" STR_FORMAT_M "')",
				STR_FMT_M(&a->tag), STR_FMT0_M(&a->viabranch));
		monologue_destroy(a);
	}

	/* Look into all associated monologues: cascade deletion to those,
	 * which have no other associations left */
	for (GList *l = associated; l; l = l->next)
	{
		struct call_monologue *b = l->data;
		__tags_unassociate(a, b);

		if (g_hash_table_size(b->associated_tags) == 0)
			monologue_delete_iter(b, delete_delay_us);	/* schedule deletion of B */
	}

	codec_update_all_source_handlers(a, .reset_transcoding = true);
	codec_update_all_handlers(a);

	g_list_free(associated);
}

/**
 * Based on the tag lookup the monologue in the 'tags' GHashTable of the call.
 *
 * Must be called with call->master_lock held in W.
 */
struct call_monologue *call_get_monologue(call_t *call, const str *fromtag) {
	call->last_signal_us = rtpe_now;
	return t_hash_table_lookup(call->tags, fromtag);
}

static struct call_monologue *call_get_monologue_alias(call_t *call, const str *fromtag,
		sdp_ng_flags *flags, const str *sdp, const endpoint_t *ep)
{
	__auto_type ret = call_get_monologue(call, fromtag);
	if (ret)
		return ret;

	if (flags->alias_key == AK_SDP && sdp->len)
		ret = t_hash_table_lookup(call->sdps, sdp);
	else if (flags->alias_key == AK_ADDRESS && ep && ep->port)
		ret = t_hash_table_lookup(call->endpoints, ep);

	if (!ret)
		return NULL;

	__monologue_tag(ret, fromtag);
	return ret;
}

/**
 * Based on the monologue tag, try to lookup the monologue in the 'tags' GHashTable.
 * If not found create a new one (call_monologue) and associate with a given tag.
 *
 * Must be called with call->master_lock held in W.
 */
struct call_monologue *call_get_or_create_monologue(call_t *call, const str *callid, const str *fromtag) {
	struct call_monologue *ret = call_get_monologue(call, fromtag);
	if (!ret) {
		ret = __monologue_create(call, callid);
		__monologue_tag(ret, fromtag);
	}
	return ret;
}

/**
 * Must be called with call->master_lock held in W.
 *
 * Also cancel scheduled deletion during offer/answer:
 *
 * Unmark a monologue that has been scheduled for deletion when it's
 * associated with another one, which happens during offer/answer.
 */
static void __tags_associate(struct call_monologue *a, struct call_monologue *b) {
	a->deleted_us = 0;
	b->deleted_us = 0;
	g_hash_table_insert(a->associated_tags, b, b);
	g_hash_table_insert(b->associated_tags, a, a);
}

/**
 * Check whether the call object contains some other monologues, which can have own associations.
 */
static bool call_monologues_associations_left(call_t * c) {
	IQUEUE_FOREACH(&c->monologues, ml) {
		if (g_hash_table_size(ml->associated_tags) > 0)
			return true;
	}
	return false;
}

/**
 * Based on given From-tag create a new monologue for this dialog,
 * if given tag wasn't present in 'tags' of this call.
 *
 * In case this is an initial offer, create both dialog sides (monologues),
 * even though the tag will be empty for the monologue requiring the To-tag.
 *
 * Otherwise, try to lookup the 'other side' using via branch value, and tag it
 * using the given To-tag, if this associated monologue didn't have a tag before.
 *
 * Must be called with call->master_lock held in W.
 *
 * `dialogue` must be initialised to zero.
 */
__attribute__((nonnull(1, 2, 3, 4, 7)))
static int call_get_monologue_new(struct call_monologue *monologues[2],
		call_t *call,
		const str *callid,
		const str *fromtag,
		const str *totag,
		const str *viabranch,
		sdp_ng_flags *flags, const endpoint_t *ep)
{
	struct call_monologue *ret, *os = NULL; /* ret - initial offer, os - other side */

	dbg_int("getting monologue for tag '"STR_FORMAT"' in call '"STR_FORMAT"'",
			STR_FMT(fromtag), STR_FMT(&call->callid));

	ret = call_get_monologue_alias(call, fromtag, flags, &flags->sdp, ep);
	if (!ret) {
		/* this is a brand new offer */
		ret = __monologue_create(call, callid);
		__monologue_tag(ret, fromtag);
		goto new_branch;
	}

	dbg_int("found existing monologue");
	/* unkernelize existing monologue medias, which are subscribed to something */
	__monologue_unconfirm(ret, "signalling on existing monologue");

	/* If to-tag is present, retrieve it.
	 * Create a new monologue for the other side, if the monologue with such to-tag not found.
	 */
	if (totag && totag->s) {
		struct call_monologue *monologue = call_get_monologue(call, totag);
		if (!monologue)
			goto new_branch;
	}

	if (!viabranch) {
		/* dialogue complete */
		goto have_dialogue;
	} else {
		os = t_hash_table_lookup(call->viabranches, viabranch);
		if (os) {
			/* previously seen branch, use it */
			__monologue_unconfirm(os, "dialogue/branch association changed");
			goto have_dialogue;
		}
	}

	/* we need both sides of the dialogue even in the initial offer, so create
	 * another monologue without to-tag (to be filled in later) */
new_branch:
	dbg_int("create new \"other side\" monologue for viabranch "STR_FORMAT, STR_FMT0(viabranch));
	os = __monologue_create(call, callid);
	__monologue_viabranch(os, viabranch);
	goto finish;

have_dialogue:
	for (unsigned int i = 0; i < ret->medias->len; i++)
	{
		struct call_media *media = ret->medias->pdata[i];
		if (!media)
			continue;
		IQUEUE_FOREACH(&media->media_subscriptions, ms) {
			if (!ms->attrs.offer_answer)
				continue;
			if (!os)
				os = ms->monologue;
			if (totag && totag->s)
				__monologue_tag(ms->monologue, totag);
			/* There should be only one monologue?
			 * TODO: check if there's more than one-to-one mapping */
			goto finish;
		}
	}

finish:
	if (G_UNLIKELY(!os))
		return -1;
	__tags_associate(ret, os);
	monologues[0] = ret;
	monologues[1] = os;
	return 0;
}

/**
 * Using the From-tag / To-tag get call monologues (dialog). Where:
 * - dialogue[0] is a monologue associated with the From-tag
 * - dialogue[1] is a monologue associated with the To-tag
 *
 * The request will be treated as a brand new offer,
 * in case the To-tag is still not know for this call.
 *
 * The function must be called with call->master_lock held in W.
 *
 * `dialogue` must be initialised to zero.
 */
__attribute__((nonnull(1, 2, 3, 4, 7)))
static int call_get_dialogue(struct call_monologue *monologues[2],
		call_t *call,
		const str *callid,
		const str *fromtag,
		const str *totag,
		const str *viabranch,
		sdp_ng_flags *flags, const endpoint_t *ep)
{
	struct call_monologue *ft, *tt;

	dbg_int("getting dialogue for tags '" STR_FORMAT "'<>'" STR_FORMAT "' in call '" STR_FORMAT "'",
			STR_FMT(fromtag), STR_FMT(totag), STR_FMT(&call->callid));

	/* ft - is always this side's tag (in offer it's message's from-tag, in answer it's message's to-tag)
	 * tt - is always other side's tag (in offer it's message's to-tag, in answer it's message's from-tag)
	 */

	/* we start with the to-tag. if it's not known, we treat it as a branched offer */
	tt = call_get_monologue(call, totag);
	if (!tt)
		return call_get_monologue_new(monologues, call, callid, fromtag, totag, viabranch, flags, ep);

	/* if the from-tag is known already, return that */
	ft = call_get_monologue_alias(call, fromtag, flags, &flags->sdp, ep);
	if (ft) {
		dbg_int("found existing dialogue");

		/* detect whether given ft's medias
		 * already seen as subscribers of tt's medias, otherwise setup tags */
		for (unsigned int i = 0; i < ft->medias->len; i++)
		{
			struct call_media *media = ft->medias->pdata[i];
			if (!media)
				continue;
			/* try to find tt in subscriptions of ft */
			IQUEUE_FOREACH(&media->media_subscriptions, ms) {
				if (ms->monologue && ms->monologue == tt)
					goto done;
			}
		}
		/* it seems ft hasn't seen tt before */
		goto tag_setup;
	}

	/* try to determine the monologue from the viabranch,
	 * or using the top most tt's subscription, if there is one.
	 * Otherwise just create a brand-new one.
	 */
	if (viabranch)
		ft = t_hash_table_lookup(call->viabranches, viabranch);
	/* first possible subscription of tt (other side) */
	if (!ft) {
		/* find by any other's side subscriptions (expected one-monologue to one-monologue talk) */
		for (int i = 0; i < tt->medias->len; i++)
		{
			struct call_media *media = tt->medias->pdata[i];
			if (!media || !media->media_subscriptions.head)
				continue;
			struct media_subscription *ms = media->media_subscriptions.head;
			if (ms->monologue) {
				ft = ms->monologue;
				dbg_int("Found existing monologue '" STR_FORMAT "' for this side, by lookup of other side subscriptions",
						STR_FMT(&ft->tag));
				break;
			}
		}
	}
	/* otherwise create a brand-new one.
	 * The lookup of the offer monologue from the answer monologue is only valid,
	 * if the offer monologue belongs to an unanswered call (empty tag),
	 * hence `ft->tag` has to be empty at this stage.
	 */
	if (!ft)
		ft = __monologue_create(call, callid);
	else if (ft->tag.s) {
		// Allow an updated/changed to-tag in answers unless the flag to
		// suppress this feature is set. A changed to-tag will be stored
		// as a tag alias.
		if (flags->opmode != OP_ANSWER || flags->new_branch
				|| (ML_ISSET(ft, FINAL_RESPONSE) && !flags->provisional))
			ft = __monologue_create(call, callid);
	}

tag_setup:
	if (ft == tt)
		return -1; // it's a hard error to have a monologue talking to itself

	/* the fromtag monologue may be newly created, or half-complete from the totag, or
	 * derived from the viabranch. */
	__monologue_tag(ft, fromtag);

done:
	__monologue_unconfirm(ft, "dialogue signalling event");
	__monologue_unconfirm(tt, "dialogue signalling event");

	__tags_associate(ft, tt);

	/* just provide gotten dialogs,
	 * which have all needed information about subscribers/subscriptions */
	monologues[0] = ft;
	monologues[1] = tt;

	return 0;
}

/* fromtag and totag strictly correspond to the directionality of the message, not to the actual
 * SIP headers. IOW, the fromtag corresponds to the monologue sending this message, even if the
 * tag is actually from the TO header of the SIP message (as it would be in a 200 OK) */
int call_get_mono_dialogue(struct call_monologue *monologues[2],
		call_t *call,
		const str *callid,
		const str *fromtag,
		const str *totag,
		const str *viabranch,
		sdp_ng_flags *flags, const endpoint_t *ep)
{
	/* initial offer */
	if (!totag || !totag->s)
		return call_get_monologue_new(monologues, call, callid, fromtag, NULL, viabranch, flags, ep);

	return call_get_dialogue(monologues, call, callid, fromtag, totag, viabranch, flags, ep);
}

void call_media_stop(struct call_media *m) {
	if (!m)
		return;
	t38_gateway_stop(m->t38_gateway);
#ifdef WITH_TRANSCODING
	media_player_stop(m->players[MP_DEFAULT]);
	media_player_stop(m->players[MP_REC]);
#endif
	audio_player_stop(m);
	codec_handlers_stop(&m->codec_handlers_store, NULL, false);
	rtcp_timer_stop(&m->rtcp_timer);
	mqtt_timer_stop(&m->mqtt_timer);
}


/**
 * Stops media player and all medias of given monologue.
 */
static void monologue_stop(struct call_monologue *ml) {
	/* monologue itself */
	for (unsigned int i = 0; i < ml->medias->len; i++)
	{
		call_media_stop(ml->medias->pdata[i]);
	}
}


__attribute__((nonnull(1)))
static int call_delete_by_id(call_t *c, const str *callid, ng_command_ctx_t *ctx, int64_t delete_delay,
		bool stats);


// call must be locked in W and will be unlocked upon returning
__attribute__((nonnull(1)))
static int call_do_delete_full(call_t *c, int64_t delete_delay) {
	if (delete_delay > 0) {
		ilog(LOG_INFO, "Scheduling deletion of entire call in %" PRId64 " seconds", delete_delay / 1000000L);
		c->deleted_us = rtpe_now + delete_delay;
		rwlock_unlock_w(&c->master_lock);

		redis_update_onekey(c, rtpe_redis_write);
	}
	else {
		ilog(LOG_INFO, "Deleting entire call");
		rwlock_unlock_w(&c->master_lock);
		call_destroy(c);
	}

	obj_release(c);

	return 0;
}

// call must be locked in W and will be unlocked upon returning
__attribute__((nonnull(1)))
static int call_delete_full(call_t *c, const str *callid, ng_command_ctx_t *ctx, int64_t delete_delay,
		bool stats)
{
	if (ctx && stats)
		ng_call_stats(ctx, c, NULL, NULL, NULL);

	c->destroyed = rtpe_now;

	// short-cut is possible only if there are no call ID aliases
	if (c->callid_aliases.length != 0)
		return call_delete_by_id(c, callid, ctx, delete_delay, stats);

	IQUEUE_FOREACH(&c->monologues, ml)
		monologue_stop(ml);

	return call_do_delete_full(c, delete_delay);
}


// call must be locked in W and will be unlocked upon returning
__attribute__((nonnull(1, 2)))
static int call_delete_monologue(call_t *c, const str *callid, struct call_monologue *ml,
		const str *fromtag, const str *totag,
		ng_command_ctx_t *ctx, int64_t delete_delay,
		bool stats)
{
	c->destroyed = rtpe_now;

	monologue_stop(ml);

	/* check, if we have some associated monologues left, which have own associations
	 * which means they need a media to flow */
	monologue_delete_iter(ml, delete_delay);

	/* if there are no associated dialogs, which still require media, then additionally
	 * ensure, whether we can afford to destroy the whole call now.
	 * Maybe some of them still need a media to flow */
	bool del_stop = false;
	del_stop = call_monologues_associations_left(c);

	if (!del_stop)
		return call_delete_full(c, callid, ctx, delete_delay, stats);

	if (ctx && stats)
		ng_call_stats(ctx, c, fromtag, totag, NULL);

	rwlock_unlock_w(&c->master_lock);

	redis_update_onekey(c, rtpe_redis_write);
	obj_release(c);

	return 0;
}


// call must be locked in W and will be unlocked upon returning
static int call_delete_by_id(call_t *c, const str *callid, ng_command_ctx_t *ctx, int64_t delete_delay,
		bool stats)
{
	IQUEUE_FOREACH(&c->monologues, ml) {
		if (str_cmp_str(&ml->call_id, callid))
			continue;

		monologue_stop(ml);
		monologue_delete_iter(ml, delete_delay);
	}

	if (!call_monologues_associations_left(c))
		return call_do_delete_full(c, delete_delay);

	rwlock_unlock_w(&c->master_lock);

	redis_update_onekey(c, rtpe_redis_write);
	obj_release(c);

	return 0;
}


// call must be locked in W.
// unlocks the call and releases the reference prior to returning, even on error.
int call_delete_branch(call_t *c, const str *callid, const str *branch,
	const str *fromtag, const str *totag, ng_command_ctx_t *ctx, int64_t delete_delay,
	bool stats)
{
	const str *match_tag;

	if (delete_delay < 0)
		delete_delay = rtpe_config.delete_delay_us;
	else
		delete_delay *= 1000000L;

	IQUEUE_FOREACH(&c->monologues, ml) {
		ml->terminated = rtpe_now;
		ml->term_reason = REGULAR;
	}

	if (!fromtag || !fromtag->len)
		return call_delete_full(c, callid, ctx, delete_delay, stats);

	if ((!totag || !totag->len) && branch && branch->len) {
		// try a via-branch match
		__auto_type ml = t_hash_table_lookup(c->viabranches, branch);
		if (ml)
			return call_delete_monologue(c, callid, ml, fromtag, totag, ctx, delete_delay, stats);
	}

	match_tag = (totag && totag->len) ? totag : fromtag;

	__auto_type ml = call_get_monologue(c, match_tag);
	if (ml)
		return call_delete_monologue(c, callid, ml, fromtag, totag, ctx, delete_delay, stats);

	if (branch && branch->len) {
		// also try a via-branch match here
		ml = t_hash_table_lookup(c->viabranches, branch);
		if (ml)
			return call_delete_monologue(c, callid, ml, fromtag, totag, ctx, delete_delay, stats);
	}

	/* IMPORTANT!
	 * last resort: try the from-tag, if we tried the to-tag before and see,
	 * if the associated dialogue has an empty tag (unknown).
	 * If that condition is met, then we delete the entire call.
	 *
	 * A use case for that is: `delete` done with from-tag and to-tag,
	 * right away after an `offer` without the to-tag and without use of via-branch.
	 * Then, looking up the offer side of the call through the from-tag
	 * and then checking, if the call has not been answered (answer side has an empty to-tag),
	 * gives a clue whether to delete an entire call. */
	if (match_tag == totag) {
		ml = call_get_monologue(c, fromtag);
		if (ml) {
			struct call_monologue *sub_ml = ml_medias_subscribed_to_single_ml(ml);
			if (sub_ml && !sub_ml->tag.len)
				return call_delete_monologue(c, callid, ml, fromtag, totag, ctx, delete_delay, stats);
		}
	}

	ilog(LOG_INFO, "Tag '" STR_FORMAT "' in delete message not found, ignoring",
			STR_FMT(match_tag));

	rwlock_unlock_w(&c->master_lock);
	obj_release(c);

	return -1;
}


int call_delete_branch_by_id(const str *callid, const str *branch,
	const str *fromtag, const str *totag, ng_command_ctx_t *ctx, int64_t delete_delay)
{
	call_t *c = call_get(callid);
	if (!c) {
		ilog(LOG_INFO, "Call-ID to delete not found");
		return -1;
	}
	return call_delete_branch(c, callid, branch, fromtag, totag, ctx, delete_delay, false);
}

struct call_media *call_make_transform_media(struct call_monologue *ml, const str *type, enum media_type type_id,
		const str *media_id, const endpoint_t *remote, const str *interface)
{
	struct call_media *ret = call_get_media(ml, type, type_id, media_id, false, ml->medias->len + 1,
			str_ht_null());
	if (!ret)
		return NULL;

	if (!media_id->len)
		generate_mid(ret, ret->unique_id);

	ret->protocol = &transport_protocols[PROTO_RTP_AVP];
	bf_set(&ret->media_flags, MEDIA_FLAG_SEND | MEDIA_FLAG_RECV | MEDIA_FLAG_RTCP_MUX);

	ret->desired_family = remote->address.family;
	__init_interface(ret, interface, 1);

	struct endpoint_map *em = __get_endpoint_map(ret, 1, remote, NULL, true);
	if (!em)
		return NULL;

	__num_media_streams(ret, 1);

	if (!media_open_ports(ret))
		return NULL;

	return ret;
}

bool monologue_transform(struct call_monologue *ml, sdp_ng_flags *flags, medias_q *out_q) {
	__auto_type q = &flags->medias;

	for (__auto_type l = q->head; l; l = l->next) {
		__auto_type media = l->data;

		if (!media->destination.address.family)
			return false;

		__auto_type m = call_make_transform_media(ml, &media->type, codec_get_type(&media->type),
				&media->id, &media->destination, &flags->interface);

		if (!m)
			return false;

		media->id = m->media_id;
		t_queue_push_tail(out_q, m);

		// subscribe to itself
		add_media_subscription(m, m, NULL);

		__auto_type ps = m->streams.head;
		ps->advertised_endpoint = ps->endpoint = media->destination;
		__add_sink_handler(&ps->rtp_sinks, ps, NULL);

		if (!codec_handler_transform(m, &media->codecs))
			return false;

		if (!__init_streams(m, NULL, flags))
			return false;
	}

	return true;
}

__attribute__((nonnull(1, 2, 3)))
static bool monologue_call_create_media(struct call_monologue *ml, sdp_ng_flags *flags,
		const str *type, unsigned int idx, const str_q *codecs)
{
	__auto_type m = call_get_media(ml, type, codec_get_type(type), NULL, false, idx, str_ht_null());
	if (!m)
		return false;

	m->protocol = flags->transport_protocol ?: &transport_protocols[PROTO_RTP_AVP];
	bf_set(&m->media_flags, MEDIA_FLAG_SEND | MEDIA_FLAG_RECV
			| MEDIA_FLAG_SETUP_ACTIVE | MEDIA_FLAG_SETUP_PASSIVE
			| MEDIA_FLAG_DTLS | MEDIA_FLAG_SDES);
	if (flags->dtls_off)
		MEDIA_CLEAR(m, DTLS);
	if (flags->sdes_off)
		MEDIA_CLEAR(m, SDES);

	__rtcp_mux_set(flags, m);
	media_init_from_flags(m, flags);
	media_set_audio_player(m, flags);
	media_gen_media_id(m, flags);

	ice_set_options(flags, m, false);

	m->desired_family = flags->address_family;

	if (!codecs || !codecs->length)
		codecs = &flags->codec_offer;

	codec_store_create(&m->codecs, codecs);
	codec_store_strip(&m->codecs, &flags->codec_strip, flags->codec_except);

	if (m->type_id == MT_AUDIO || m->type_id == MT_VIDEO)
		codec_store_synthesise_basic(&m->codecs, "create media");

	__generate_crypto(flags, m, NULL);

	int num_ports = (flags->rtcp_mux_require || !m->protocol->rtp) ? 1 : 2;
	__init_interface(m, &flags->interface, num_ports);
	MEDIA_SET(m, INITIALIZED);

	if (!__get_endpoint_map(m, num_ports, NULL, NULL, true))
		return false;
	__endpoint_map_want_port(m->endpoint_map, flags->local_ports, m->index - 1);
	__num_media_streams(m, num_ports);

	if (!__init_streams(m, NULL, flags))
		return false;
	__ice_init(m);

	return true;
}

bool monologue_call_create(struct call_monologue *ml, sdp_ng_flags *flags) {
	if (!flags->medias.length) {
		// default: one audio media
		if (!monologue_call_create_media(ml, flags, STR_PTR("audio"), 1, NULL))
			return false;
	}
	else {
		unsigned int idx = 1;

		for (auto_iter(l, flags->medias.head); l; l = l->next) {
			__auto_type m = l->data;
			bool ok = monologue_call_create_media(ml, flags, &m->type, idx++, &m->codec_list);
			if (!ok)
				return false;
		}
	}

	monologue_bundle_offer(ml, flags);
	monologue_bundle_check_consistency(ml);
	monologue_bundle_check_heads(ml);

	if (!monologue_open_ports(ml)) {
		ilog(LOG_ERR, "Error allocating media ports");
		return false;
	}

	monologue_bundle_set_fds(ml);
	monologue_bundle_set_sinks(ml);

	monologue_media_start(ml);

	return true;
}


bool monologue_call_create_answer(struct call_monologue *ml, sdp_ng_flags *flags, sdp_streams_q *streams) {
	__call_monologue_init_from_flags(ml, NULL, flags);

	g_auto(str_ht) mid_tracker = str_ht_new();

	for (__auto_type l = streams->head; l; l = l->next)
	{
		struct stream_params *sp = l->data;
		struct call_media *media = __get_media(ml, sp, flags, 0, mid_tracker);

		if (!media)
			continue;

		media_init_from_flags(media, flags);
		media_set_audio_player(media, flags);
		media_update_protocol(media, sp);
		media_answer_media_id(media, sp);
		media_loop_protect(sp, media);
		media_update_flags(media, sp);
		media_update_crypto(media, sp, flags);
		media_update_format(media, sp);
		media_set_ptime(media, sp, flags->ptime, 0);
		media_update_extmap(media, sp, NULL, flags);

		codec_store_populate(&media->codecs, &sp->codecs,
				.codec_set = flags->codec_set,
				.allow_asymmetric = !!flags->allow_asymmetric_codecs);
		codec_store_strip(&media->codecs, &flags->codec_strip, flags->codec_except);
		codec_store_offer(&media->codecs, &flags->codec_offer, &sp->codecs);

		__dtls_logic(flags, media, sp);

		if (!__init_streams(media, sp, flags))
			return false;

		bf_copy(&media->media_flags, MEDIA_FLAG_RECV, &sp->sp_flags, SP_FLAG_SEND);
		bf_copy(&media->media_flags, MEDIA_FLAG_SEND, &sp->sp_flags, SP_FLAG_RECV);

		ice_accept(flags, media, sp);

		MEDIA_SET(media, INITIALIZED);

		rtp_payload_type *pref_dest_codec = NULL;
		g_auto(supp_ht) supplemental_sinks;
		check_codec_list(&supplemental_sinks, &pref_dest_codec, media);

		codec_update_media_source_handlers(media, .flags = flags,
				.pref_dest_codec = pref_dest_codec, .supp_sinks = supplemental_sinks);
		codec_update_media_handlers(media);

		media_make_audio_player(media, pref_dest_codec, flags);

		update_init_subscribers(media, sp, flags, flags->opmode);

		__media_unconfirm(media, "create answer event");

		audio_player_activate(media);

		sdp_sp_move(&media->sp, sp);
	}

	monologue_media_start(ml);

	return true;
}


void call_unlock_release(call_t *c) {
	rwlock_unlock_w(&c->master_lock);
	obj_put(c);
}


void call_q_unlock_release(call_q *calls) {
	while (calls->length) {
		__auto_type call = t_queue_pop_head(calls);
		if (!call)
			continue;
		call_unlock_release(call);
	}
}


static void checkpoint_clear_snapshot(struct call_checkpoint *cp) {
	redis_snapshot_free(&cp->snapshot);
	cp->pending = false;
}

static void checkpoint_offer_one(call_t *call, struct call_monologue *ml, bool enable) {
	if (!ml)
		return;
	if (!ml->checkpoint) {
		if (!enable)
			return;
		ml->checkpoint = g_new0(__typeof(*ml->checkpoint), 1);
	}
	// consecutive offers belong to the same uncommitted exchange: keep the
	// committed snapshot, or a later rollback restores a rejected offer
	if (ml->checkpoint->pending)
		return;
	checkpoint_clear_snapshot(ml->checkpoint);
	ml->checkpoint->snapshot = redis_snapshot_encode(call, ml);
	ml->checkpoint->pending = true;
}

void call_checkpoint_offer(call_t *call, struct call_monologue *offerer,
		struct call_monologue *answerer, bool enable)
{
	// a dialogue is tracked if either side is, so both are checkpointed together
	bool tracked = enable
			|| (offerer && offerer->checkpoint)
			|| (answerer && answerer->checkpoint);
	checkpoint_offer_one(call, offerer, tracked);
	checkpoint_offer_one(call, answerer, tracked);
}

static void checkpoint_commit_one(struct call_monologue *ml) {
	if (ml && ml->checkpoint && ml->checkpoint->pending)
		checkpoint_clear_snapshot(ml->checkpoint);
}

void call_checkpoint_answer(call_t *call, struct call_monologue *a, struct call_monologue *b) {
	checkpoint_commit_one(a);
	checkpoint_commit_one(b);
}

int call_checkpoint_rollback(call_t *call, struct call_monologue *a, struct call_monologue *b) {
	if (!redis_snapshot_apply(call, a, b))
		return 0;

	call->last_signal_us = rtpe_now;
	call->signal_seq++;
	return 1;
}

void call_checkpoint_free_all(call_t *call) {
	IQUEUE_FOREACH(&call->monologues, ml) {
		if (!ml->checkpoint)
			continue;
		redis_snapshot_free(&ml->checkpoint->snapshot);
		g_free(ml->checkpoint);
		ml->checkpoint = NULL;
	}
}
