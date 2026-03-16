#ifdef HAVE_LIBVALKEY
/*
 * Valkey (or Redis) Cluster backend for call persistence (--valkey-cluster).
 *
 * The Valkey-specific logic lives here. redis.c provides three interfaces:
 *
 *   - redis_call_serialize()    serializes a call in the same format as the
 *                               writes to a standalone Redis.
 *   - redis_call_deserialize()  restores a call from such data, through the
 *                               same code as a restore from Redis.
 *   - redis_register_cluster()  makes redis_update_onekey() and
 *                               redis_delete() hand calls to this module.
 *
 * TLS uses the context of --redis-cafile and friends (redis_tls_start()), so
 * that the server certificates are checked in the same way.
 */

#include "redis_cluster.h"
#include "redis.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <glib.h>
#include <stdbool.h>
#include <inttypes.h>
#include <valkey/valkey.h>
#include <valkey/cluster.h>
#include <valkey/async.h>
#include <valkey/adapters/libevent.h>
#include <event2/thread.h>

#include "log_d.h"
#include "main.h"
#include "call.h"
#include "str.h"
#include "helpers.h"


#define CLUSTER_MAX_ERRORS 5
#define CLUSTER_CONNECT_TIMEOUT_MS 5000
#define CLUSTER_CMD_TIMEOUT_MS 5000

/*
 * Retry-with-backoff for cluster command failures.
 *
 * libvalkey handles MOVED/ASK redirects and TRYAGAIN/CLUSTERDOWN
 * retries internally (up to max_retry_count=5), but with NO backoff.
 * These internal retries are exhausted near-instantly — too fast for a
 * real failover that takes 5–15 seconds.
 *
 * More critically, when a master is unreachable (dead node), libvalkey
 * gets a NULL reply or connection error — not a MOVED redirect, because
 * the dead node can't respond at all. libvalkey does NOT retry these.
 *
 * Our application-level retry covers both gaps:
 *   1. Dead node (NULL reply) — sleep, reconnect (forces CLUSTER SLOTS
 *      to discover the promoted replica), retry
 *   2. CLUSTERDOWN after libvalkey's own retries are exhausted — sleep
 *      for the failover to complete, reconnect, retry
 *
 * Backoff: 1s, 2s, 3s, 3s, 3s = 12s total sleep. Combined with
 * command timeouts (~5s each), covers ~17s — beyond Valkey's default
 * cluster-node-timeout of 15s.
 *
 * The lock (vc->lock) is RELEASED during sleep so that operations
 * targeting healthy slots can proceed concurrently.
 */
#define CLUSTER_CMD_MAX_RETRIES_DEFAULT 5  /* retries after initial failure */
#define CLUSTER_RETRY_BACKOFF_US   1000000 /* 1s initial, capped at 3s */
#define CLUSTER_RETRY_MAX_US       3000000 /* 3s cap */

/* Lighter retry for notification GET — event-loop driven, will re-trigger */
#define CLUSTER_NOTIFY_MAX_RETRIES 2
#define CLUSTER_NOTIFY_RETRY_US    500000  /* 500ms */

/* libvalkey's internal retry for MOVED/ASK/TRYAGAIN/CLUSTERDOWN (no backoff) */
#define CLUSTER_LIBVALKEY_MAX_RETRY 5

static int cluster_cmd_max_retries(void) {
	int r = rtpe_config.valkey_cluster_retries;
	return r > 0 ? r : CLUSTER_CMD_MAX_RETRIES_DEFAULT;
}

/* Global cluster context — owned by this module */
struct redis_cluster *rtpe_valkey_cluster;

/*
 * No ABI collision: redis_compat.h ensures only libvalkey is linked (no
 * libhiredis), so freeReplyObject() is unambiguously libvalkey's version.
 */


/* ----------------------------------------------------------------
 * Retry helpers
 * ---------------------------------------------------------------- */

/* Mirrors redis_count_err_and_disable() from redis.c. Caller must hold vc->lock. */
static void cluster_count_err_and_disable(struct redis_cluster *vc) {
	int allowed_errors = atomic_get_na(&rtpe_config.redis_allowed_errors);
	int64_t disable_time_us = atomic_get_na(&rtpe_config.redis_disable_time_us);

	if (allowed_errors < 0)
		return;

	vc->consecutive_errors++;
	if (vc->consecutive_errors > allowed_errors) {
		vc->restore_tick_us = rtpe_now + disable_time_us;
		ilog(LOG_WARNING, "Valkey cluster disabled for %" PRId64 " seconds after %d consecutive errors",
				disable_time_us / 1000000L, vc->consecutive_errors);
	}
}

/* Returns true if cluster is in cooldown. Clears cooldown when expired. Caller must hold vc->lock. */
static bool cluster_is_disabled(struct redis_cluster *vc) {
	if (vc->restore_tick_us <= 0)
		return false;
	if (vc->restore_tick_us > rtpe_now) {
		ilog(LOG_WARNING, "Valkey cluster disabled, %" PRId64 "s remaining",
				(vc->restore_tick_us - rtpe_now) / 1000000L);
		return true;
	}
	/* cooldown expired */
	ilog(LOG_INFO, "Valkey cluster re-enabling after cooldown");
	vc->restore_tick_us = 0;
	vc->consecutive_errors = 0;
	return false;
}

/*
 * Classify a command result as retryable or permanent.
 *
 * libvalkey already retried MOVED/ASK/TRYAGAIN/CLUSTERDOWN internally
 * (up to 5 times, no backoff). If we still see CLUSTERDOWN, the cluster
 * is still reforming — retryable with backoff. NULL reply or cc->err
 * means the node is unreachable — retryable. Other VALKEY_REPLY_ERROR
 * (WRONGTYPE, OOM) are application-level — not retryable.
 */
static bool cluster_should_retry(valkeyClusterContext *cc, valkeyReply *rr) {
	/* NULL reply — connection lost or timeout (dead node) */
	if (!rr)
		return true;

	/* connection-level error on the context */
	if (cc && cc->err)
		return true;

	/* reply-level errors */
	if (rr->type == VALKEY_REPLY_ERROR) {
		if (rr->len >= 11 && strncmp(rr->str, "CLUSTERDOWN", 11) == 0)
			return true;
		/* WRONGTYPE, OOM, etc. — application errors, not retryable */
		return false;
	}

	/* success — no retry needed */
	return false;
}


/* ----------------------------------------------------------------
 * Connection management
 * ---------------------------------------------------------------- */

static int valkey_cluster_check_conn(struct redis_cluster *vc) {
	if (cluster_is_disabled(vc))
		return -1;
	if (!vc->cc) {
		vc->state = CLUSTER_STATE_DISCONNECTED;
		return -1;
	}
	if (vc->cc->err) {
		ilog(LOG_WARNING, "Valkey cluster connection error: %s", vc->cc->errstr);
		vc->consecutive_errors++;
		if (vc->consecutive_errors >= CLUSTER_MAX_ERRORS) {
			ilog(LOG_ERR, "Valkey cluster: too many errors (%d), reconnecting",
					vc->consecutive_errors);
			valkeyClusterFree(vc->cc);
			vc->cc = NULL;
			vc->state = CLUSTER_STATE_DISCONNECTED;
			return -1;
		}
	}
	return 0;
}

/* TLS on a connection to a cluster node, with the context of --redis-cafile:
 * libvalkey passes back the "tls" pointer of the options, unused here */
static int cluster_tls_init(valkeyContext *c, struct valkeyTLSContext *unused) {
	const char *name = rtpe_config.redis_tls_server_name ? : c->tcp.host;
	if (redis_tls_start(c, name, 0, NULL))
		return VALKEY_ERR;
	return VALKEY_OK;
}

static valkeyClusterContext *valkey_cluster_connect_ctx(const char *seed_nodes, int db,
		const char *auth, bool tls)
{
	valkeyClusterContext *cc;

	struct timeval connect_tv = {
		.tv_sec  = rtpe_config.redis_connect_timeout ? rtpe_config.redis_connect_timeout / 1000 :
				CLUSTER_CONNECT_TIMEOUT_MS / 1000,
		.tv_usec = rtpe_config.redis_connect_timeout ?
				(rtpe_config.redis_connect_timeout % 1000) * 1000 : 0,
	};
	struct timeval cmd_tv = {
		.tv_sec  = rtpe_config.redis_cmd_timeout ? rtpe_config.redis_cmd_timeout / 1000 :
				CLUSTER_CMD_TIMEOUT_MS / 1000,
		.tv_usec = rtpe_config.redis_cmd_timeout ?
				(rtpe_config.redis_cmd_timeout % 1000) * 1000 : 0,
	};

	valkeyClusterOptions opts = {0};
	opts.initial_nodes = seed_nodes;
	opts.connect_timeout = &connect_tv;
	opts.command_timeout = &cmd_tv;
	opts.max_retry = CLUSTER_LIBVALKEY_MAX_RETRY;
	if (db > 0)
		opts.select_db = db;
	if (auth && *auth)
		opts.password = auth;
	if (tls) {
		opts.tls = (void *) 1;	// only checked to be set
		opts.tls_init_fn = cluster_tls_init;
	}
	cc = valkeyClusterConnectWithOptions(&opts);
	if (!cc) {
		ilog(LOG_ERR, "Valkey cluster: failed to allocate context");
		return NULL;
	}
	if (cc->err) {
		ilog(LOG_ERR, "Valkey cluster connect error: %s", cc->errstr);
		valkeyClusterFree(cc);
		return NULL;
	}

	/* verify connectivity with PING to first available master */
	valkeyClusterNodeIterator ni;
	valkeyClusterInitNodeIterator(&ni, cc);
	valkeyClusterNode *ping_node;
	valkeyReply *rr = NULL;
	while ((ping_node = valkeyClusterNodeNext(&ni)) != NULL) {
		if (ping_node->role != VALKEY_ROLE_PRIMARY)
			continue;
		rr = valkeyClusterCommandToNode(cc, ping_node, "PING");
		break;
	}
	if (!rr || rr->type == VALKEY_REPLY_ERROR) {
		ilog(LOG_ERR, "Valkey cluster PING failed: %s (cc->err=%d: %s)",
				rr ? rr->str : "null reply",
				cc->err, cc->errstr);
		if (rr)
			freeReplyObject(rr);
		valkeyClusterFree(cc);
		return NULL;
	}
	freeReplyObject(rr);

	ilog(LOG_INFO, "Valkey cluster connected to %s (db=%d)", seed_nodes, db);
	return cc;
}

static int valkey_cluster_reconnect(struct redis_cluster *vc) {
	if (vc->cc)
		valkeyClusterFree(vc->cc);

	vc->cc = valkey_cluster_connect_ctx(vc->seed_nodes, vc->db, vc->auth, vc->tls);
	if (!vc->cc) {
		vc->state = CLUSTER_STATE_DISCONNECTED;
		return -1;
	}
	vc->state = CLUSTER_STATE_CONNECTED;
	vc->consecutive_errors = 0;
	return 0;
}

/*
 * Reconnect for retry — same as valkey_cluster_reconnect() but does NOT
 * reset consecutive_errors (caller manages error tracking across retries).
 * Forces CLUSTER SLOTS via new connection to discover promoted replicas.
 * Caller must hold vc->lock.
 */
static void cluster_reconnect_for_retry(struct redis_cluster *vc) {
	if (vc->cc)
		valkeyClusterFree(vc->cc);
	vc->cc = valkey_cluster_connect_ctx(vc->seed_nodes, vc->db, vc->auth, vc->tls);
	if (vc->cc)
		vc->state = CLUSTER_STATE_CONNECTED;
	else
		vc->state = CLUSTER_STATE_DISCONNECTED;
}

/* Reconnect the notify_cc context. Caller must hold the appropriate lock. */
static void cluster_notify_reconnect(struct redis_cluster *vc) {
	if (vc->notify_cc)
		valkeyClusterFree(vc->notify_cc);
	vc->notify_cc = valkey_cluster_connect_ctx(vc->seed_nodes, vc->db, vc->auth, vc->tls);
}


/* ----------------------------------------------------------------
 * Generic retry wrapper
 * ---------------------------------------------------------------- */

/* Command callback for generic retry wrapper */
typedef valkeyReply *(*cluster_cmd_fn)(valkeyClusterContext *cc, void *arg);

struct cluster_cmd_arg {
	const char *key;
	size_t key_len;
	const char *val;    /* NULL for DEL/GET */
	size_t val_len;
	int expires;        /* 0 for DEL/GET */
};

struct cluster_retry_cfg {
	mutex_t *lock;
	valkeyClusterContext **cc_ptr;
	void (*reconnect_fn)(struct redis_cluster *);
	int max_retries;
	int64_t base_delay_us;
	int64_t max_delay_us;    /* if == base_delay_us → constant backoff */
	const char *op_name;     /* "SET", "DEL", "GET" for logging */
};

static valkeyReply *cmd_set(valkeyClusterContext *cc, void *arg) {
	struct cluster_cmd_arg *a = arg;
	return valkeyClusterCommand(cc, "SET %b %b EX %d",
			a->key, a->key_len, a->val, a->val_len, a->expires);
}
static valkeyReply *cmd_del(valkeyClusterContext *cc, void *arg) {
	struct cluster_cmd_arg *a = arg;
	return valkeyClusterCommand(cc, "DEL %b", a->key, a->key_len);
}
static valkeyReply *cmd_get(valkeyClusterContext *cc, void *arg) {
	struct cluster_cmd_arg *a = arg;
	return valkeyClusterCommand(cc, "GET %b", a->key, a->key_len);
}

static valkeyReply *cluster_cmd_with_retry(struct redis_cluster *vc,
		const struct cluster_retry_cfg *cfg,
		cluster_cmd_fn cmd_fn, void *cmd_arg)
{
	valkeyReply *rr = NULL;

	for (int attempt = 0; attempt <= cfg->max_retries; attempt++) {
		if (attempt > 0) {
			int64_t sleep_us = cfg->base_delay_us * attempt;
			if (sleep_us > cfg->max_delay_us)
				sleep_us = cfg->max_delay_us;
			ilog(LOG_WARNING, "Valkey cluster %s retry %d/%d (%.1fs backoff)",
					cfg->op_name, attempt, cfg->max_retries,
					(double)sleep_us / 1e6);
			usleep(sleep_us);
		}

		mutex_lock(cfg->lock);
		if (attempt > 0)
			cfg->reconnect_fn(vc);
		if (!*cfg->cc_ptr) {
			mutex_unlock(cfg->lock);
			continue;
		}
		rr = cmd_fn(*cfg->cc_ptr, cmd_arg);
		bool retryable = cluster_should_retry(*cfg->cc_ptr, rr);
		mutex_unlock(cfg->lock);

		if (rr && rr->type != VALKEY_REPLY_ERROR)
			return rr;   /* success */
		if (!retryable) {
			if (rr && rr->type == VALKEY_REPLY_ERROR)
				ilog(LOG_ERR, "Valkey cluster %s: non-retryable error: %.*s",
						cfg->op_name, (int)rr->len, rr->str);
			return rr;   /* permanent failure */
		}
		if (attempt == 0)
			ilog(LOG_WARNING, "Valkey cluster %s failed: %s (entering retry)",
					cfg->op_name, rr ? rr->str : "null reply");
		if (rr) { freeReplyObject(rr); rr = NULL; }
	}
	return rr;  /* all retries exhausted — NULL */
}


struct redis_cluster *valkey_cluster_new(const char *seed_nodes, int db, const char *auth,
		bool tls) {
	struct redis_cluster *vc = g_new0(struct redis_cluster, 1);

	vc->seed_nodes = g_strdup(seed_nodes);
	vc->db = db;
	vc->auth = auth ? g_strdup(auth) : NULL;
	vc->tls = tls;
	mutex_init(&vc->lock);
	mutex_init(&vc->notify_lock);
	vc->notify_nodes = g_ptr_array_new();

	vc->cc = valkey_cluster_connect_ctx(seed_nodes, db, auth, tls);
	if (!vc->cc) {
		if (!rtpe_config.no_redis_required) {
			g_free(vc->seed_nodes);
			g_free(vc->auth);
			g_ptr_array_free(vc->notify_nodes, TRUE);
			g_free(vc);
			return NULL;
		}
		vc->state = CLUSTER_STATE_DISCONNECTED;
		ilog(LOG_WARNING, "Valkey cluster: starting without connection (no-redis-required)");
	}
	else {
		vc->state = CLUSTER_STATE_CONNECTED;
	}

	/* second sync context for notification GET path */
	vc->notify_cc = valkey_cluster_connect_ctx(seed_nodes, db, auth, tls);
	if (!vc->notify_cc)
		ilog(LOG_WARNING, "Valkey cluster: notification context failed, notifications may be degraded");

	return vc;
}


void valkey_cluster_close(struct redis_cluster *vc) {
	if (!vc)
		return;

	/*
	 * Lock ordering: notify_lock before vc->lock.
	 * This matches the notify loop which holds notify_lock, then
	 * acquires vc->lock inside discover_masters_unlocked().
	 */
	mutex_lock(&vc->notify_lock);

	if (vc->notify_ev_base)
		event_base_loopbreak(vc->notify_ev_base);

	for (unsigned int i = 0; i < vc->notify_nodes->len; i++) {
		struct cluster_notify_node *nn = g_ptr_array_index(vc->notify_nodes, i);
		if (nn->actx)
			valkeyAsyncDisconnect(nn->actx);
		g_free(nn->host);
		g_free(nn);
	}
	g_ptr_array_free(vc->notify_nodes, TRUE);
	vc->notify_nodes = NULL;

	if (vc->notify_ev_base)
		event_base_free(vc->notify_ev_base);
	vc->notify_ev_base = NULL;

	mutex_unlock(&vc->notify_lock);

	mutex_lock(&vc->lock);

	if (vc->notify_cc)
		valkeyClusterFree(vc->notify_cc);
	vc->notify_cc = NULL;

	if (vc->cc)
		valkeyClusterFree(vc->cc);
	vc->cc = NULL;

	mutex_unlock(&vc->lock);

	g_free(vc->seed_nodes);
	g_free(vc->auth);
	g_free(vc);
}


/* ----------------------------------------------------------------
 * Write: SET
 * ---------------------------------------------------------------- */

void valkey_cluster_update_onekey(call_t *c, struct redis_cluster *vc) {
	if (!vc)
		return;
	if (IS_FOREIGN_CALL(c))
		return;

	/* pre-flight: check state + serialize (under locks) */
	mutex_lock(&vc->lock);

	if (cluster_is_disabled(vc)) {
		mutex_unlock(&vc->lock);
		return;
	}
	if (vc->state == CLUSTER_STATE_DISCONNECTED) {
		if (valkey_cluster_reconnect(vc)) {
			mutex_unlock(&vc->lock);
			return;
		}
	}
	if (valkey_cluster_check_conn(vc)) {
		mutex_unlock(&vc->lock);
		return;
	}

	unsigned int redis_expires_s = rtpe_config.redis_expires_secs;

	atomic64_set_na(&c->last_redis_update_us, rtpe_now);

	rwlock_lock_r(&c->master_lock);

	c->redis_hosted_db = vc->db;

	arena_t bbuf;
	void *to_free = NULL;
	str result = redis_call_serialize(c, &bbuf, &to_free);

	rwlock_unlock_r(&c->master_lock);

	if (!result.len) {
		mutex_unlock(&vc->lock);
		g_free(to_free);
		arena_free(&bbuf);
		return;
	}

	mutex_unlock(&vc->lock);

	/* retry wrapper replaces inline loop */
	struct cluster_cmd_arg arg = {
		.key = c->callid.s, .key_len = c->callid.len,
		.val = result.s, .val_len = result.len,
		.expires = redis_expires_s,
	};
	struct cluster_retry_cfg cfg = {
		.lock = &vc->lock, .cc_ptr = &vc->cc,
		.reconnect_fn = cluster_reconnect_for_retry,
		.max_retries = cluster_cmd_max_retries(),
		.base_delay_us = CLUSTER_RETRY_BACKOFF_US,
		.max_delay_us = CLUSTER_RETRY_MAX_US,
		.op_name = "SET",
	};
	valkeyReply *rr = cluster_cmd_with_retry(vc, &cfg, cmd_set, &arg);

	mutex_lock(&vc->lock);
	if (rr && rr->type != VALKEY_REPLY_ERROR) {
		vc->consecutive_errors = 0;
		vc->restore_tick_us = 0;
	} else {
		cluster_count_err_and_disable(vc);
	}
	mutex_unlock(&vc->lock);

	if (rr) freeReplyObject(rr);
	g_free(to_free);
	arena_free(&bbuf);
}


/* ----------------------------------------------------------------
 * Delete: DEL
 * ---------------------------------------------------------------- */

void valkey_cluster_delete(call_t *c, struct redis_cluster *vc) {
	if (!vc)
		return;
	if (IS_FOREIGN_CALL(c))
		return;
	if (c->redis_hosted_db < 0)
		return;

	/* pre-flight */
	mutex_lock(&vc->lock);

	if (cluster_is_disabled(vc)) {
		mutex_unlock(&vc->lock);
		return;
	}
	if (vc->state == CLUSTER_STATE_DISCONNECTED) {
		if (valkey_cluster_reconnect(vc)) {
			mutex_unlock(&vc->lock);
			return;
		}
	}
	if (valkey_cluster_check_conn(vc)) {
		mutex_unlock(&vc->lock);
		return;
	}

	mutex_unlock(&vc->lock);

	/* retry wrapper replaces inline loop */
	struct cluster_cmd_arg arg = {
		.key = c->callid.s, .key_len = c->callid.len,
	};
	struct cluster_retry_cfg cfg = {
		.lock = &vc->lock, .cc_ptr = &vc->cc,
		.reconnect_fn = cluster_reconnect_for_retry,
		.max_retries = cluster_cmd_max_retries(),
		.base_delay_us = CLUSTER_RETRY_BACKOFF_US,
		.max_delay_us = CLUSTER_RETRY_MAX_US,
		.op_name = "DEL",
	};
	valkeyReply *rr = cluster_cmd_with_retry(vc, &cfg, cmd_del, &arg);

	mutex_lock(&vc->lock);
	if (rr && rr->type != VALKEY_REPLY_ERROR) {
		vc->consecutive_errors = 0;
		vc->restore_tick_us = 0;
	} else {
		cluster_count_err_and_disable(vc);
	}
	mutex_unlock(&vc->lock);

	if (rr) freeReplyObject(rr);
}


/* ----------------------------------------------------------------
 * Wipe: FLUSHDB on each master
 * ---------------------------------------------------------------- */

void valkey_cluster_wipe(struct redis_cluster *vc) {
	if (!vc)
		return;

	LOCK(&vc->lock);

	if (vc->state == CLUSTER_STATE_DISCONNECTED) {
		if (valkey_cluster_reconnect(vc))
			return;
	}
	if (valkey_cluster_check_conn(vc))
		return;

	valkeyClusterNodeIterator ni;
	valkeyClusterInitNodeIterator(&ni, vc->cc);

	valkeyClusterNode *node;
	while ((node = valkeyClusterNodeNext(&ni)) != NULL) {
		if (node->role != VALKEY_ROLE_PRIMARY)
			continue;

		valkeyReply *rr = valkeyClusterCommandToNode(vc->cc, node, "FLUSHDB");
		if (!rr || rr->type == VALKEY_REPLY_ERROR) {
			const char *addr = node->addr;
			ilog(LOG_ERR, "Valkey cluster FLUSHDB failed on %s: %s",
					addr ? addr : "unknown",
					rr ? rr->str : "null reply");
		}
		if (rr)
			freeReplyObject(rr);
	}

	ilog(LOG_INFO, "Valkey cluster FLUSHDB completed on all masters");
}


/* ----------------------------------------------------------------
 * Restore: SCAN each master, GET + deserialize
 * ---------------------------------------------------------------- */

struct cluster_restore_ctx {
	struct redis_cluster	*vc;
	bool			foreign;
};

static void cluster_restore_thread(void *callid_p, void *ctx_p) {
	struct cluster_restore_ctx *ctx = ctx_p;
	char *callid_str = callid_p;
	str callid = STR(callid_str);

	ilog(LOG_DEBUG, "Valkey cluster restore: processing call ID '%s%s%s'",
			FMT_M(callid_str));

	struct cluster_cmd_arg arg = {
		.key = callid.s, .key_len = callid.len,
	};
	struct cluster_retry_cfg cfg = {
		// notify_cc, under the same lock as for the notifications, which
		// are already running
		.lock = &ctx->vc->notify_lock, .cc_ptr = &ctx->vc->notify_cc,
		.reconnect_fn = cluster_notify_reconnect,
		.max_retries = cluster_cmd_max_retries(),
		.base_delay_us = CLUSTER_RETRY_BACKOFF_US,
		.max_delay_us = CLUSTER_RETRY_MAX_US,
		.op_name = "restore GET",
	};
	valkeyReply *rr = cluster_cmd_with_retry(ctx->vc, &cfg, cmd_get, &arg);

	if (rr && rr->type == VALKEY_REPLY_STRING && rr->len > 0) {
		rtpe_now = now_us();
		redis_call_deserialize(&STR_LEN(rr->str, rr->len), &callid, ctx->foreign);
	}

	if (rr)
		freeReplyObject(rr);
	g_free(callid_str);
	release_closed_sockets();
	log_info_reset();
}


int valkey_cluster_restore(struct redis_cluster *vc, bool foreign) {
	if (!vc)
		return 0;

	mutex_lock(&vc->lock);

	if ((vc->state == CLUSTER_STATE_DISCONNECTED && valkey_cluster_reconnect(vc))
			|| valkey_cluster_check_conn(vc))
	{
		mutex_unlock(&vc->lock);
		return rtpe_config.no_redis_required ? 0 : -1;
	}

	ilog(LOG_INFO, "Valkey cluster: restoring calls (foreign=%d)...", foreign);

	for (unsigned int i = 0; i < num_log_levels; i++)
		rtpe_config.common.log_levels[i] |= LOG_FLAG_RESTORE;

	/* collect all keys from all masters via SCAN */
	GQueue all_keys = G_QUEUE_INIT;

	valkeyClusterNodeIterator ni;
	valkeyClusterInitNodeIterator(&ni, vc->cc);

	valkeyClusterNode *node;
	while ((node = valkeyClusterNodeNext(&ni)) != NULL) {
		if (node->role != VALKEY_ROLE_PRIMARY)
			continue;

		const char *addr = node->addr;
		unsigned long cursor = 0;

		do {
			valkeyReply *rr = valkeyClusterCommandToNode(vc->cc, node,
					"SCAN %lu COUNT 500", cursor);

			if (!rr || rr->type != VALKEY_REPLY_ARRAY || rr->elements != 2) {
				ilog(LOG_WARNING, "Valkey cluster SCAN failed on %s: %s",
						addr ? addr : "unknown",
						rr ? rr->str : "null reply");
				if (rr)
					freeReplyObject(rr);
				break;
			}

			cursor = strtoul(rr->element[0]->str, NULL, 10);

			valkeyReply *keys = rr->element[1];
			for (size_t j = 0; j < keys->elements; j++) {
				if (keys->element[j]->type == VALKEY_REPLY_STRING)
					g_queue_push_tail(&all_keys,
							g_strndup(keys->element[j]->str,
								keys->element[j]->len));
			}

			freeReplyObject(rr);
		} while (cursor != 0);
	}

	// unlocked for the restore: a call that fails to restore is destroyed,
	// which goes through valkey_cluster_delete()
	mutex_unlock(&vc->lock);

	unsigned int num_keys = g_queue_get_length(&all_keys);
	ilog(LOG_INFO, "Valkey cluster: found %u keys to restore", num_keys);

	if (num_keys == 0)
		goto out;

	/* set up thread pool for parallel restore */
	struct cluster_restore_ctx ctx = {
		.vc = vc,
		.foreign = foreign,
	};

	int num_threads = rtpe_config.redis_num_threads;
	if (num_threads <= 0)
		num_threads = REDIS_RESTORE_NUM_THREADS;

	GThreadPool *gtp = g_thread_pool_new(cluster_restore_thread, &ctx,
			num_threads, TRUE, NULL);

	char *key;
	while ((key = g_queue_pop_head(&all_keys)) != NULL)
		g_thread_pool_push(gtp, key, NULL);

	g_thread_pool_stop_unused_threads();
	g_thread_pool_set_max_unused_threads(0);
	g_thread_pool_free(gtp, FALSE, TRUE);

out:
	for (unsigned int i = 0; i < num_log_levels; i++)
		if (rtpe_config.common.log_levels[i] > 0)
			rtpe_config.common.log_levels[i] &= ~LOG_FLAG_RESTORE;

	ilog(LOG_INFO, "Valkey cluster: restore complete (%u keys)", num_keys);
	return 0;
}


/* ----------------------------------------------------------------
 * Notifications: per-master keyspace subscribe
 * ---------------------------------------------------------------- */

static void cluster_on_notification(valkeyAsyncContext *actx, void *reply, void *privdata) {
	struct cluster_notify_node *nn = privdata;
	struct redis_cluster *vc = nn->vc;
	valkeyReply *rr = reply;

	if (!rr || rr->type != VALKEY_REPLY_ARRAY || rr->elements < 4)
		return;

	/* format: ["pmessage", pattern, "__keyspace@<db>__:<callid>", "set"|"del"] */
	str keyspace_id = STR_LEN(rr->element[2]->str, rr->element[2]->len);

	if (str_shift_cmp(&keyspace_id, "__keyspace@"))
		return;

	/* skip past db number and __ delimiter */
	char *endp;
	strtoul(keyspace_id.s, &endp, 10);
	if (endp == keyspace_id.s || *endp != '_')
		return;
	if (str_shift(&keyspace_id, endp - keyspace_id.s + 3))
		return;
	if (keyspace_id.s[-1] != ':')
		return;

	str callid = keyspace_id;
	const char *event = rr->element[3]->str;

	if (strncmp(event, "set", 3) == 0) {
		/* check if this is our own call */
		call_t *c = call_get(&callid);
		if (c) {
			/* call_get() returns with master_lock held */
			rwlock_unlock_w(&c->master_lock);
			if (IS_FOREIGN_CALL(c)) {
				call_destroy(c);
				release_closed_sockets();
			}
			else {
				ilog(LOG_DEBUG, "Valkey cluster: ignoring SET for own call '"
						STR_FORMAT "'", STR_FMT(&callid));
				obj_put(c);
				return;
			}
			obj_put(c);
		}

		/* GET the value and deserialize — light retry for failover resilience */
		struct cluster_cmd_arg arg = {
			.key = callid.s, .key_len = callid.len,
		};
		struct cluster_retry_cfg cfg = {
			.lock = &vc->notify_lock, .cc_ptr = &vc->notify_cc,
			.reconnect_fn = cluster_notify_reconnect,
			.max_retries = CLUSTER_NOTIFY_MAX_RETRIES,
			.base_delay_us = CLUSTER_NOTIFY_RETRY_US,
			.max_delay_us = CLUSTER_NOTIFY_RETRY_US,  /* constant backoff */
			.op_name = "notify GET",
		};
		valkeyReply *get_rr = cluster_cmd_with_retry(vc, &cfg, cmd_get, &arg);

		if (get_rr && get_rr->type == VALKEY_REPLY_STRING && get_rr->len > 0) {
			rtpe_now = now_us();
			redis_call_deserialize(&STR_LEN(get_rr->str, get_rr->len), &callid, true);
		}

		if (get_rr)
			freeReplyObject(get_rr);
	}
	else if (strncmp(event, "del", 3) == 0) {
		call_t *c = call_get(&callid);
		if (!c) {
			ilog(LOG_DEBUG, "Valkey cluster: DEL for unknown call '" STR_FORMAT "'",
					STR_FMT(&callid));
			return;
		}
		/* call_get() returns with master_lock held */
		rwlock_unlock_w(&c->master_lock);
		if (IS_FOREIGN_CALL(c)) {
			call_destroy(c);
			release_closed_sockets();
		}
		obj_put(c);
	}

	log_info_reset();
}


static void cluster_notify_connect_cb(valkeyAsyncContext *actx, int status) {
	struct cluster_notify_node *nn = actx->data;
	if (status != VALKEY_OK) {
		ilog(LOG_WARNING, "Valkey cluster: async connect failed to %s:%d: %s",
				nn->host, nn->port, actx->errstr);
		nn->subscribed = false;
		return;
	}
	ilog(LOG_DEBUG, "Valkey cluster: async connected to %s:%d", nn->host, nn->port);
}


static void cluster_notify_disconnect_cb(const valkeyAsyncContext *actx, int status) {
	struct cluster_notify_node *nn = actx->data;
	ilog(LOG_WARNING, "Valkey cluster: async disconnected from %s:%d (status=%d)",
			nn->host, nn->port, status);
	nn->subscribed = false;
	nn->actx = NULL;
}


/*
 * Discover cluster masters. Caller must hold vc->lock.
 */
static GQueue *discover_masters_unlocked(struct redis_cluster *vc) {
	GQueue *masters = g_queue_new();

	if (!vc->cc)
		return masters;

	valkeyClusterNodeIterator ni;
	valkeyClusterInitNodeIterator(&ni, vc->cc);

	valkeyClusterNode *node;
	while ((node = valkeyClusterNodeNext(&ni)) != NULL) {
		if (node->role != VALKEY_ROLE_PRIMARY)
			continue;

		const char *addr = node->addr;
		if (!addr)
			continue;

		/* parse "host:port" */
		char *addr_dup = g_strdup(addr);
		char *colon = strrchr(addr_dup, ':');
		if (!colon) {
			g_free(addr_dup);
			continue;
		}
		*colon = '\0';
		int port = atoi(colon + 1);

		struct cluster_notify_node *nn = g_new0(struct cluster_notify_node, 1);
		nn->host = addr_dup;
		nn->port = port;
		nn->vc = vc;
		g_queue_push_tail(masters, nn);
	}

	return masters;
}


static int subscribe_to_node(struct cluster_notify_node *nn, struct event_base *ev_base) {
	struct redis_cluster *vc = nn->vc;

	if (nn->actx) {
		if (nn->subscribed)
			return 0;
		valkeyAsyncDisconnect(nn->actx);
		nn->actx = NULL;
	}

	nn->actx = valkeyAsyncConnect(nn->host, nn->port);
	if (!nn->actx || nn->actx->err) {
		ilog(LOG_WARNING, "Valkey cluster: async connect to %s:%d failed: %s",
				nn->host, nn->port,
				nn->actx ? nn->actx->errstr : "alloc failed");
		if (nn->actx) {
			valkeyAsyncFree(nn->actx);
			nn->actx = NULL;
		}
		return -1;
	}

	nn->actx->data = nn;

	if (vc->tls && cluster_tls_init(&nn->actx->c, NULL) != VALKEY_OK) {
		ilog(LOG_ERR, "Valkey cluster TLS failed for %s:%d: %s",
				nn->host, nn->port, nn->actx->c.errstr);
		valkeyAsyncFree(nn->actx);
		nn->actx = NULL;
		return -1;
	}

	valkeyAsyncSetConnectCallback(nn->actx, cluster_notify_connect_cb);
	valkeyAsyncSetDisconnectCallback(nn->actx, cluster_notify_disconnect_cb);

	if (valkeyLibeventAttach(nn->actx, ev_base) != VALKEY_OK) {
		ilog(LOG_ERR, "Valkey cluster: libevent attach failed for %s:%d",
				nn->host, nn->port);
		valkeyAsyncFree(nn->actx);
		nn->actx = NULL;
		return -1;
	}

	/* AUTH if needed */
	if (vc->auth && *vc->auth)
		valkeyAsyncCommand(nn->actx, NULL, NULL, "AUTH %s", vc->auth);

	/* SELECT if needed */
	if (vc->db > 0)
		valkeyAsyncCommand(nn->actx, NULL, NULL, "SELECT %d", vc->db);

	/* PSUBSCRIBE __keyspace@<db>__:* */
	char pattern[128];
	snprintf(pattern, sizeof(pattern), "__keyspace@%d__:*", vc->db);

	if (valkeyAsyncCommand(nn->actx, cluster_on_notification, nn,
				"PSUBSCRIBE %s", pattern) != VALKEY_OK) {
		ilog(LOG_ERR, "Valkey cluster: PSUBSCRIBE failed on %s:%d",
				nn->host, nn->port);
		valkeyAsyncDisconnect(nn->actx);
		nn->actx = NULL;
		return -1;
	}

	nn->subscribed = true;
	ilog(LOG_INFO, "Valkey cluster: subscribed to keyspace on %s:%d (db=%d)",
			nn->host, nn->port, vc->db);
	return 0;
}


static void cluster_topology_timer_cb(evutil_socket_t fd, short what, void *arg) {
	struct redis_cluster *vc = arg;

	/*
	 * Lock ordering: vc->lock first, then notify_lock.
	 * discover_masters_unlocked() requires vc->lock held.
	 */
	mutex_lock(&vc->lock);
	GQueue *new_masters = discover_masters_unlocked(vc);
	mutex_unlock(&vc->lock);

	mutex_lock(&vc->notify_lock);

	/* check for new masters not in our current list */
	for (GList *l = new_masters->head; l; l = l->next) {
		struct cluster_notify_node *new_nn = l->data;
		if (!new_nn)
			continue;
		bool found = false;

		for (unsigned int i = 0; i < vc->notify_nodes->len; i++) {
			struct cluster_notify_node *existing = g_ptr_array_index(vc->notify_nodes, i);
			if (strcmp(existing->host, new_nn->host) == 0 && existing->port == new_nn->port) {
				found = true;
				/* re-subscribe if connection was lost */
				if (!existing->subscribed && vc->notify_ev_base)
					subscribe_to_node(existing, vc->notify_ev_base);
				break;
			}
		}

		if (!found && vc->notify_ev_base) {
			ilog(LOG_INFO, "Valkey cluster: new master detected: %s:%d",
					new_nn->host, new_nn->port);
			subscribe_to_node(new_nn, vc->notify_ev_base);
			g_ptr_array_add(vc->notify_nodes, new_nn);
			l->data = NULL; /* prevent free below */
		}
	}

	mutex_unlock(&vc->notify_lock);

	/* free the discovered list (only entries not transferred) */
	struct cluster_notify_node *nn;
	while ((nn = g_queue_pop_head(new_masters)) != NULL) {
		g_free(nn->host);
		g_free(nn);
	}
	g_queue_free(new_masters);
}


void valkey_cluster_notify_loop(void *d) {
	struct redis_cluster *vc = rtpe_valkey_cluster;
	if (!vc) {
		ilog(LOG_WARNING, "Valkey cluster: notify loop called without cluster context");
		return;
	}

	if (evthread_use_pthreads() < 0) {
		ilog(LOG_ERR, "Valkey cluster: evthread_use_pthreads failed");
		return;
	}

	struct event_base *ev_base = event_base_new();
	if (!ev_base) {
		ilog(LOG_ERR, "Valkey cluster: event_base_new failed");
		return;
	}

	/* discover masters and subscribe (hold both locks briefly for setup) */
	mutex_lock(&vc->lock);
	GQueue *masters = discover_masters_unlocked(vc);
	mutex_unlock(&vc->lock);

	mutex_lock(&vc->notify_lock);
	vc->notify_ev_base = ev_base;
	vc->notify_running = true;

	struct cluster_notify_node *nn;
	while ((nn = g_queue_pop_head(masters)) != NULL) {
		subscribe_to_node(nn, ev_base);
		g_ptr_array_add(vc->notify_nodes, nn);
	}
	g_queue_free(masters);
	mutex_unlock(&vc->notify_lock);

	/* periodic topology refresh timer */
	struct timeval tv = { .tv_sec = 30 };
	struct event *topology_ev = event_new(ev_base, -1, EV_PERSIST, cluster_topology_timer_cb, vc);
	event_add(topology_ev, &tv);

	ilog(LOG_INFO, "Valkey cluster: notification loop starting (db=%d)", vc->db);

	/* run the event loop - no locks held during dispatch */
	while (!rtpe_shutdown) {
		struct timeval loop_tv = { .tv_sec = 1 };
		event_base_loopexit(ev_base, &loop_tv);
		event_base_dispatch(ev_base);
	}

	/* cleanup */
	event_free(topology_ev);

	mutex_lock(&vc->notify_lock);

	for (unsigned int i = 0; i < vc->notify_nodes->len; i++) {
		nn = g_ptr_array_index(vc->notify_nodes, i);
		if (nn->actx)
			valkeyAsyncDisconnect(nn->actx);
	}

	mutex_unlock(&vc->notify_lock);

	/* brief dispatch to process disconnect callbacks */
	struct timeval drain_tv = { .tv_usec = 100000 };
	event_base_loopexit(ev_base, &drain_tv);
	event_base_dispatch(ev_base);

	mutex_lock(&vc->notify_lock);
	vc->notify_running = false;
	vc->notify_ev_base = NULL;
	mutex_unlock(&vc->notify_lock);

	event_base_free(ev_base);

	ilog(LOG_INFO, "Valkey cluster: notification loop exiting");
}


/* ----------------------------------------------------------------
 * Hook wrappers (match redis_register_cluster signature)
 * ---------------------------------------------------------------- */

static void cluster_update_wrapper(call_t *c) {
	valkey_cluster_update_onekey(c, rtpe_valkey_cluster);
}

static void cluster_delete_wrapper(call_t *c) {
	valkey_cluster_delete(c, rtpe_valkey_cluster);
}


/* ----------------------------------------------------------------
 * Lifecycle: init / stop
 * ---------------------------------------------------------------- */

int valkey_cluster_init(void) {
	if (!rtpe_config.valkey_cluster_nodes)
		return 0;

	// redis_tls_init() has set up the TLS context, if configured
	bool tls = rtpe_config.redis_cafile || rtpe_config.redis_capath;
	rtpe_valkey_cluster = valkey_cluster_new(
			rtpe_config.valkey_cluster_nodes,
			rtpe_config.valkey_cluster_db,
			rtpe_config.valkey_cluster_auth,
			tls);

	if (!rtpe_valkey_cluster)
		return -1;

	/* ensure sane defaults */
	if (!rtpe_config.redis_expires_secs)
		rtpe_config.redis_expires_secs = 86400;
	if (!rtpe_config.redis_num_threads)
		rtpe_config.redis_num_threads = REDIS_RESTORE_NUM_THREADS;

	/* register hooks so redis.c dispatches to us */
	redis_register_cluster(cluster_update_wrapper, cluster_delete_wrapper);

	return 1; /* 1 = cluster active */
}

void valkey_cluster_stop(void) {
	valkey_cluster_close(rtpe_valkey_cluster);
	rtpe_valkey_cluster = NULL;
	redis_register_cluster(NULL, NULL);
}


#endif /* HAVE_LIBVALKEY */
