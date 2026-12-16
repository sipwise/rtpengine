#include "redis.h"
#include <stdio.h>
#include <sys/types.h>
#include <sys/time.h>
#include <unistd.h>
#include <glib.h>
#include <stdarg.h>
#include <ctype.h>
#include <glib.h>
#include <event2/thread.h>
#include <stdlib.h>
#include <glib-object.h>
#include <json-glib/json-glib.h>
#include <inttypes.h>
#include <stdbool.h>

#include "compat.h"
#include "helpers.h"
#include "call.h"
#include "ice.h"
#include "log_d.h"
#include "str.h"
#include "crypto.h"
#include "dtls.h"
#include "recording.h"
#include "rtplib.h"
#include "str.h"
#include "ssrc.h"
#include "main.h"
#include "codec.h"
#include "sdp.h"
#include "statistics.h"
#include "redis_sentinel.h"

#ifdef HAVE_HIREDIS_SSL
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/x509v3.h>
#endif

#define REDIS_CONNECT_ROLE	-2	/* redis_connect(): the server has the wrong role */

typedef union {
	GQueue *q;
	stream_fd_q *sfds_q;
	medias_arr *ma;
	sfd_intf_list_q *siq;
	streams_in_media_q *psq;
	endpoints_in_media_q *emq;
} callback_arg_t __attribute__ ((__transparent_union__));


struct redis		*rtpe_redis;
struct redis		*rtpe_redis_write;
struct redis		*rtpe_redis_write_disabled;
struct redis		*rtpe_redis_notify;

/* set by an alternative backend (the Valkey cluster), which then takes the
 * writes and deletions of calls instead of the connections above */
static void (*cluster_update_hook)(call_t *);
static void (*cluster_delete_hook)(call_t *);

void redis_register_cluster(void (*update_fn)(call_t *), void (*delete_fn)(call_t *)) {
	cluster_update_hook = update_fn;
	cluster_delete_hook = delete_fn;
}


static __thread const ng_parser_t *redis_parser = &ng_parser_json;
static const ng_parser_t *const redis_format_parsers[__REDIS_FORMAT_MAX] = {
	&ng_parser_native,
	&ng_parser_json,
};


INLINE redisReply *redis_expect(int type, redisReply *r) {
	if (!r)
		return NULL;
	if (r->type != type) {
		freeReplyObject(r);
		return NULL;
	}
	return r;
}

#if __YCM

/* format checking in YCM editor */

INLINE void redis_pipe(struct redis *r, const char *fmt, ...)
	__attribute__((format(printf,2,3)));
INLINE redisReply *redis_get(struct redis *r, int type, const char *fmt, ...)
	__attribute__((format(printf,3,4)));
static int redisCommandNR(redisContext *r, const char *fmt, ...)
	__attribute__((format(printf,2,3)));

#define PB "%.*s"
#define PBSTR(x) (int) (x)->len, (x)->s
#define STR_R(x) (int) (x)->len, (x)->str
#define S_LEN(s,l) (int) (l), (s)

#else

#define PB "%b"
#define PBSTR(x) (x)->s, (size_t) (x)->len
#define STR_R(x) (x)->str, (size_t) (x)->len
#define S_LEN(s,l) (s), (size_t) (l)

#endif

#define REDIS_FMT(x) (int) (x)->len, (x)->str



// To protect against a restore race condition: Keyspace notifications are set up
// before existing calls are restored (restore_thread). Therefore the following
// scenario is possible:
// NOTIF THREAD:   receives SET, creates call
// RESTORE THREAD: executes KEYS *
// NOTIF THREAD:   receives another SET:
// NOTIF THREAD:      does call_destroy(), which:
//                       adds ports to late-release list
// RESTORE THREAD: comes across call ID, does GET
// RESTORE THREAD: creates new call
// RESTORE THREAD: wants to allocate ports, but they're still in use
// NOTIF THREAD:   now does release_closed_sockets()
static mutex_t redis_ports_release_lock = MUTEX_STATIC_INIT;
static cond_t redis_ports_release_cond = COND_STATIC_INIT;
static int redis_ports_release_balance = 0; // negative = releasers, positive = allocators

static int redis_check_conn(struct redis *r);
static void json_restore_call(struct redis *r, const str *id, bool foreign, const str *record);
static int redis_connect(struct redis *r, int wait, bool resolve);
static int json_build_ssrc(struct call_media *, parser_arg arg);

static void redis_do_delete(call_t *c, struct redis *r);
static void redis_repair_mark(call_t *c);
static void redis_repair_mark_del(const str *callid, int db, call_t *c);
static bool redis_repair_enabled(void);
static void redis_repair_done(call_t *c);
static void redis_lock_waiters_add(struct redis *r, int n);
static void redis_resync_note_replid(struct redis *r, const char *info);
static void redis_resync_note_del(const str *callid, int db);


// mutually exclusive multi-A multi-B lock
// careful with deadlocks against redis->lock
static void redis_ports_release_push(bool inc) {
	LOCK(&redis_ports_release_lock);
	if (inc) {
		while (redis_ports_release_balance < 0)
			cond_wait(&redis_ports_release_cond, &redis_ports_release_lock);
	}
	else {
		while (redis_ports_release_balance > 0)
			cond_wait(&redis_ports_release_cond, &redis_ports_release_lock);
	}
	redis_ports_release_balance += (inc ? 1 : -1);
}
static void redis_ports_release_pop(bool inc) {
	LOCK(&redis_ports_release_lock);
	redis_ports_release_balance -= (inc ? 1 : -1);
	if (redis_ports_release_balance == 0)
		cond_broadcast(&redis_ports_release_cond);
}

static void redis_pipe(struct redis *r, const char *fmt, ...) {
	va_list ap;

	if (!r->ctx) {
		ilog(LOG_ERROR, "Unable to pipe redis command. No redis context");
		return;
	}
	va_start(ap, fmt);
	redisvAppendCommand(r->ctx, fmt, ap);
	va_end(ap);
	r->pipeline++;
}
static redisReply *redis_get(struct redis *r, int type, const char *fmt, ...) {
	va_list ap;
	redisReply *ret;

	if (!r->ctx) {
		ilog(LOG_ERROR, "Unable to get redis reply. No redis context");
		return NULL;
	}
	va_start(ap, fmt);
	ret = redis_expect(type, redisvCommand(r->ctx, fmt, ap));
	va_end(ap);

	return ret;
}
static int redisCommandNR(redisContext *r, const char *fmt, ...) {
	va_list ap;
	redisReply *ret;
	int i = 0;

	if (!r) {
		ilog(LOG_ERROR, "Unable to send redis command. No redis context");
		return -1;
	}
	va_start(ap, fmt);
	ret = redisvCommand(r, fmt, ap);
	va_end(ap);

	if (!ret)
		return -1;

	if (ret->type == REDIS_REPLY_ERROR) {
		i = -1;
		ilog(LOG_WARNING, "Redis returned error to command '%s': %s", fmt, ret->str);
	}

	freeReplyObject(ret);
	return i;
}


/* called with r->lock held */
static int redis_check_type(struct redis *r, char *key, char *suffix, char *type) {
	redisReply *rp;

	if (!r->ctx) {
		ilog(LOG_ERROR, "Unable to check redis reply type. No redis context");
		return -1;
	}

	rp = redisCommand(r->ctx, "TYPE %s%s", key, suffix ? : "");
	if (!rp)
		return -1;
	if (rp->type != REDIS_REPLY_STATUS) {
		freeReplyObject(rp);
		return -1;
	}
	if (strcmp(rp->str, type) && strcmp(rp->str, "none"))
		redisCommandNR(r->ctx, "DEL %s%s", key, suffix ? : "");
	freeReplyObject(rp);
	return 0;
}


/* called with r->lock held */
static void redis_write_result(struct redis *r, const redisReply *rp) {
	if (rp->type == REDIS_REPLY_ERROR) {
		RTPE_STATS_INC(redis_write_errors);
		r->write_errors++;
		r->writes_refused = true;
	}
	else if (!r->writes_refused)
		return;

	// every write ends up here: at most one line a second
	if (r->write_errors_log_us && rtpe_now - r->write_errors_log_us < 1000000LL)
		return;
	r->write_errors_log_us = rtpe_now;

	if (rp->type == REDIS_REPLY_ERROR)
		rlog(LOG_ERR, "Redis %s refused a write: %s (%u refused since the last report)",
				endpoint_print_buf(&r->endpoint), rp->str, r->write_errors);
	else {
		rlog(LOG_NOTICE, "Redis %s accepts writes again (%u refused since the last report)",
				endpoint_print_buf(&r->endpoint), r->write_errors);
		r->writes_refused = false;
	}
	r->write_errors = 0;
}

/* an error reply that says the server is not, or no longer, a usable master */
static bool redis_is_role_error(const redisReply *rp) {
	if (rp->type != REDIS_REPLY_ERROR)
		return false;
	return !strncmp(rp->str, "READONLY", 8) || !strncmp(rp->str, "MASTERDOWN", 10);
}

/* called with r->lock held
 * Returns -1 if the replies could not be read (the context is then unusable),
 * or after a role error on a connection that requires a master, so that the
 * caller drops it and the reconnect checks the role; 1 if a reply was an
 * error (the write was refused); 0 if all succeeded. Other error replies keep
 * the connection: a reconnect would get the same answer. */
static int redis_consume(struct redis *r) {
	redisReply *rp;
	bool role_error = false, refused = false;

	if (!r->ctx) {
		ilog(LOG_ERROR, "Unable to consume pipelined replies. No redis context");
		r->pipeline = 0;
		return -1;
	}
	while (r->pipeline) {
		if (redisGetReply(r->ctx, (void **) &rp) != REDIS_OK) {
			r->pipeline = 0;
			return -1;
		}
		r->pipeline--;
		redis_write_result(r, rp);
		if (rp->type == REDIS_REPLY_ERROR)
			refused = true;
		if (redis_is_role_error(rp))
			role_error = true;
		else if (r->sentinel && rp->type == REDIS_REPLY_ERROR && !strncmp(rp->str, "NOREPLICAS", 10))
			redis_sentinel_wake(r->sentinel, true);	// the master may have been replaced
		freeReplyObject(rp);
	}
	if (role_error && r->sentinel)
		redis_sentinel_wake(r->sentinel, false);
	if (role_error && r->role == MASTER_REDIS_ROLE) {
		rlog(LOG_WARN, "Redis %s is not a master: dropping the connection",
				endpoint_print_buf(&r->endpoint));
		return -1;
	}
	return refused ? 1 : 0;
}

int redis_set_timeout(struct redis* r, int64_t timeout) {
	struct timeval tv_cmd;

	if (!timeout)
		return 0;
	tv_cmd = timeval_from_us(timeout);
	if (redisSetTimeout(r->ctx, tv_cmd))
		return -1;
	ilog(LOG_INFO, "Setting timeout for Redis commands to %" PRId64 " milliseconds", timeout / 1000);
	return 0;
}

/* from the CLI; a connection that is being made, or none, is left alone:
 * the next attempt reads the new value */
int redis_set_cmd_timeout(struct redis *r, int64_t timeout) {
	LOCK(&r->lock);
	if (r->reconnecting || !r->ctx)
		return 0;
	return redis_set_timeout(r, timeout);
}

/* called with r->lock held
 * With Sentinel, takes the master that the Sentinel thread published, if it
 * is a new one, and drops the connection to the old one: true if so. Not
 * while a reconnect is under way: the next check follows. */
static bool redis_sentinel_follow(struct redis *r) {
	if (!r->sentinel || r->reconnecting || redis_sentinel_gen(r->sentinel) == r->gen)
		return false;

	endpoint_t ep;
	uint64_t gen = redis_sentinel_get(r->sentinel, &ep);
	bool moved = !r->gen || !endpoint_eq(&ep, &r->endpoint);
	r->gen = gen;
	if (!moved)
		return false;

	rlog(LOG_NOTICE, "Redis: following the master of '%s' from %s to %s",
			redis_sentinel_master_name(r->sentinel),
			r->ctx ? endpoint_print_buf(&r->endpoint) : "none", endpoint_print_buf(&ep));
	r->endpoint = ep;
	sockaddr_print(&ep.address, r->host, sizeof(r->host));
	// try the new master at once, whatever happened with the old one
	r->restore_tick_us = 0;
	r->consecutive_errors = 0;
	if (r->ctx)
		redisFree(r->ctx);
	r->ctx = NULL;
	r->state = REDIS_STATE_DISCONNECTED;
	return true;
}

int redis_reconnect(struct redis* r) {
	int rval;
	LOCK(&r->lock);

	// the context belongs to the thread that is reconnecting
	if (r->reconnecting) {
		rlog(LOG_WARN, "Redis %s: a reconnect is already in progress", endpoint_print_buf(&r->endpoint));
		return -1;
	}
	redis_sentinel_follow(r);
	if (r->sentinel && !r->gen)
		return -1;

	rval = redis_connect(r, 0, r->update_resolve);
	if (rval)
		r->state = REDIS_STATE_DISCONNECTED;
	return rval;
}

// struct must be locked or single thread
static int redis_select_db(struct redis *r, int db) {
	if (db == r->current_db)
		return 0;
	if (redisCommandNR(r->ctx, "SELECT %i", db))
		return -1;
	r->current_db = db;
	return 0;
}

void redis_set_keepalive(int fd) {
	if (rtpe_config.redis_tcp_keepalive_time > 0) {
		int keepalive_en = 1;
		setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &keepalive_en, sizeof(keepalive_en));

		setsockopt(fd, IPPROTO_TCP, TCP_KEEPIDLE, &rtpe_config.redis_tcp_keepalive_time,
				sizeof(rtpe_config.redis_tcp_keepalive_time));
		setsockopt(fd, IPPROTO_TCP, TCP_KEEPINTVL, &rtpe_config.redis_tcp_keepalive_intvl,
				sizeof(rtpe_config.redis_tcp_keepalive_intvl));
		setsockopt(fd, IPPROTO_TCP, TCP_KEEPCNT, &rtpe_config.redis_tcp_keepalive_probes,
				sizeof(rtpe_config.redis_tcp_keepalive_probes));
	}
}

#ifdef HAVE_HIREDIS_SSL
static SSL_CTX *redis_ssl_ctx;
#endif

/* with --redis-cafile or --redis-capath */
int redis_tls_init(void) {
#ifdef HAVE_HIREDIS_SSL
	if (!rtpe_config.redis_cafile && !rtpe_config.redis_capath)
		return 0;

	const char *err = "cannot create the TLS context";
	redis_ssl_ctx = SSL_CTX_new(TLS_client_method());
	if (!redis_ssl_ctx)
		goto err;
	SSL_CTX_set_min_proto_version(redis_ssl_ctx, TLS1_2_VERSION);
	SSL_CTX_set_verify(redis_ssl_ctx, SSL_VERIFY_PEER, NULL);
	err = "cannot load the CA file or path";
	if (!SSL_CTX_load_verify_locations(redis_ssl_ctx, rtpe_config.redis_cafile,
				rtpe_config.redis_capath))
		goto err;
	if (rtpe_config.redis_certfile) {
		err = "cannot load the client certificate or key";
		if (!SSL_CTX_use_certificate_chain_file(redis_ssl_ctx, rtpe_config.redis_certfile)
				|| !SSL_CTX_use_PrivateKey_file(redis_ssl_ctx, rtpe_config.redis_keyfile,
					SSL_FILETYPE_PEM)
				|| !SSL_CTX_check_private_key(redis_ssl_ctx))
			goto err;
	}
	ilog(LOG_INFO, "Using TLS for Redis");
	return 0;

err:
	ilog(LOG_ERR, "Redis TLS: %s: %s", err, ERR_reason_error_string(ERR_peek_last_error()) ? : "?");
	redis_tls_free();
	return -1;
#else
	return 0;
#endif
}

void redis_tls_free(void) {
#ifdef HAVE_HIREDIS_SSL
	if (redis_ssl_ctx)
		SSL_CTX_free(redis_ssl_ctx);
	redis_ssl_ctx = NULL;
#endif
}

/* TLS on a new connection, if configured. The certificate must match "name",
 * as an IP address or a host name (subjectAltName only): released hiredis
 * (1.2.0) only checks the chain. "timeout_us" bounds the handshake on a
 * blocking connection that has no command timeout. "sslp", if given, gets the
 * SSL of an async connection, whose handshake ends later. */
int redis_tls_start(redisContext *c, const char *name, int64_t timeout_us, struct ssl_st **sslp) {
#ifdef HAVE_HIREDIS_SSL
	if (!redis_ssl_ctx)
		return 0;
	SSL *ssl = SSL_new(redis_ssl_ctx);
	if (!ssl)
		return -1;
	X509_VERIFY_PARAM *param = SSL_get0_param(ssl);
	// no SNI for an IP address (RFC 6066)
	if (!X509_VERIFY_PARAM_set1_ip_asc(param, name)) {
		X509_VERIFY_PARAM_set_hostflags(param, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS
				| X509_CHECK_FLAG_NEVER_CHECK_SUBJECT);
		if (!X509_VERIFY_PARAM_set1_host(param, name, 0) || !SSL_set_tlsext_host_name(ssl, name)) {
			SSL_free(ssl);
			return -1;
		}
	}

	if (timeout_us)
		redisSetTimeout(c, timeval_from_us(timeout_us));
	int ret = redisInitiateSSL(c, ssl);
	if (timeout_us)
		redisSetTimeout(c, (struct timeval) {0});
	if (ret == REDIS_OK) {
		// hiredis frees ssl with the context
		if (sslp)
			*sslp = ssl;
		return 0;
	}

	// hiredis has no setter for errstr, which the callers log; its own text
	// has no reason for a refused certificate or a timeout
	long v = SSL_get_verify_result(ssl);
	if (v != X509_V_OK)
		snprintf(c->errstr, sizeof(c->errstr), "TLS: certificate of %s not accepted: %s",
				name, X509_verify_cert_error_string(v));
	else if (SSL_want_read(ssl) || SSL_want_write(ssl))
		snprintf(c->errstr, sizeof(c->errstr), "TLS: handshake with %s timed out", name);
	SSL_free(ssl);
	return -1;
#else
	return 0;
#endif
}

/* the name that the server's certificate must match: --redis-tls-server-name,
 * the host as configured, or the address that Sentinel gave */
static const char *redis_tls_name(const struct redis *r) {
	if (rtpe_config.redis_tls_server_name)
		return rtpe_config.redis_tls_server_name;
	return (!r->sentinel && r->hostname) ? r->hostname : r->host;
}

/* the reason why the certificate of an async connection was refused, if it
 * was: hiredis only reports an I/O error then */
static const char *redis_async_tls_error(const struct redis *r, const redisAsyncContext *ac) {
#ifdef HAVE_HIREDIS_SSL
	if (r && r->async_ctx == ac && r->async_ssl) {
		long v = SSL_get_verify_result(r->async_ssl);
		if (v != X509_V_OK)
			return X509_verify_cert_error_string(v);
	}
#endif
	return NULL;
}


/* called with r->lock held, or with r->reconnecting set, or single thread
 * Returns 0 when connected, REDIS_CONNECT_ROLE if the server never had the
 * wanted role, or -1 on any other failure. */
static int redis_connect(struct redis *r, int wait, bool resolve) {
	struct timeval tv;
	redisReply *rp;
	char *s;
	int64_t cmd_timeout, connect_timeout;
	sockaddr_t a;
	int ret = -1;

	if (r->ctx)
		redisFree(r->ctx);
	r->ctx = NULL;
	r->current_db = -1;

	connect_timeout = atomic_get_na(&rtpe_config.redis_connect_timeout) * 1000LL;
	cmd_timeout = atomic_get_na(&rtpe_config.redis_cmd_timeout) * 1000LL;

	tv = timeval_from_us(connect_timeout);

	/* re-resolve if asked */
	if (resolve && r->hostname) {
		if (!sockaddr_getaddrinfo(&a, r->hostname))
			ilog(LOG_WARN, "Failed to re-resolve remote server hostname: '%s'. Just use older one: '%s'.",
					r->hostname, r->host);
		else {
			sockaddr_print(&a, r->host, sizeof(r->host));
			r->endpoint.address = a;
		}
	}

	r->ctx = redisConnectWithTimeout(r->host, r->endpoint.port, tv);

	if (!r->ctx)
		goto err;
	if (r->ctx->err)
		goto err2;

	redis_set_keepalive(r->ctx->fd);

	if (redis_set_timeout(r, cmd_timeout))
		goto err2;

	// with no command timeout, the connect timeout bounds the handshake
	if (redis_tls_start(r->ctx, redis_tls_name(r), cmd_timeout ? 0 : connect_timeout, NULL))
		goto err2;

	if (r->auth) {
		if (redisCommandNR(r->ctx, "AUTH %s", r->auth))
			goto err2;
	}
	else {
		if (redisCommandNR(r->ctx, "PING"))
			goto err2;
	}

	if (redis_select_db(r, r->db))
		goto err2;

	while (wait-- >= 0) {
		ilog(LOG_INFO, "Asking Redis whether it's master or slave...");
		rp = redisCommand(r->ctx, "INFO");
		if (!rp) {
			goto err2;
		}

		s = strstr(rp->str, "role:");
		if (!s) {
			goto err3;
		}

		if (!strncmp(s, "role:master", 11) || !strncmp(s, "role:active-replica", 19)) {
			if (r->role == MASTER_REDIS_ROLE || r->role == ANY_REDIS_ROLE) {
				ilog(LOG_INFO, "Connected to Redis %s in master mode", 
					endpoint_print_buf(&r->endpoint));
				goto done;
			} else if (r->role == SLAVE_REDIS_ROLE) {
				ilog(LOG_INFO, "Connected to Redis %s in master mode, but wanted mode is slave%s",
					endpoint_print_buf(&r->endpoint), wait >= 0 ? "; retrying..." : "");
				goto next;
			}
		} else if (!strncmp(s, "role:slave", 10)) {
			if (r->role == SLAVE_REDIS_ROLE || r->role == ANY_REDIS_ROLE) {
				ilog(LOG_INFO, "Connected to Redis %s in slave mode",
					endpoint_print_buf(&r->endpoint));
				goto done;
			} else if (r->role == MASTER_REDIS_ROLE) {
				ilog(LOG_INFO, "Connected to Redis %s in slave mode, but wanted mode is master%s",
					endpoint_print_buf(&r->endpoint), wait >= 0 ? "; retrying..." : "");
				goto next;
			}
		} else {
			goto err3;
		}

next:
		freeReplyObject(rp);
		if (wait >= 0)
			usleep(1000000);
	}

	ret = REDIS_CONNECT_ROLE;
	goto err2;

done:
	redis_resync_note_replid(r, rp->str);
	freeReplyObject(rp);
	redis_check_type(r, "calls", NULL, "set");
	return 0;

err3:
	freeReplyObject(rp);
err2:
	if (r->ctx->err) {
		rlog(LOG_ERR, "Failed to connect to Redis %s, error: %s",
			endpoint_print_buf(&r->endpoint), r->ctx->errstr);
		return -1;
	}
	redisFree(r->ctx);
	r->ctx = NULL;
err:
	rlog(LOG_ERR, "Failed to connect to Redis %s",
		endpoint_print_buf(&r->endpoint));
	return ret;
}


void on_redis_notification(redisAsyncContext *actx, void *reply, void *privdata) {
	struct redis *r = 0;
	call_t *c = NULL;
	str callid;
	str keyspace_id;

	if (!rtpe_redis_notify) {
		rlog(LOG_ERROR, "A redis notification has been received but no redis_notify database found");
		return;
	}

	r = rtpe_redis_notify;

	mutex_lock(&r->lock);

	redisReply *rr = (redisReply*)reply;

	if (reply == NULL || rr->type != REDIS_REPLY_ARRAY)
		goto err;

	for (int j = 0; j < rr->elements; j++) {
		rlog(LOG_DEBUG, "Redis-Notify: %u) %s%s%s\n", j, FMT_M(rr->element[j]->str));
	}

	if (rr->elements != 4)
		goto err;

	// format: __keyspace@<db>__:<key>
	keyspace_id = STR_LEN(rr->element[2]->str, rr->element[2]->len);

	if (str_shift_cmp(&keyspace_id, "__keyspace@"))
		goto err;

	// extract <db>
	char *endp;
	r->db = strtoul(keyspace_id.s, &endp, 10);
	if (endp == keyspace_id.s || *endp != '_')
		goto err;
	if (str_shift(&keyspace_id, endp - keyspace_id.s + 3))
		goto err;
	if (keyspace_id.s[-1] != ':')
		goto err;

	// now at <key>
	callid = keyspace_id;

	if (redis_check_conn(r) == REDIS_STATE_DISCONNECTED)
		goto err;

	// select the right db for restoring the call
	if (redis_select_db(r, r->db)) {
		if (r->ctx && r->ctx->err)
			rlog(LOG_ERROR, "Redis error: %s", r->ctx->errstr);
		redisFree(r->ctx);
		r->ctx = NULL;
		goto err;
	}

	if (strncmp(rr->element[3]->str, "set", 3) == 0) {
		c = call_get(&callid);
		if (c) {
			rwlock_unlock_w(&c->master_lock);
			if (IS_FOREIGN_CALL(c)) {
				c->redis_hosted_db = rtpe_redis_write->db; // don't delete from foreign DB
				// redis_notify->lock is held
				redis_ports_release_push(true);
				redis_do_delete(c, rtpe_redis_write);
				call_destroy(c);
				release_closed_sockets();
				redis_ports_release_pop(true);
			}
			else {
				rlog(LOG_WARN, "Redis-Notifier: Ignoring SET received for OWN call: " STR_FORMAT "\n", STR_FMT(&callid));
				goto err;
			}
		}

		redis_select_db(r, r->db);
	        mutex_unlock(&r->lock);

		// unlock before restoring calls to avoid deadlock in case err happens
		json_restore_call(r, &callid, true, NULL);

	        mutex_lock(&r->lock);
	}

	if (strncmp(rr->element[3]->str, "del", 3) == 0) {
		c = call_get(&callid);
		if (!c) {
			rlog(LOG_NOTICE, "Redis-Notifier: DEL did not find call with callid: " STR_FORMAT "\n", STR_FMT(&callid));
			goto err;
		}
		rwlock_unlock_w(&c->master_lock);
		if (!IS_FOREIGN_CALL(c)) {
			rlog(LOG_WARN, "Redis-Notifier: Ignoring DEL received for an OWN call: " STR_FORMAT "\n", STR_FMT(&callid));
			goto err;
		}
		// redis_notify->lock is held
		redis_ports_release_push(true);
		call_destroy(c);
		release_closed_sockets();
		redis_ports_release_pop(true);
	}

err:
	if (c) // because of call_get(..)
		obj_put(c);

	mutex_unlock(&r->lock);
	release_closed_sockets();
	log_info_reset();
}

void redis_delete_async_context_connect(const redisAsyncContext *redis_delete_async_context, int status) {
	if (status == REDIS_ERR) {
		rtpe_redis_write->async_ctx = NULL;
		if (redis_delete_async_context->errstr) {
			rlog(LOG_ERROR, "redis_delete_async_context_connect error %d: %s",
				redis_delete_async_context->err, redis_delete_async_context->errstr);
		} else {
			rlog(LOG_ERROR, "redis_delete_async_context_connect error %d: no errstr",
				redis_delete_async_context->err);
		}
	} else if (status == REDIS_OK) {
		rlog(LOG_NOTICE, "redis_delete_async_context_connect initiated by user");
	} else {
		rlog(LOG_ERROR, "redis_delete_async_context_connect invalid status code %d", status);
	}
}

void redis_delete_async_context_disconnect(const redisAsyncContext *redis_delete_async_context, int status) {
	rtpe_redis_write->async_ctx = NULL;
	if (status == REDIS_ERR) {
		if (redis_delete_async_context->errstr) {
			rlog(LOG_ERROR, "redis_delete_async_context_disconnect error %d: %s",
				redis_delete_async_context->err, redis_delete_async_context->errstr);
		} else {
			rlog(LOG_ERROR, "redis_delete_async_context_disconnect error %d: no errstr",
				redis_delete_async_context->err);
		}
	} else if (status == REDIS_OK) {
		rlog(LOG_NOTICE, "redis_delete_async_context_disconnect initiated by user");
	} else {
		rlog(LOG_ERROR, "redis_delete_async_context_disconnect invalid status code %d", status);
	}
}

void redis_notify_async_context_disconnect(const redisAsyncContext *redis_notify_async_context, int status) {
	// forget the context, and let event_base_dispatch() return (the timer
	// must not keep it running), so that redis_notify_loop() subscribes again
	struct redis *r = rtpe_redis_notify;
	const char *tls_err = redis_async_tls_error(r, redis_notify_async_context);
	if (r && r->notify_timer)
		event_del(r->notify_timer);
	if (r && r->async_ctx == redis_notify_async_context)
		r->async_ctx = NULL;
	if (status == REDIS_ERR) {
		if (tls_err) {
			rlog(LOG_ERROR, "redis_notify_async_context_disconnect: TLS: certificate of %s not "
					"accepted: %s", redis_tls_name(r), tls_err);
		} else if (redis_notify_async_context->errstr) {
			rlog(LOG_ERROR, "redis_notify_async_context_disconnect error %d on context free: %s",
				redis_notify_async_context->err, redis_notify_async_context->errstr);
		} else {
			rlog(LOG_ERROR, "redis_notify_async_context_disconnect error %d on context free: no errstr",
				redis_notify_async_context->err);
		}
	} else if (status == REDIS_OK) {
		rlog(LOG_NOTICE, "redis_notify_async_context_disconnect initiated by user");
	} else {
		rlog(LOG_ERROR, "redis_notify_async_context_disconnect invalid status code %d", status);
	}
}

// hiredis frees a context that fails to connect without the disconnect callback
static void redis_notify_async_context_connect(const redisAsyncContext *ac, int status) {
	if (status != REDIS_OK)
		redis_notify_async_context_disconnect(ac, status);
}

// connect_cb = connect callback, disconnect_cb = disconnect callback
int redis_async_context_alloc(struct redis *r, void *connect_cb, void *disconnect_cb) {
	// sanity checks
	if (!r) {
		rlog(LOG_ERROR, "redis_async_context_alloc: NULL r");
		return -1;
	} else {
		rlog(LOG_DEBUG, "redis_async_context_alloc: Use Redis %s", endpoint_print_buf(&r->endpoint));
	}

	// alloc async context
	r->async_ctx = redisAsyncConnect(r->host, r->endpoint.port);
	if (!r->async_ctx) {
		rlog(LOG_ERROR, "redis_async_context_alloc: can't create new");
		return -1;
	}

	if (r->async_ctx->err) {
		rlog(LOG_ERROR, "redis_async_context_alloc: can't create new error: %s", r->async_ctx->errstr);
		return -1;
	}

	redis_set_keepalive(r->async_ctx->c.fd);

	if (redis_tls_start(&r->async_ctx->c, redis_tls_name(r), 0, &r->async_ssl)) {
		rlog(LOG_ERROR, "redis_async_context_alloc: %s", r->async_ctx->errstr);
		redisAsyncFree(r->async_ctx);
		r->async_ctx = NULL;
		return -1;
	}

	// callbacks async context
	if (redisAsyncSetConnectCallback(r->async_ctx, connect_cb) != REDIS_OK) {
		rlog(LOG_ERROR, "redis_async_context_alloc: can't set connect callback");
		return -1;
	}

	if (redisAsyncSetDisconnectCallback(r->async_ctx, disconnect_cb) != REDIS_OK) {
		rlog(LOG_ERROR, "redis_async_context_alloc: can't set disconnect callback");
		return -1;
	}

	rlog(LOG_DEBUG, "redis_async_context_alloc: Success");

	return 0;
}

int redis_async_event_base_action(struct redis *r, enum event_base_action action) {
	// sanity checks
	if (!r) {
		rlog(LOG_ERR, "redis_async_event_base_action: NULL r");
		return -1;
	} else {
		LOCK(&r->lock);	// (Sentinel moves the endpoint)
		rlog(LOG_DEBUG, "redis_async_event_base_action: Use Redis %s", endpoint_print_buf(&r->endpoint));
	}

	if (!r->async_ev && action != EVENT_BASE_ALLOC) {
		rlog(LOG_NOTICE, "redis_async_event_base_action: async_ev is NULL on event base action %d", action);
		return -1;
	}

	// exec event base action
	switch (action) {
		case EVENT_BASE_ALLOC:
			r->async_ev = event_base_new();
			if (!r->async_ev) {
				rlog(LOG_ERROR, "redis_async_event_base_action: Fail alloc async_ev");
				return -1;
			} else {
				rlog(LOG_DEBUG, "redis_async_event_base_action: Success alloc async_ev");
			}
			break;

		case EVENT_BASE_FREE:
			event_base_free(r->async_ev);
			rlog(LOG_DEBUG, "redis_async_event_base_action: Success free async_ev");
			break;

		case EVENT_BASE_LOOPBREAK:
			if (event_base_loopbreak(r->async_ev)) {
				rlog(LOG_ERROR, "redis_async_event_base_action: Fail loopbreak async_ev");
				return -1;
			} else {
				rlog(LOG_DEBUG, "redis_async_event_base_action: Success loopbreak async_ev");
			}
			break;

		default:
			rlog(LOG_ERROR, "redis_async_event_base_action: No event base action found: %d", action);
			return -1;
	}

	return 0;
}

int redis_notify_subscribe_action(struct redis *r, enum subscribe_action action, int keyspace) {
	if (!r->async_ctx) {
		rlog(LOG_ERROR, "redis_notify_async_context is NULL on subscribe action");
		return -1;
	}

	if (r->async_ctx->err) {
		rlog(LOG_ERROR, "redis_notify_async_context error on subscribe action: %s", r->async_ctx->errstr);
		return -1;
	}

	switch (action) {
	case SUBSCRIBE_KEYSPACE:
		if (redisAsyncCommand(r->async_ctx, on_redis_notification, NULL, "psubscribe __keyspace@%i__:*", keyspace) != REDIS_OK) {
			rlog(LOG_ERROR, "Fail redisAsyncCommand on JSON SUBSCRIBE_KEYSPACE");
			return -1;
		}
		break;
	case UNSUBSCRIBE_KEYSPACE:
		if (redisAsyncCommand(r->async_ctx, on_redis_notification, NULL, "punsubscribe __keyspace@%i__:*", keyspace) != REDIS_OK) {
			rlog(LOG_ERROR, "Fail redisAsyncCommand on JSON UNSUBSCRIBE_KEYSPACE");
			return -1;
		}
		break;
	case UNSUBSCRIBE_ALL:
		if (redisAsyncCommand(r->async_ctx, on_redis_notification, NULL, "punsubscribe") != REDIS_OK) {
			rlog(LOG_ERROR, "Fail redisAsyncCommand on JSON UNSUBSCRIBE_ALL");
			return -1;
		}
		break;
	default:
		rlog(LOG_ERROR, "No subscribe action found: %d", action);
		return -1;
	}

	return 0;
}

static int redis_delete_async(struct redis *r) {
	// sanity checks
	if (!r) {
		rlog(LOG_ERROR, "redis_delete_async: Don't use Redis async deletions because no redis/redis_write.");
		return -1 ;
	}

	// alloc new redis async context
	if (r->async_ctx == NULL && redis_async_context_alloc(r, redis_delete_async_context_connect, redis_delete_async_context_disconnect) < 0) {
		r->async_ctx = NULL;
		rlog(LOG_ERROR, "redis_delete_async: Failed to alloc async_ctx");
		return -1;
	}

	// attach event base
	if (redisLibeventAttach(r->async_ctx, r->async_ev) == REDIS_ERR) {
		if (r->async_ctx->err) {
			rlog(LOG_ERROR, "redis_delete_async: redis_delete_async_context can't attach event base error: %s", r->async_ctx->errstr);
		} else {
			rlog(LOG_ERROR, "redis_delete_async: redis_delete_async_context can't attach event base");

		}
		return -1;
	}

	// commands
	if (r->auth) {
		if (redisAsyncCommand(r->async_ctx, NULL, NULL, "AUTH %s", r->auth) != REDIS_OK) {
			rlog(LOG_ERROR, "redis_delete_async: Fail redisAsyncCommand on AUTH");
			return -1;
		}
	} else {
		if (redisAsyncCommand(r->async_ctx, NULL, NULL, "PING") != REDIS_OK) {
			rlog(LOG_ERROR, "redis_delete_async: Fail redisAsyncCommand on PING");
			return -1;
		}
	}

	// delete commands
	gchar *redis_command;
	gint redis_command_total = 0;

	mutex_lock(&r->async_lock);
	while (!g_queue_is_empty(&r->async_queue)) {
		redis_command_total++;
		redis_command = g_queue_pop_head(&r->async_queue);

		if (redisAsyncCommand(r->async_ctx, NULL, NULL, redis_command) != REDIS_OK) {
			rlog(LOG_ERROR, "redis_delete_async: Fail redisAsyncCommand on DELETE");
		}

		g_free(redis_command);
	}
	mutex_unlock(&r->async_lock);

	rlog(LOG_NOTICE, "redis_delete_async: Queued DELETE redisAsyncCommand total: %d", redis_command_total);

	// dispatch event base => thread blocks here
	if (event_base_dispatch(r->async_ev) < 0) {
		rlog(LOG_ERROR, "redis_delete_async: Fail event_base_dispatch()");
		return -1;
	}

	// loopbreak
	redisAsyncDisconnect(r->async_ctx);
	r->async_ctx = NULL;

	return 0;
}

/* With Sentinel, once a second: on a new master, close the subscription, so
 * that event_base_dispatch() returns and redis_notify_loop() subscribes again.
 * The timer is one-shot, re-armed only while nothing has changed: it never
 * keeps the event loop running by itself. */
static void redis_notify_follow(evutil_socket_t fd, short what, void *p) {
	struct redis *r = p;
	struct timeval tv = timeval_from_us(1000000);

	if (redis_sentinel_gen(r->sentinel) == r->notify_gen) {
		evtimer_add(r->notify_timer, &tv);
		return;
	}

	rlog(LOG_NOTICE, "Redis: the master of '%s' has changed: subscribing again; keyspace "
			"notifications between the change and the new subscription are missed",
			redis_sentinel_master_name(r->sentinel));
	// forget the context first: one still connecting may be freed at once,
	// with no callback; without a context, leave the loop
	redisAsyncContext *ac = r->async_ctx;
	r->async_ctx = NULL;
	if (ac)
		redisAsyncDisconnect(ac);
	else
		event_base_loopbreak(r->async_ev);
}

static int redis_notify(struct redis *r) {
	GList *l;
	int ret = 0;

	if (!r) {
		rlog(LOG_ERROR, "redis_notify database is NULL on redis_notify()");
		return -1;
	}

	if (!r->async_ctx) {
		rlog(LOG_ERROR, "redis_notify_async_context is NULL on redis_notify()");
		return -1;
	}

	if (!r->async_ev) {
		rlog(LOG_ERROR, "redis_notify_event_base is NULL on redis_notify()");
		return -1;
	}

	// get redis_notify database
	rlog(LOG_INFO, "Use Redis %s to subscribe to notifications", endpoint_print_buf(&r->endpoint));

	// attach event base
	if (redisLibeventAttach(r->async_ctx, r->async_ev) == REDIS_ERR) {
		if (r->async_ctx->err) {
			rlog(LOG_ERROR, "redis_notify_async_context can't attach event base error: %s", r->async_ctx->errstr);
		} else {
			rlog(LOG_ERROR, "redis_notify_async_context can't attach event base");

		}
		return -1;
	}

	if (r->auth) {
		if (redisAsyncCommand(r->async_ctx, on_redis_notification, NULL, "AUTH %s", r->auth) != REDIS_OK) {
			rlog(LOG_ERROR, "Fail redisAsyncCommand on AUTH");
			return -1;
		}
	}

	// subscribe to the values in the configured keyspaces
	rwlock_lock_r(&rtpe_config.keyspaces_lock);
	for (l = rtpe_config.redis_subscribed_keyspaces.head; l; l = l->next) {
		int id = GPOINTER_TO_INT(l->data);
		if (id < 0)
			continue;
		redis_notify_subscribe_action(r, SUBSCRIBE_KEYSPACE, id);
	}
	rwlock_unlock_r(&rtpe_config.keyspaces_lock);

	if (r->sentinel) {
		struct timeval tv = timeval_from_us(1000000);
		r->notify_timer = evtimer_new(r->async_ev, redis_notify_follow, r);
		if (r->notify_timer)
			evtimer_add(r->notify_timer, &tv);
	}

	// dispatch event base => thread blocks here
	if (event_base_dispatch(r->async_ev) < 0) {
		rlog(LOG_ERROR, "Fail event_base_dispatch()");
		ret = -1;
	}

	if (r->notify_timer) {
		event_free(r->notify_timer);
		r->notify_timer = NULL;
	}

	return ret;
}

/* the subscription's context, with the generation of the master it is for */
static int redis_notify_context_alloc(struct redis *r) {
	LOCK(&r->lock);
	redis_sentinel_follow(r);
	r->notify_gen = r->gen;
	return redis_async_context_alloc(r, redis_notify_async_context_connect,
			redis_notify_async_context_disconnect);
}

/* redis_check_conn() needs the lock: the CLI uses the same connection, and
 * a reconnect releases the lock while it is made */
static int redis_check_conn_locked(struct redis *r) {
	LOCK(&r->lock);
	return redis_check_conn(r);
}

void redis_delete_async_loop(void *d) {
	struct redis *r = NULL;

	// sanity checks
	r = rtpe_redis_write;
	if (!r) {
		rlog(LOG_ERROR, "redis_delete_async_loop: Don't use Redis async deletions because no redis/redis_write.");
		return ;
	}

	r->async_last = rtpe_now;

	// init libevent for pthread usage
	if (evthread_use_pthreads() < 0) {
		ilog(LOG_ERROR, "redis_delete_async_loop: evthread_use_pthreads failed.");
		return ;
	}

	// alloc libevent base
	if (redis_async_event_base_action(r, EVENT_BASE_ALLOC) < 0) {
		rlog(LOG_ERROR, "redis_delete_async_loop: Failed to EVENT_BASE_ALLOC.");
		return ;
	}

	// loop (almost) forever
	while (!rtpe_shutdown) {
		redis_delete_async(r);
		sleep(1);
	}
}

void redis_notify_loop(void *d) {
	int redis_notify_return = 0;
	const int64_t microseconds = 1000000L;
	int64_t next_run = rtpe_now;
	struct redis *r;

	r = rtpe_redis_notify;
	if (!r) {
		rlog(LOG_ERROR, "Don't use Redis notifications. See --redis-notifications parameter.");
		return ;
	}

	// init libevent for pthread usage
	if (evthread_use_pthreads() < 0) {
		ilog(LOG_ERROR, "evthread_use_pthreads failed");
		return ;
	}

	// with Sentinel and no master known yet, the loop below subscribes once
	// there is one
	bool now = !r->sentinel || r->gen;

	// alloc redis async context 
	if (now && redis_notify_context_alloc(r) < 0) {
		return ;
	}

	// alloc event base
	if (redis_async_event_base_action(r, EVENT_BASE_ALLOC) < 0) {
		return ;
	}

	// initial redis_notify
	if (now && redis_check_conn_locked(r) == REDIS_STATE_CONNECTED) {
		redis_notify_return = redis_notify(r);
	}

	// loop redis_notify => in case of lost connection
	while (!rtpe_shutdown) {
		rtpe_now = now_us();
		if (rtpe_now < next_run) {
			usleep(100000);
			continue;
		}

		next_run = rtpe_now + microseconds;

		if (redis_check_conn_locked(r) == REDIS_STATE_CONNECTED || redis_notify_return < 0) {
			r->async_ctx = NULL;
			// alloc new redis async context upon redis breakdown
			if (redis_notify_context_alloc(r) < 0) {
				continue;
			}

			// prepare notifications
			redis_notify_return = redis_notify(r);
		}
	}

	if (r->state == REDIS_STATE_CONNECTED) {
		// unsubscribe notifications
		redis_notify_subscribe_action(r, UNSUBSCRIBE_ALL, 0);

		// free async context
		if (r->async_ctx)
			redisAsyncDisconnect(r->async_ctx);
		r->async_ctx = NULL;
	}
}

struct redis *redis_new(const endpoint_t *ep, int db, const char *hostname, const char *auth,
		enum redis_role role, int no_redis_required, bool update_resolve,
		struct redis_sentinel *sentinel) {
	struct redis *r;
	r = g_new0(struct redis, 1);

	r->endpoint = *ep;
	sockaddr_print(&ep->address, r->host, sizeof(r->host));
	r->db = db;
	r->auth = auth;
	r->hostname = hostname;
	r->role = role;
	r->state = REDIS_STATE_DISCONNECTED;
	r->no_redis_required = no_redis_required;
	r->restore_tick_us = 0;
	r->consecutive_errors = 0;
	r->update_resolve = update_resolve;
	r->sentinel = sentinel;
	mutex_init(&r->lock);
	cond_init(&r->reconnect_cond);
	cond_init(&r->lock_waiters_cond);

	if (sentinel) {
		r->gen = redis_sentinel_get(sentinel, &r->endpoint);
		sockaddr_print(&r->endpoint.address, r->host, sizeof(r->host));
		if (!r->gen) {
			if (r->no_redis_required) {
				rlog(LOG_WARN, "Starting with no master of '%s' known from Redis Sentinel !",
						redis_sentinel_master_name(sentinel));
				return r;
			}
			goto err;
		}
	}

	if (redis_connect(r, 10, false)) {
		if (r->no_redis_required) {
			rlog(LOG_WARN, "Starting with no initial connection to Redis %s !",
				endpoint_print_buf(&r->endpoint));
			return r;
		}
		goto err;
	}

	// redis is connected
	rlog(LOG_INFO, "Established initial connection to Redis %s",
		endpoint_print_buf(&r->endpoint));
	r->state = REDIS_STATE_CONNECTED;
	return r;

err:
	mutex_destroy(&r->lock);
	g_free(r);
	return NULL;
}

struct redis *redis_dup(const struct redis *r, int db) {
	return redis_new(&r->endpoint,
				(db >= 0 ? db : r->db),
				r->hostname,
				r->auth,
				r->role,
				r->no_redis_required,
				r->update_resolve,
				r->sentinel);
}

void redis_close(struct redis *r) {
	if (!r)
		return;
	if (r->ctx)
		redisFree(r->ctx);
	r->ctx = NULL;
	mutex_destroy(&r->lock);
	g_free(r);
}

static void redis_count_err_and_disable(struct redis *r)
{
	int allowed_errors;
	int64_t disable_time_us;

	allowed_errors = atomic_get_na(&rtpe_config.redis_allowed_errors);
	disable_time_us = atomic_get_na(&rtpe_config.redis_disable_time_us);

	if (allowed_errors < 0) {
		return;
	}

	r->consecutive_errors++;
	if (r->consecutive_errors > allowed_errors) {
		r->restore_tick_us = rtpe_now + disable_time_us;
		ilog(LOG_WARNING, "Redis server %s disabled for %" PRId64 " seconds",
				endpoint_print_buf(&r->endpoint),
				disable_time_us / 1000000L);
	}
}

/* must be called with r->lock held, which it releases while it reconnects */
static int redis_check_conn(struct redis *r) {
	rtpe_now = now_us(); // XXX this needed here?

	// another thread is reconnecting: wait for it as long as a quick
	// attempt takes (--redis-reconnect-slow), then skip this operation
	if (r->reconnecting) {
		int64_t until = rtpe_now + rtpe_config.redis_reconnect_slow * 1000LL;
		r->released++;
		while (r->reconnecting && now_us() < until)
			cond_timedwait(&r->reconnect_cond, &r->lock, until);
		if (r->reconnecting) {
			r->skipped++;
			return REDIS_STATE_DISCONNECTED;
		}
		rtpe_now = now_us();
	}

	bool moved = redis_sentinel_follow(r);
	if (r->sentinel && !r->gen) {
		// no master known yet
		r->skipped++;
		if (!r->skipped_logged)
			rlog(LOG_WARNING, "No master of '%s' known from Redis Sentinel yet",
					redis_sentinel_master_name(r->sentinel));
		r->skipped_logged = true;
		redis_sentinel_wake(r->sentinel, false);
		return REDIS_STATE_DISCONNECTED;
	}

	if ((r->state == REDIS_STATE_DISCONNECTED) && r->restore_tick_us > rtpe_now) {
		// every Redis operation ends up here: say it once
		r->skipped++;
		if (!r->skipped_logged)
			ilog(LOG_WARNING, "Redis server %s is disabled. Don't try RE-Establishing for %" PRId64 " more ms",
					endpoint_print_buf(&r->endpoint), (r->restore_tick_us - rtpe_now) / 1000);
		r->skipped_logged = true;
		return REDIS_STATE_DISCONNECTED;
	}

	if (r->state == REDIS_STATE_DISCONNECTED) {
		if (!moved)
			ilog(LOG_INFO, "RE-Establishing connection for Redis server %s (%u operations skipped)",
					endpoint_print_buf(&r->endpoint), r->skipped);
		r->skipped = 0;
		r->skipped_logged = false;
	}

	// try redis connection
	if (r->ctx && redisCommandNR(r->ctx, "PING") == 0) {
		// redis is connected
		if (r->state == REDIS_STATE_DISCONNECTED) {
			rlog(LOG_INFO, "RE-Established connection to Redis %s; PING works",
				endpoint_print_buf(&r->endpoint));
			r->state = REDIS_STATE_CONNECTED;
		}
		return REDIS_STATE_CONNECTED;
	}

	// redis is disconnected
	if (r->state == REDIS_STATE_CONNECTED) {
		rlog(LOG_ERR, "Lost connection to Redis '%s'",
			r->hostname ? : r->host);
		r->state = REDIS_STATE_DISCONNECTED;
	}

	// try redis reconnect => will free current r->ctx. One attempt, made
	// without the lock: the others wait for it briefly, then skip (above);
	// until the flag is cleared, only this thread uses r->ctx.
	int64_t start = now_us();
	r->reconnecting = true;
	r->released++;
	mutex_unlock(&r->lock);
	int ret = redis_connect(r, 0, r->update_resolve);
	mutex_lock(&r->lock);
	r->reconnecting = false;
	cond_broadcast(&r->reconnect_cond);
	if (ret) {
		// redis is disconnected
		redis_count_err_and_disable(r);
		if (r->sentinel && ret == REDIS_CONNECT_ROLE)
			redis_sentinel_wake(r->sentinel, false);
		// After the wrong role, or a slow failure (a timeout), pause (one
		// second by default): a failover takes longer than that, so the
		// next attempt would fail the same way. A quick failure
		// (connection refused) is retried at once, as before.
		int64_t now = now_us();
		int64_t pause_us = rtpe_config.redis_reconnect_pause * 1000LL;
		if (ret == REDIS_CONNECT_ROLE || now - start >= rtpe_config.redis_reconnect_slow * 1000LL) {
			if (r->restore_tick_us < now + pause_us)
				r->restore_tick_us = now + pause_us;
			r->skipped_logged = false;
		}
		return REDIS_STATE_DISCONNECTED;
	}

	r->consecutive_errors = 0;

	// redis is connected
	if (r->state == REDIS_STATE_DISCONNECTED) {
		rlog(LOG_INFO, "RE-Established connection to Redis %s",
			endpoint_print_buf(&r->endpoint));
		r->state = REDIS_STATE_CONNECTED;
	}

	// redis is re-connected
	return REDIS_STATE_CONNECTED;
}

/* called with r->lock held and c->master_lock held */
static int redis_delete_call_json(call_t *c, struct redis *r) {
	redis_pipe(r, "DEL "PB"", PBSTR(&c->callid));
	return redis_consume(r);
}

static void redis_delete_async_call_json(call_t *c, struct redis *r) {
	gchar *redis_command;

	redis_command = g_strdup_printf("SELECT %i", c->redis_hosted_db);
	g_queue_push_tail(&r->async_queue, redis_command);

	redis_command = g_strdup_printf("DEL " STR_FORMAT, STR_FMT(&c->callid));
	g_queue_push_tail(&r->async_queue, redis_command);
}

// XXX rework restore procedure to use functions like this everywhere and eliminate the GHashTable
INLINE long long parser_get_ll(parser_arg arg, const char *key) {
	return redis_parser->dict_get_int_str(arg, key, -1);
}

static const char *json_get_hash_iter(const ng_parser_t *parser, str *key, parser_arg val_a, helper_arg arg) {
	str val;
	if (!parser->get_str(val_a, &val)) {
		rlog(LOG_ERROR, "Could not read json member: " STR_FORMAT, STR_FMT(key));
		return NULL;
	}

	// XXX convert to proper str ht
	char *tmp = __g_memdup(key->s, key->len + 1);
	tmp[key->len] = '\0';
	// XXX eliminate string dup? eliminate URI decode?
	if (g_hash_table_insert(arg.ht, tmp, parser->unescape(val.s, val.len)) != TRUE)
		rlog(LOG_WARNING,"Key %s already exists", tmp);

	return NULL;
}

int redis_hash_from_parser(struct redis_hash *out, const ng_parser_t *parser, parser_arg dict) {
	out->ht = g_hash_table_new_full(g_str_hash, g_str_equal, free, free);
	if (!out->ht)
		return -1;
	parser->dict_iter(parser, dict, json_get_hash_iter, out->ht);
	return 0;
}

static int json_get_hash(struct redis_hash *out,
		const char *key, unsigned int id, parser_arg root)
{
	static unsigned int MAXKEYLENGTH = 512;
	char key_concatted[MAXKEYLENGTH];
	int rc=0;

	if (id == -1) {
		rc = snprintf(key_concatted, MAXKEYLENGTH, "%s",key);
	} else {
		rc = snprintf(key_concatted, MAXKEYLENGTH, "%s-%u",key,id);
	}
	if (rc>=MAXKEYLENGTH) {
		rlog(LOG_ERROR,"Json key too long.");
		return -1;
	}

	parser_arg dict = redis_parser->dict_get_expect(root, key_concatted, BENCODE_DICTIONARY);
	if (!dict.gen) {
		rlog(LOG_ERROR, "Could not read json member: %s",key_concatted);
		return -1;
	}

	return redis_hash_from_parser(out, redis_parser, dict);
}

void redis_hash_destroy(struct redis_hash *rh) {
        g_hash_table_destroy(rh->ht);
}

static void json_destroy_list(struct redis_list *rl) {
        unsigned int i;

        for (i = 0; i < rl->len; i++) {
                redis_hash_destroy(&rl->rh[i]);
        }
        free(rl->rh);
        free(rl->ptrs);
}

static int redis_hash_get_str(str *out, const struct redis_hash *h, const char *k) {
	str *r;

	r = g_hash_table_lookup(h->ht, k);
	if (!r) {
		out->s = NULL;
		out->len = 0;
		return -1;
	}
	*out = *r;
	return 0;
}

/* we can do this because this happens during startup in a single thread */
static atomic64 strtoa64(const char *c, char **endp, int base) {
	uint64_t u;
	atomic64 ret;

	u = strtoull(c, endp, base);
	atomic64_set_na(&ret, u);
	return ret;
}

static int64_t time_t_conv(const char *c, char **endp, int base) {
	// hack for compatibility - to be removed XXX
	int64_t us = strtoll(c, endp, base);
	if (us < 4000000LL)
		return us * 1000000L;
	return us;
}



#define define_get_int_type(name, type, func)								\
	static int redis_hash_get_ ## name(type *out, const struct redis_hash *h, const char *k) {	\
		str* s;										\
													\
		s = g_hash_table_lookup(h->ht, k);							\
		if (!s)											\
			return -1;									\
		*out = func(s->s, NULL, 10);								\
		return 0;										\
	}



define_get_int_type(time_t, int64_t, time_t_conv);
define_get_int_type(int64_t, int64_t, strtoll);
define_get_int_type(int, int, strtol);
define_get_int_type(llu, unsigned long long, strtoll);
define_get_int_type(ld, long, strtoll);
define_get_int_type(unsigned, unsigned int, strtol);
//define_get_int_type(u16, uint16_t, strtol);
//define_get_int_type(u64, uint64_t, strtoull);
define_get_int_type(a64, atomic64, strtoa64);




#define define_get_type_format(name, type)									\
	static int redis_hash_get_ ## name ## _v(type *out, const struct redis_hash *h, const char *f,		\
			va_list ap)										\
	{													\
		char key[64];											\
														\
		vsnprintf(key, sizeof(key), f, ap);								\
		return redis_hash_get_ ## name(out, h, key);							\
	}													\
	static int redis_hash_get_ ## name ## _f(type *out, const struct redis_hash *h, const char *f, ...) {	\
		va_list ap;											\
		int ret;											\
														\
		va_start(ap, f);										\
		ret = redis_hash_get_ ## name ## _v(out, h, f, ap);						\
		va_end(ap);											\
		return ret;											\
	}



define_get_type_format(str, str);
define_get_type_format(int, int);
//define_get_type_format(unsigned, unsigned int);
//define_get_type_format(u16, uint16_t);
//define_get_type_format(u64, uint64_t);
define_get_type_format(a64, atomic64);

static int redis_hash_get_c_buf_fn(unsigned char *out, size_t len, const struct redis_hash *h,
		const char *k, ...)
{
	va_list ap;
	str s;
	int ret;

	va_start(ap, k);
	ret = redis_hash_get_str_v(&s, h, k, ap);
	va_end(ap);
	if (ret)
		return -1;
	if (s.len > len)
		return -1;

	memcpy(out, s.s, s.len);

	return 0;
}

#define redis_hash_get_c_buf_f(o, h, f...) \
		redis_hash_get_c_buf_fn(o, sizeof(o), h, f)

static int redis_hash_get_bool_flag(const struct redis_hash *h, const char *k) {
	int i;

	if (redis_hash_get_int(&i, h, k))
		return 0;
	if (i)
		return -1;
	return 0;
}

static int redis_hash_get_endpoint(struct endpoint *out, const struct redis_hash *h, const char *k) {
	str s;

	if (redis_hash_get_str(&s, h, k))
		return -1;
	if (!endpoint_parse_any(out, s.s))
		return -1;

	return 0;
}
define_get_type_format(endpoint, struct endpoint);

static int redis_hash_get_stats(struct stream_stats *out, const struct redis_hash *h, const char *k) {
	if (redis_hash_get_a64_f(&out->packets, h, "%s-packets", k))
		return -1;
	if (redis_hash_get_a64_f(&out->bytes, h, "%s-bytes", k))
		return -1;
	if (redis_hash_get_a64_f(&out->errors, h, "%s-errors", k))
		return -1;
	return 0;
}
static void *redis_list_get_idx_ptr(struct redis_list *list, unsigned int idx) {
	if (idx >= list->len)
		return NULL;
	return list->ptrs[idx];
}
static void *redis_list_get_ptr(struct redis_list *list, struct redis_hash *rh, const char *key) {
	unsigned int idx;
	if (redis_hash_get_unsigned(&idx, rh, key))
		return NULL;
	return redis_list_get_idx_ptr(list, idx);
}

struct cb_iter_ptrs { // XXX remove this?
	int (*cb)(str *, callback_arg_t, struct redis_list *, void *);
	callback_arg_t cb_arg;
	struct redis_list *list;
	void *ptr;
};

static const char *json_build_list_cb_iter(str *val, unsigned int i, helper_arg arg) {
	struct cb_iter_ptrs *args = arg.generic;
	str *s = redis_parser->unescape(val->s, val->len);
	args->cb(s, args->cb_arg, args->list, args->ptr);
	g_free(s);
	return NULL;
}

static int json_build_list_cb(callback_arg_t q, call_t *c, const char *key,
		unsigned int idx, struct redis_list *list,
		int (*cb)(str *, callback_arg_t, struct redis_list *, void *), void *ptr, parser_arg arg)
{
	char key_concatted[256];

	snprintf(key_concatted, 256, "%s-%u", key, idx);

	parser_arg r_list = redis_parser->dict_get_expect(arg, key_concatted, BENCODE_LIST);
	if (!r_list.gen) {
		rlog(LOG_ERROR,"Key in json not found:%s",key_concatted);
		return -1;
	}
	struct cb_iter_ptrs args = {
		.cb = cb,
		.cb_arg = q,
		.list = list,
		.ptr = ptr,
	};
	redis_parser->list_iter(redis_parser, r_list, json_build_list_cb_iter, NULL, &args);
	return 0;
}

static int rbl_cb_simple(str *s, GQueue *q, struct redis_list *list, void *ptr) {
	int j;
	j = str_to_i(s, 0);
	g_queue_push_tail(q, redis_list_get_idx_ptr(list, (unsigned) j));
	return 0;
}

static int rbl_cb_ps_list(str *s, streams_in_media_q *q, struct redis_list *list, void *ptr) {
	int j;
	j = str_to_i(s, 0);
	i_queue_push_tail(q, redis_list_get_idx_ptr(list, (unsigned) j));
	return 0;
}

static int rbl_cb_em_list(str *s, endpoints_in_media_q *q, struct redis_list *list, void *ptr) {
	int j;
	j = str_to_i(s, 0);
	i_queue_push_tail(q, redis_list_get_idx_ptr(list, (unsigned) j));
	return 0;
}

static int rbpa_cb_simple(str *s, medias_arr *pa, struct redis_list *list, void *ptr) {
	int j;
	j = str_to_i(s, 0);
	t_ptr_array_add(pa, redis_list_get_idx_ptr(list, (unsigned) j));
	return 0;
}

static int json_build_list(callback_arg_t q, call_t *c, const char *key,
		unsigned int idx, struct redis_list *list, parser_arg arg)
{
	return json_build_list_cb(q, c, key, idx, list, rbl_cb_simple, NULL, arg);
}

static int json_build_ps_list(callback_arg_t q, call_t *c, const char *key,
		unsigned int idx, struct redis_list *list, parser_arg arg)
{
	return json_build_list_cb(q, c, key, idx, list, rbl_cb_ps_list, NULL, arg);
}

static int json_build_em_list(callback_arg_t q, call_t *c, const char *key,
		unsigned int idx, struct redis_list *list, parser_arg arg)
{
	return json_build_list_cb(q, c, key, idx, list, rbl_cb_em_list, NULL, arg);
}

static int json_build_ptra(medias_arr *q, call_t *c, const char *key,
		unsigned int idx, struct redis_list *list, parser_arg arg)
{
	return json_build_list_cb(q, c, key, idx, list, rbpa_cb_simple, NULL, arg);
}

static int json_get_list_hash(struct redis_list *out,
		const char *key,
		const struct redis_hash *rh, const char *rh_num_key, parser_arg arg)
{
	unsigned int i;

	if (redis_hash_get_unsigned(&out->len, rh, rh_num_key))
		return -1;
	out->rh = malloc(sizeof(*out->rh) * out->len);
	if (!out->rh)
		return -1;
	out->ptrs = malloc(sizeof(*out->ptrs) * out->len);
	if (!out->ptrs)
		goto err1;

	for (i = 0; i < out->len; i++) {
		if (json_get_hash(&out->rh[i], key, i, arg))
			goto err2;
	}

	return 0;

err2:
	free(out->ptrs);
	while (i) {
		i--;
		redis_hash_destroy(&out->rh[i]);
	}
err1:
	free(out->rh);
	return -1;
}

/* can return 1, 0 or -1 */
static int redis_hash_get_sdes_params1(struct crypto_params *out, const struct redis_hash *h, const char *k) {
	str s;
	int i;
	const char *err;

	if (redis_hash_get_str_f(&s, h, "%s-crypto_suite", k))
		return 1;
	out->crypto_suite = crypto_find_suite(&s);
	err = "crypto suite not known";
	if (!out->crypto_suite)
		goto err;

	err = "master_key";
	if (redis_hash_get_c_buf_f(out->master_key, h, "%s-master_key", k))
		goto err;
	err = "master_salt";
	if (redis_hash_get_c_buf_f(out->master_salt, h, "%s-master_salt", k))
		goto err;

	if (!redis_hash_get_str_f(&s, h, "%s-mki", k)) {
		err = "invalid MKI";
		if (!s.len || s.len > 128)
			return -1;
		if (s.len >= sizeof(out->mki))
			memcpy(&out->mki, s.s + s.len - sizeof(out->mki), sizeof(out->mki));
		else {
			out->mki = 0;
			memcpy((char *) &out->mki + sizeof(out->mki) - s.len, s.s, s.len);
		}
		out->mki_len = s.len;
	}

	if (!redis_hash_get_int_f(&i, h, "%s-unenc-srtp", k))
		out->session_params.unencrypted_srtp = i;
	if (!redis_hash_get_int_f(&i, h, "%s-unenc-srtcp", k))
		out->session_params.unencrypted_srtcp = i;
	if (!redis_hash_get_int_f(&i, h, "%s-unauth-srtp", k))
		out->session_params.unauthenticated_srtp = i;

	return 0;

err:
	rlog(LOG_ERR, "Crypto params error: %s", err);
	return -1;
}
int redis_decode_sdes_params(sdes_q *out, const struct redis_hash *h, const char *k) {
	char key[32], tagkey[64];
	const char *kk = k;
	unsigned int tag;
	unsigned int iter = 0;

	while (1) {
		snprintf(tagkey, sizeof(tagkey), "%s_tag", kk);
		if (redis_hash_get_unsigned(&tag, h, tagkey))
			break;
		struct crypto_params_sdes *cps = g_new0(__typeof(*cps), 1);
		cps->tag = tag;
		int ret = redis_hash_get_sdes_params1(&cps->params, h, kk);
		if (ret) {
			g_free(cps);
			if (ret == 1)
				return 0;
			return -1;
		}

		t_queue_push_tail(out, cps);
		snprintf(key, sizeof(key), "%s-%u", k, iter++);
		kk = key;
	}
	return 0;
}

int redis_decode_dtls_fingerprint(struct dtls_fingerprint *out, const struct redis_hash *h) {
	str hash;
	if (redis_hash_get_str(&hash, h, "hash_func"))
		return 0;
	out->hash_func = dtls_find_hash_func(&hash);
	if (!out->hash_func || redis_hash_get_c_buf_f(out->digest, h, "fingerprint"))
		return -1;
	out->digest_len = out->hash_func->num_bytes;
	return 0;
}

static int redis_sfds(call_t *c, struct redis_list *sfds) {
	unsigned int i;
	str family, intf_name;
	struct redis_hash *rh;
	sockfamily_t *fam;
	struct logical_intf *lif;
	struct local_intf *loc;
	unsigned int loc_uid;
	stream_fd *sfd;
	int port, fd, confirmed;
	const char *err;

	for (i = 0; i < sfds->len; i++) {
		rh = &sfds->rh[i];

		if (redis_hash_get_int(&fd, rh, "fd"))
			fd = 0;
		err = "'localport' key not present";
		if (redis_hash_get_int(&port, rh, "localport"))
			goto err;
		err = "'pref_family' key not present";
		if (redis_hash_get_str(&family, rh, "pref_family"))
			goto err;
		err = "'logical_intf' key not present";
		if (redis_hash_get_str(&intf_name, rh, "logical_intf"))
			goto err;
		err = "'local_intf_uid' key not present";
		if (redis_hash_get_unsigned(&loc_uid, rh, "local_intf_uid"))
			goto err;

		err = "socket family not known";
		fam = get_socket_family_rfc(&family);
		if (!fam)
			goto err;
		err = "logical interface not known";
		lif = get_logical_interface(&intf_name, fam, 0);
		if (!lif)
			goto err;
		err = "not enough local interfaces";
		loc = t_queue_peek_nth(&lif->list, loc_uid);
		if (!loc)
			goto err;

		if (fd != -1) {
			err = "failed to open ports";
			__auto_type spl = get_specific_port(port, loc->spec, &c->callid);
			if (!spl.socket.family)
				goto err;
			set_tos(&spl.socket, c->tos);
			sfd = stream_fd_new(&spl, c, loc);
		}
		else {
			struct socket_port_link spl = {0};
			dummy_socket(&spl.socket, &loc->spec->local_address.addr);
			sfd = stream_fd_new(&spl, c, loc);
		}

		if (redis_hash_get_sdes_params1(&sfd->crypto.params, rh, "") == -1)
			return -1;

		if (!redis_hash_get_int(&confirmed, rh, "confirmed"))
			sfd->confirmed = confirmed;

		sfds->ptrs[i] = sfd;
	}
	return 0;

err:
	rlog(LOG_ERR, "Error creating sfd: %s", err);
	return -1;
}

static int redis_decode_stream_fields(struct packet_stream *ps, const struct redis_hash *rh) {
	str s;
	int i;

	if (redis_hash_get_a64(&ps->ps_flags, rh, "ps_flags"))
		return -1;
	if (redis_hash_get_endpoint(&ps->endpoint, rh, "endpoint"))
		return -1;
	if (redis_hash_get_endpoint(&ps->advertised_endpoint, rh, "advertised_endpoint"))
		return -1;
	if (!redis_hash_get_str(&s, rh, "learned_endpoint") && s.len)
		redis_hash_get_endpoint(&ps->learned_endpoint, rh, "learned_endpoint");
	if (!redis_hash_get_int(&i, rh, "el_flags"))
		ps->el_flags = i;
	return 0;
}

static int redis_streams(call_t *c, struct redis_list *streams) {
	unsigned int i;
	struct redis_hash *rh;
	struct packet_stream *ps;

	for (i = 0; i < streams->len; i++) {
		rh = &streams->rh[i];

		ps = __packet_stream_new(c);
		if (!ps)
			return -1;

		atomic64_set_na(&ps->last_packet_us, now_us());
		if (redis_decode_stream_fields(ps, rh))
			return -1;
		if (redis_hash_get_unsigned((unsigned int *) &ps->component, rh, "component"))
			return -1;
		if (redis_hash_get_stats(ps->stats_in, rh, "stats"))
			return -1;
		if (redis_hash_get_sdes_params1(&ps->crypto.params, rh, "") == -1)
			return -1;

		streams->ptrs[i] = ps;
	}
	return 0;
}

static void redis_decode_monologue_sdp(struct call_monologue *ml, const struct redis_hash *rh) {
	str s;
	long il;
	/* s= */
	if (!redis_hash_get_str(&s, rh, "sdp_session_name"))
		memory_arena_str_cpy_free(&ml->sdp_session_name, &s);
	/* t= */
	if (!redis_hash_get_str(&s, rh, "sdp_session_timing"))
		memory_arena_str_cpy_free(&ml->sdp_session_timing, &s);
	/* o= */
	if (!redis_hash_get_str(&s, rh, "sdp_orig_parsed")) {
		ml->sdp_orig_in.parsed = 1;
		redis_hash_get_llu(&ml->sdp_orig_in.version_num, rh, "sdp_orig_version_num");
		if (!redis_hash_get_str(&s, rh, "sdp_orig_username"))
			memory_arena_str_cpy_free(&ml->sdp_orig_in.username, &s);
		if (!redis_hash_get_str(&s, rh, "sdp_orig_session_id"))
			memory_arena_str_cpy_free(&ml->sdp_orig_in.session_id, &s);
		if (!redis_hash_get_str(&s, rh, "sdp_orig_address_network_type"))
			memory_arena_str_cpy_free(&ml->sdp_orig_in.address.network_type, &s);
		if (!redis_hash_get_str(&s, rh, "sdp_orig_address_address_type"))
			memory_arena_str_cpy_free(&ml->sdp_orig_in.address.address_type, &s);
		if (!redis_hash_get_str(&s, rh, "sdp_orig_address_address"))
			memory_arena_str_cpy_free(&ml->sdp_orig_in.address.address, &s);
	}
	/* o= last used of the other side*/
	if (!redis_hash_get_str(&s, rh, "last_sdp_orig_parsed")) {
		ml->sdp_orig_out.parsed = 1;
		redis_hash_get_llu(&ml->sdp_orig_out.version_num, rh, "last_sdp_orig_version_num");
		if (!redis_hash_get_str(&s, rh, "last_sdp_orig_username"))
			memory_arena_str_cpy_free(&ml->sdp_orig_out.username, &s);
		if (!redis_hash_get_str(&s, rh, "last_sdp_orig_session_id"))
			memory_arena_str_cpy_free(&ml->sdp_orig_out.session_id, &s);
		if (!redis_hash_get_str(&s, rh, "last_sdp_orig_address_network_type"))
			memory_arena_str_cpy_free(&ml->sdp_orig_out.address.network_type, &s);
		if (!redis_hash_get_str(&s, rh, "last_sdp_orig_address_address_type"))
			memory_arena_str_cpy_free(&ml->sdp_orig_out.address.address_type, &s);
		if (!redis_hash_get_str(&s, rh, "last_sdp_orig_address_address"))
			memory_arena_str_cpy_free(&ml->sdp_orig_out.address.address, &s);
	}

	ml->sdp_session_bandwidth.as = (!redis_hash_get_ld(&il, rh, "sdp_session_as")) ? il : -1;
	ml->sdp_session_bandwidth.ct = (!redis_hash_get_ld(&il, rh, "sdp_session_ct")) ? il : -1;
	ml->sdp_session_bandwidth.rr = (!redis_hash_get_ld(&il, rh, "sdp_session_rr")) ? il : -1;
	ml->sdp_session_bandwidth.rs = (!redis_hash_get_ld(&il, rh, "sdp_session_rs")) ? il : -1;
	ml->sdp_session_bandwidth.tias = (!redis_hash_get_ld(&il, rh, "sdp_session_tias")) ? il : -1;
}

static int redis_tags(call_t *c, struct redis_list *tags, parser_arg arg) {
	unsigned int i;
	int ii;
	atomic64 a64;
	struct redis_hash *rh;
	struct call_monologue *ml;
	str s;

	for (i = 0; i < tags->len; i++) {
		rh = &tags->rh[i];

		ml = __monologue_create(c, &c->callid);
		if (!ml)
			return -1;

		if (redis_hash_get_time_t(&ml->created_us, rh, "created"))
			return -1;
		if (!redis_hash_get_str(&s, rh, "tag"))
			__monologue_tag(ml, &s);
		if (!redis_hash_get_str(&s, rh, "call_id"))
			memory_arena_str_cpy_free(&ml->call_id, &s);
		if (!redis_hash_get_str(&s, rh, "via-branch"))
			__monologue_viabranch(ml, &s);
		if (!redis_hash_get_str(&s, rh, "label")) {
			memory_arena_str_cpy_free(&ml->label, &s);
			// index it as offer/answer does, or commands addressed by
			// label fail on the restored call
			t_hash_table_replace(c->labels, &ml->label, ml);
		}
		if (!redis_hash_get_str(&s, rh, "metadata"))
			memory_arena_str_cpy_free(&ml->metadata, &s);
		redis_hash_get_time_t(&ml->deleted_us, rh, "deleted");
		if (!redis_hash_get_int(&ii, rh, "block_dtmf"))
			ml->block_dtmf = ii;
		if (!redis_hash_get_a64(&a64, rh, "ml_flags"))
			ml->ml_flags = a64;

		redis_decode_monologue_sdp(ml, rh);

		if (redis_hash_get_str(&s, rh, "desired_family"))
			return -1;
		ml->desired_family = get_socket_family_rfc(&s);

		if (redis_hash_get_str(&s, rh, "logical_intf")
				|| !(ml->logical_intf = get_logical_interface(&s, ml->desired_family, 0)))
		{
			rlog(LOG_ERR, "unable to find specified local interface");
			ml->logical_intf = get_logical_interface(NULL, ml->desired_family, 0);
		}

		tags->ptrs[i] = ml;
	}

	return 0;
}

static rtp_payload_type *rbl_cb_plts_g(str *s, struct redis_list *list, void *ptr) {
	str ptype;
	struct call_media *med = ptr;

	if (!str_token(&ptype, s, '/'))
		return NULL;

	rtp_payload_type *pt = codec_make_payload_type(s, med->type_id);
	if (!pt)
		return NULL;

	pt->payload_type = str_to_i(&ptype, 0);

	return pt;
}
static const char *redis_decode_codec_iter(str *value, unsigned int i, helper_arg arg) {
	struct codec_store *store = arg.generic;
	str *decoded = redis_parser->unescape(value->s, value->len);
	struct call_media *media = store->media;
	rtp_payload_type *pt = rbl_cb_plts_g(decoded, NULL, media);
	g_free(decoded);
	if (!pt)
		return "invalid payload type";
	codec_store_add_raw(store, pt);
	return NULL;
}

int redis_decode_codec_store(const ng_parser_t *parser, parser_arg list, struct codec_store *store) {
	const ng_parser_t *saved = redis_parser;
	redis_parser = parser;
	const char *err = parser->list_iter(parser, list, redis_decode_codec_iter, NULL, store);
	redis_parser = saved;
	return err ? -1 : 0;
}

static int redis_decode_media_fields(struct call_media *med, const struct redis_hash *rh) {
	str s;
	long il;

	if (redis_hash_get_int(&med->ptime, rh, "ptime"))
		return -1;
	if (redis_hash_get_int(&med->maxptime, rh, "maxptime"))
		return -1;
	if (redis_hash_get_str(&s, rh, "protocol"))
		return -1;
	med->protocol = transport_protocol(&s);
	if (redis_hash_get_str(&s, rh, "desired_family"))
		return -1;
	med->desired_family = get_socket_family_rfc(&s);

	memory_arena_str_cpy_free(&med->format_str, !redis_hash_get_str(&s, rh, "format_str") ? &s : NULL);

	/* bandwidth data is not critical */
	med->sdp_media_bandwidth.as = (!redis_hash_get_ld(&il, rh, "bandwidth_as")) ? il : -1;
	med->sdp_media_bandwidth.rr = (!redis_hash_get_ld(&il, rh, "bandwidth_rr")) ? il : -1;
	med->sdp_media_bandwidth.rs = (!redis_hash_get_ld(&il, rh, "bandwidth_rs")) ? il : -1;
	return 0;
}

static int json_medias(call_t *c, struct redis_list *medias, struct redis_list *tags,
		parser_arg arg)
{
	unsigned int i;
	struct redis_hash *rh;
	struct call_media *med;
	str s;

	for (i = 0; i < medias->len; i++) {
		rh = &medias->rh[i];

		/* from call.c:__get_media() */
		med = call_media_new(c);

		if (redis_hash_get_unsigned(&med->index, rh, "index"))
			return -1;
		if (redis_hash_get_str(&s, rh, "type"))
			return -1;
		memory_arena_str_cpy_free(&med->type, &s);
		med->type_id = codec_get_type(&med->type);
		if (!redis_hash_get_str(&s, rh, "media_id"))
			memory_arena_str_cpy_free(&med->media_id, &s);
		if (!redis_hash_get_str(&s, rh, "label"))
			memory_arena_str_cpy_free(&med->label, &s);

		if (redis_decode_media_fields(med, rh))
			return -1;

		if (!redis_hash_get_str(&s, rh, "logical_intf")
				&& !(med->logical_intf = get_logical_interface(&s, med->desired_family, 0)))
		{
			rlog(LOG_ERR, "unable to find specified local interface");
			med->logical_intf = get_logical_interface(NULL, med->desired_family, 0);
		}

		if (redis_hash_get_a64(&med->media_flags, rh,
					"media_flags"))
			return -1;

		if (redis_decode_sdes_params(&med->sdes_in, rh, "sdes_in") < 0)
			return -1;
		if (redis_decode_sdes_params(&med->sdes_out, rh, "sdes_out") < 0)
			return -1;


		char payload_key[64];
		snprintf(payload_key, sizeof(payload_key), "payload_types-%u", i);
		parser_arg payloads = redis_parser->dict_get_expect(arg, payload_key, BENCODE_LIST);
		if (payloads.gen && redis_decode_codec_store(redis_parser, payloads, &med->codecs))
			return -1;
		/* XXX dtls */

		/* link monologue */
		med->monologue = redis_list_get_ptr(tags, &medias->rh[i], "tag");

		if (json_build_ssrc(med, arg))
			return -1;

		medias->ptrs[i] = med;
	}

	return 0;
}

static int redis_maps(call_t *c, struct redis_list *maps) {
	unsigned int i;
	struct redis_hash *rh;
	struct endpoint_map *em;
	str s, t;
	sockfamily_t *fam;

	for (i = 0; i < maps->len; i++) {
		rh = &maps->rh[i];

		/* from call.c:__get_endpoint_map() */
		em = iuid_alloc(&c->endpoint_maps);
		t_queue_init(&em->intf_sfds);

		em->wildcard = redis_hash_get_bool_flag(rh, "wildcard");
		if (redis_hash_get_unsigned(&em->num_ports, rh, "num_ports"))
			return -1;
		if (redis_hash_get_str(&t, rh, "intf_preferred_family"))
			return -1;
		fam = get_socket_family_rfc(&t);
		if (!fam)
			return -1;
		if (redis_hash_get_str(&s, rh, "logical_intf")
				|| !(em->logical_intf = get_logical_interface(&s, fam, 0)))
		{
			rlog(LOG_ERR, "unable to find specified local interface");
			em->logical_intf = get_logical_interface(NULL, fam, 0);
		}
		if (redis_hash_get_endpoint(&em->endpoint, rh, "endpoint"))
			return -1;

		maps->ptrs[i] = em;
	}

	return 0;
}

static int redis_link_sfds(struct redis_list *sfds, struct redis_list *streams) {
	unsigned int i;
	stream_fd *sfd;

	for (i = 0; i < sfds->len; i++) {
		sfd = sfds->ptrs[i];

		sfd->stream = redis_list_get_ptr(streams, &sfds->rh[i], "stream");
		if (!sfd->stream)
			return -1;
	}

	return 0;
}

/**
 * Supports only `media-subscriptions-*` structures.
 * Restores media subscriptions based on:
 * `unique_id`, `offer_answer`, `rtcp_only`, `egress`, `inject`
 */
static int rbl_subs_cb(str *s, callback_arg_t dummy, struct redis_list *list, void *ptr) {
	str token;

	if (!str_token_sep(&token, s, '/'))
		return -1;

	unsigned int media_unique_id = str_to_i(&token, 0);

	bool offer_answer = false;
	bool rtcp_only = false;
	bool egress = false;
	bool inject = false;

	if (str_token_sep(&token, s, '/')) {
		offer_answer = str_to_i(&token, 0) ? true : false;
		if (str_token_sep(&token, s, '/')) {
			rtcp_only = str_to_i(&token, 0) ? true : false;
			if (str_token_sep(&token, s, '/')) {
				egress = str_to_i(&token, 0) ? true : false;
				if (str_token_sep(&token, s, '/'))
					inject = str_to_i(&token, 0) ? true : false;
			}
		}
	}

	struct call_media *media = ptr;
	struct call_media *other_media = redis_list_get_idx_ptr(list, media_unique_id);
	if (!other_media)
		return -1;

	add_media_subscription(media, other_media,
						&(struct sink_attrs) {
						.offer_answer = offer_answer,
						.rtcp_only = rtcp_only,
						.egress = egress,
						.inject = inject,
					});

	codec_handlers_update(other_media, media, .reset_transcoding = true);

	return 0;
}

static int cb_tag_aliases(str *s, callback_arg_t dummy, struct redis_list *list, void *ptr) {
	struct call_monologue *ml = ptr;
	t_queue_push_tail(&ml->tag_aliases, memory_arena_str_dup_lw(s));
	return 0;
}

static int json_link_tags(call_t *c, struct redis_list *tags, struct redis_list *medias, parser_arg arg)
{
	unsigned int i;
	struct call_monologue *ml, *other_ml;
	GQueue q = G_QUEUE_INIT;
	GList *l;

	for (i = 0; i < tags->len; i++)
	{
		ml = tags->ptrs[i];

		char key_subscriptions[256], key_subscriptions_oa[256], key_subscriptions_noa[256];
		snprintf(key_subscriptions, 256, "subscriptions-%u", i);
		snprintf(key_subscriptions_oa, 256, "subscriptions-oa-%u", i);
		snprintf(key_subscriptions_noa, 256, "subscriptions-noa-%u", i);

		/* Legacy */
		if (redis_parser->dict_contains(arg, key_subscriptions))
			rlog(LOG_DEBUG, "Outdated format used to restore subscriptions (older rtpengine ver.), will be dropped.");

		if (redis_parser->dict_contains(arg, key_subscriptions_oa))
			rlog(LOG_DEBUG, "Outdated format used to restore subscriptions (older rtpengine ver.), will be dropped.");

		if (redis_parser->dict_contains(arg, key_subscriptions_noa))
			rlog(LOG_DEBUG, "Outdated format used to restore subscriptions (older rtpengine ver.), will be dropped.");

		/* associated tags */
		if (json_build_list(&q, c, "associated_tags", i, tags, arg))
			return -1;
		for (l = q.head; l; l = l->next)
		{
			other_ml = l->data;
			if (!other_ml)
			    return -1;
			g_hash_table_insert(ml->associated_tags, other_ml, other_ml);
		}
		g_queue_clear(&q);

		json_build_list_cb(NULL, c, "tag_aliases", i, NULL, cb_tag_aliases, ml, arg);

		if (json_build_ptra(ml->medias, c, "medias", i, medias, arg))
			return -1;
	}

	return 0;
}

static struct media_subscription *__find_media_subscriber(struct call_media *media, struct packet_stream *sink) {
	if (!media || !sink || !sink->media)
		return NULL;

	struct call_monologue * find_ml = sink->media->monologue;

	IQUEUE_FOREACH(&media->media_subscribers, ms) {
		if (find_ml == ms->monologue)
			return ms;
	}

	return NULL;
}

static int json_link_streams(call_t *c, struct redis_list *streams,
		struct redis_list *sfds, struct redis_list *medias, parser_arg arg)
{
	unsigned int i;
	struct packet_stream *ps;
	GQueue q = G_QUEUE_INIT;
	GList *l;

	for (i = 0; i < streams->len; i++) {
		ps = streams->ptrs[i];
		struct call_media *media = ps->media;

		ps->media = redis_list_get_ptr(medias, &streams->rh[i], "media");
		ps->selected_sfd = redis_list_get_ptr(sfds, &streams->rh[i], "sfd");
		ps->rtcp_sibling = redis_list_get_ptr(streams, &streams->rh[i], "rtcp_sibling");

		if (json_build_list(&ps->sfds, c, "stream_sfds", i, sfds, arg))
			return -1;
		for (__auto_type sfd_link = ps->sfds.head; sfd_link; sfd_link = sfd_link->next)
			stream_fd_inc(sfd_link->data);

		if (json_build_list(&q, c, "rtp_sinks", i, streams, arg))
			return -1;
		for (l = q.head; l; l = l->next) {
			struct packet_stream *sink = l->data;
			if (!sink)
				return -1;
			struct media_subscription *ms = __find_media_subscriber(media, sink);
			if (ms && ms->attrs.egress)
				continue;
			struct sink_attrs attrs = { .rtcp_only = !!(ms && ms->attrs.rtcp_only) };
			__add_sink_handler(&ps->rtp_sinks, sink, &attrs);
		}
		g_queue_clear(&q);

		// backwards compatibility
		if (!ps->rtp_sinks.length) {
			struct packet_stream *sink = redis_list_get_ptr(streams, &streams->rh[i], "rtp_sink");
			if (sink)
				__add_sink_handler(&ps->rtp_sinks, sink, NULL);
		}

		if (json_build_list(&q, c, "rtcp_sinks", i, streams, arg))
			return -1;
		for (l = q.head; l; l = l->next) {
			struct packet_stream *sink = l->data;
			if (!sink)
				return -1;
			__add_sink_handler(&ps->rtcp_sinks, sink, NULL);
		}
		g_queue_clear(&q);

		// backwards compatibility
		if (!ps->rtcp_sinks.length) {
			struct packet_stream *sink = redis_list_get_ptr(streams, &streams->rh[i], "rtcp_sink");
			if (sink)
				__add_sink_handler(&ps->rtcp_sinks, sink, NULL);
		}

		if (ps->media)
			__rtp_stats_update(ps->rtp_stats, &ps->media->codecs);

		__init_stream(ps);
	}

	return 0;
}

static int json_link_medias(call_t *c, struct redis_list *medias,
		struct redis_list *streams, struct redis_list *maps, parser_arg arg)
{
	for (unsigned int i = 0; i < medias->len; i++)
	{
		struct call_media *med = medias->ptrs[i];
		if (!med || !med->monologue)
			continue;
		if (json_build_ps_list(&med->streams, c, "streams", i, streams, arg))
			return -1;
		if (json_build_em_list(&med->endpoint_maps, c, "maps", i, maps, arg))
			return -1;

		if (med->media_id.s)
			t_hash_table_insert(med->monologue->media_ids, &med->media_id, med);

		/* find the pair media to subscribe */
		if (!json_build_list_cb(NULL, c, "media-subscriptions", med->unique_id,
					medias, rbl_subs_cb, med, arg))
		{
			rlog(LOG_DEBUG, "Restored media subscriptions for: '" STR_FORMAT_M "'", STR_FMT_M(&med->monologue->tag));
		}
	}
	return 0;
}

static int rbl_cb_intf_sfds(str *s, sfd_intf_list_q *q, struct redis_list *list, void *ptr) {
	int i;
	struct sfd_intf_list *il;
	struct endpoint_map *em;
	void *sfd;

	if (!strncmp(s->s, "loc-", 4)) {
		il = g_new0(__typeof(*il), 1);
		em = ptr;
		i = atoi(s->s+4);
		il->local_intf = g_queue_peek_nth((GQueue*) &em->logical_intf->list, i);
		if (!il->local_intf)
			return -1;
		t_queue_push_tail(q, il);
		return 0;
	}

	il = t_queue_peek_tail(q);
	if (!il)
		return -1;

	sfd = redis_list_get_idx_ptr(list, atoi(s->s));
	if (G_UNLIKELY(!sfd))
	    return -1;

	t_queue_push_tail(&il->list, sfd);
	return 0;
}

static int json_link_maps(call_t *c, struct redis_list *maps,
		struct redis_list *sfds, parser_arg arg)
{
	unsigned int i;
	struct endpoint_map *em;

	for (i = 0; i < maps->len; i++) {
		em = maps->ptrs[i];

		if (json_build_list_cb(&em->intf_sfds, c, "map_sfds", em->unique_id, sfds,
				rbl_cb_intf_sfds, em, arg))
			return -1;
		for (__auto_type l = em->intf_sfds.head; l; l = l->next) {
			struct sfd_intf_list *il = l->data;
			for (__auto_type k = il->list.head; k; k = k->next)
				stream_fd_inc(k->data);
		}
	}
	return 0;
}

struct ssrc_table_keys {
	const char *list;
	const char *srtp_index;
	const char *srtcp_index;
	const char *payload_type;
};
static const struct ssrc_table_keys ssrc_table_keys_in = {
	.list = "ssrc_table",
	.srtp_index = "in_srtp_index",
	.srtcp_index = "in_srtcp_index",
	.payload_type = "in_payload_type",
};
static const struct ssrc_table_keys ssrc_table_keys_out = {
	.list = "ssrc_out_table",
	.srtp_index = "out_srtp_index",
	.srtcp_index = "out_srtcp_index",
	.payload_type = "out_payload_type",
};

static void json_build_ssrc_entry(struct ssrc_hash *ht, parser_arg dict, uint32_t ssrc,
		const struct ssrc_table_keys *k)
{
	struct ssrc_entry_call *se = get_ssrc(ssrc, ht);
	if (!se)
		return;
	atomic_set_na(&se->stats->ext_seq, parser_get_ll(dict, k->srtp_index));
	atomic_set_na(&se->stats->rtcp_seq, parser_get_ll(dict, k->srtcp_index));
	payload_tracker_add(&se->tracker, parser_get_ll(dict, k->payload_type));
	obj_put(&se->h);
}

static const char *json_build_ssrc_in_iter(const ng_parser_t *parser, parser_arg dict, helper_arg arg) {
	json_build_ssrc_entry(&arg.md->ssrc_hash_in, dict, parser_get_ll(dict, "ssrc"),
			&ssrc_table_keys_in);
	return NULL;
}

static const char *json_build_ssrc_out_iter(const ng_parser_t *parser, parser_arg dict, helper_arg arg) {
	json_build_ssrc_entry(&arg.md->ssrc_hash_out, dict, parser_get_ll(dict, "ssrc"),
			&ssrc_table_keys_out);
	return NULL;
}

// records without an "ssrc_out_table" list: each entry is restored into both hashes
static const char *json_build_ssrc_legacy_iter(const ng_parser_t *parser, parser_arg dict, helper_arg arg) {
	uint32_t ssrc = parser_get_ll(dict, "ssrc");
	json_build_ssrc_entry(&arg.md->ssrc_hash_in, dict, ssrc, &ssrc_table_keys_in);
	json_build_ssrc_entry(&arg.md->ssrc_hash_out, dict, ssrc, &ssrc_table_keys_out);
	return NULL;
}

static int json_build_ssrc(struct call_media *md, parser_arg arg) {
	char tmp[2048];

	snprintf(tmp, sizeof(tmp), "%s-%u", ssrc_table_keys_out.list, md->unique_id);
	parser_arg out_list = redis_parser->dict_get_expect(arg, tmp, BENCODE_LIST);
	if (out_list.gen)
		redis_parser->list_iter(redis_parser, out_list, NULL, json_build_ssrc_out_iter, md);

	snprintf(tmp, sizeof(tmp), "%s-%u", ssrc_table_keys_in.list, md->unique_id);
	parser_arg list = redis_parser->dict_get_expect(arg, tmp, BENCODE_LIST);
	if (!list.gen) {
		// non-fatal for backwards compatibility
		return 0;
	}
	redis_parser->list_iter(redis_parser, list, NULL,
			out_list.gen ? json_build_ssrc_in_iter : json_build_ssrc_legacy_iter, md);
	return 0;
}

static int checkpoint_get_int(int64_t *out, const struct redis_hash *h, const char *k) {
	str *s = g_hash_table_lookup(h->ht, k);
	if (!s || !s->len)
		return -1;
	char *end = NULL;
	errno = 0;
	long long v = strtoll(s->s, &end, 10);
	if (errno || !end || end != s->s + s->len)
		return -1;
	*out = v;
	return 0;
}

static int redis_restore_checkpoints(call_t *c, parser_arg root) {
	IQUEUE_FOREACH(&c->monologues, ml) {
		struct redis_hash rh;
		// absent for a call written by a version that had no checkpoints
		if (json_get_hash(&rh, "checkpoint", ml->unique_id, root))
			continue;

		int64_t pending = 0;
		str snap = STR_NULL;
		int bad = checkpoint_get_int(&pending, &rh, "pending");
		/* the hash owns its values; copy out before it's destroyed */
		if (!bad) {
			str stored;
			if (!redis_hash_get_str(&stored, &rh, "snapshot"))
				snap = str_dup_str(&stored);
		}
		redis_hash_destroy(&rh);
		if (bad) {
			str_free_dup(&snap);
			return -1;
		}

		ml->checkpoint = g_new0(__typeof(*ml->checkpoint), 1);
		ml->checkpoint->pending = pending && snap.len;
		if (ml->checkpoint->pending)
			ml->checkpoint->snapshot = snap;
		else
			str_free_dup(&snap);
	}
	return 0;
}

struct redis_parsed_record {
	JsonParser *json;
	arena_t benc;
	bool benc_valid;
	const ng_parser_t *parser;
};

static const char *redis_parse_record(const str *record, parser_arg *root,
		struct redis_parsed_record *out)
{
	ZERO(*out);
	if (!record->len)
		return "empty record";

	if (record->s[0] == '{') {
		out->json = json_parser_new();
		if (!json_parser_load_from_data(out->json, record->s, record->len, NULL))
			return "could not parse JSON data";
		JsonNode *json_root = json_parser_get_root(out->json);
		if (!json_root)
			return "could not read JSON data";
		root->json = json_root;
		redis_parser = out->parser = &ng_parser_json;
		return NULL;
	}

	if (record->s[0] == 'd') {
		if (!arena_init(&out->benc, g_malloc, g_free))
			return "failed to initialise bencode buffer";
		out->benc_valid = true;
		bencode_item_t *benc_root = bencode_decode_expect_str(&out->benc, record,
				BENCODE_DICTIONARY);
		if (!benc_root)
			return "failed to decode bencode dictionary";
		root->benc = benc_root;
		redis_parser = out->parser = &ng_parser_native;
		return NULL;
	}

	return "Unrecognised serial format";
}

static void redis_parsed_record_free(struct redis_parsed_record *p) {
	if (p->json)
		g_object_unref(p->json);
	if (p->benc_valid)
		arena_free(&p->benc);
}

/* "record", if given, is the call's data as already read from the database
 * (by the Valkey cluster backend, with "r" NULL); otherwise it is read from "r" */
static void json_restore_call(struct redis *r, const str *callid, bool foreign, const str *record) {
	redisReply* rr_jsonStr = NULL;
	struct redis_hash call;
	struct redis_list tags, sfds, streams, medias, maps;
	call_t *c = NULL;
	str s, id;
	int64_t last_signal;

	const char *err = 0;
	int i;
	atomic64 a64;
	struct redis_parsed_record parsed = {0};
	str data;

	if (!record) {
		mutex_lock(&r->lock);
		rr_jsonStr = redis_get(r, REDIS_REPLY_STRING, "GET " PB, PBSTR(callid));
		mutex_unlock(&r->lock);
	}

	bool must_release_pop = true;
	redis_ports_release_push(false);

	err = "could not retrieve JSON data from redis";
	if (record)
		data = *record;
	else if (rr_jsonStr)
		data = STR_LEN(rr_jsonStr->str, rr_jsonStr->len);
	else
		goto err1;

	parser_arg root = {0};

	err = redis_parse_record(&data, &root, &parsed);
	if (err)
		goto err1;

	c = call_get_or_create(callid, false);
	err = "failed to create call struct";
	if (!c)
		goto err1;

	err = "'call' data incomplete";
	if (json_get_hash(&call, "json", -1, root))
		goto err2;

	err = "missing 'last signal' timestamp";
	if (redis_hash_get_time_t(&last_signal, &call, "last_signal"))
		goto err3;

	if (c->last_signal_us) {
		err = NULL;
		// is the call we're loading newer than the one we have?
		if (last_signal > c->last_signal_us) {
			// switch ownership
			call_make_own_foreign(c, foreign);
			c->last_signal_us = last_signal;
			c->signal_seq++;
		}
		goto err3; // no error, just bail
	}

	err = "'tags' incomplete";
	if (json_get_list_hash(&tags, "tag", &call, "num_tags", root))
		goto err3;
	err = "'sfds' incomplete";
	if (json_get_list_hash(&sfds, "sfd", &call, "num_sfds", root))
		goto err4;
	err = "'streams' incomplete";
	if (json_get_list_hash(&streams, "stream", &call, "num_streams", root))
		goto err5;
	err = "'medias' incomplete";
	if (json_get_list_hash(&medias, "media", &call, "num_medias", root))
		goto err6;
	err = "'maps' incomplete";
	if (json_get_list_hash(&maps, "map", &call, "num_maps", root))
		goto err7;

	err = "missing 'created' timestamp";
	if (redis_hash_get_int64_t(&c->created, &call, "created"))
		goto err8;
	redis_hash_get_int64_t(&c->destroyed, &call, "destroyed");
	c->last_signal_us = last_signal;
	c->signal_seq++;
	if (redis_hash_get_int(&i, &call, "tos"))
		c->tos = 184;
	else
		c->tos = i;
	redis_hash_get_time_t(&c->deleted_us, &call, "deleted");
	redis_hash_get_time_t(&c->ml_deleted_us, &call, "ml_deleted");
	if (!redis_hash_get_str(&id, &call, "created_from"))
		memory_arena_str_cpy_free(&c->created_from, &id);
	if (!redis_hash_get_int(&i, &call, "block_dtmf"))
		c->block_dtmf = i;
	if (!redis_hash_get_a64(&a64, &call, "call_flags"))
		c->call_flags = a64;

	err = "missing 'redis_hosted_db' value";
	if (redis_hash_get_unsigned((unsigned int *) &c->redis_hosted_db, &call, "redis_hosted_db"))
		goto err8;

	err = "failed to create sfds";
	if (redis_sfds(c, &sfds))
		goto err8;
	err = "failed to create streams";
	if (redis_streams(c, &streams))
		goto err8;
	err = "failed to create tags";
	if (redis_tags(c, &tags, root))
		goto err8;
	err = "failed to create medias";
	if (json_medias(c, &medias, &tags, root))
		goto err8;
	err = "failed to create maps";
	if (redis_maps(c, &maps))
		goto err8;

	err = "failed to link sfds";
	if (redis_link_sfds(&sfds, &streams))
		goto err8;
	err = "failed to link streams";
	if (json_link_streams(c, &streams, &sfds, &medias, root))
		goto err8;
	err = "failed to link tags";
	if (json_link_tags(c, &tags, &medias, root))
		goto err8;
	err = "failed to link medias";
	if (json_link_medias(c, &medias, &streams, &maps, root))
		goto err8;
	err = "failed to link maps";
	if (json_link_maps(c, &maps, &sfds, root))
		goto err8;
	if (redis_restore_checkpoints(c, root)) {
		/* auxiliary state: an unreadable payload disables rollback rather than
		 * discarding an otherwise usable call */
		call_checkpoint_free_all(c);
		ilog(LOG_WARNING, "Ignoring invalid checkpoint data while restoring call");
	}

	// presence of this key determines whether we were recording at all
	if (!redis_hash_get_str(&s, &call, "recording_meta_prefix")) {
		memory_arena_str_cpy_free(&c->recording_meta_prefix, &s);
		// coverity[check_return : FALSE]
		redis_hash_get_str(&s, &call, "recording_metadata");
		memory_arena_str_cpy_free(&c->metadata, &s);
		redis_hash_get_str(&s, &call, "recording_file");
		memory_arena_str_cpy_free(&c->recording_file, &s);
		redis_hash_get_str(&s, &call, "recording_path");
		memory_arena_str_cpy_free(&c->recording_path, &s);
		redis_hash_get_str(&s, &call, "recording_pattern");
		memory_arena_str_cpy_free(&c->recording_pattern, &s);
		redis_hash_get_str(&s, &call, "recording_random_tag");
		memory_arena_str_cpy_free(&c->recording_random_tag, &s);
		recording_start_daemon(c);
	}

	// force-clear foreign flag (could have been set through call_flags), then
	// set it to what we want, updating the statistics if needed
	CALL_CLEAR(c, FOREIGN);
	call_make_own_foreign(c, foreign);
	bf_set_clear(&c->call_flags, CALL_FLAG_MEDIA_COUNTED, false);
	statistics_update_ip46_inc_dec(c, CMC_INCREMENT);

	err = NULL;

err8:
	json_destroy_list(&maps);
err7:
	json_destroy_list(&medias);
err6:
	json_destroy_list(&streams);
err5:
	json_destroy_list(&sfds);
err4:
	json_destroy_list(&tags);
err3:
	redis_hash_destroy(&call);
err2:
	rwlock_unlock_w(&c->master_lock);
err1:
	redis_parsed_record_free(&parsed);
	if (rr_jsonStr)
		freeReplyObject(rr_jsonStr);
	if (err) {
		if (r)
			mutex_lock(&r->lock);
		if (r && !r->reconnecting && r->ctx && r->ctx->err)
			rlog(LOG_WARNING, "Failed to restore call ID '" STR_FORMAT_M "' from Redis: %s (%s)",
					STR_FMT_M(callid),
					err, r->ctx->errstr);
		else
			rlog(LOG_WARNING, "Failed to restore call ID '" STR_FORMAT_M "' from Redis: %s",
					STR_FMT_M(callid),
					err);
		if (r)
			mutex_unlock(&r->lock);
		if (c) {
			// not yet flagged foreign, but redis_hosted_db may already be the
			// owner's DB: keep call_destroy() from deleting the owner's key
			if (foreign)
				c->redis_hosted_db = -1;
			call_destroy(c);
		}
		release_closed_sockets();
		if (must_release_pop) // avoid deadlock with rtpe_redis_write->lock below
			redis_ports_release_pop(false);
		must_release_pop = false;

		// a foreign call's key is its owner's; ours is deleted in our own
		// DB (the notification connection has the last notification's DB).
		// Without "r" (the Valkey cluster backend read the record), the key
		// is not deleted here.
		if (!foreign && r) {
			mutex_lock(&rtpe_redis_write->lock);

			// as in redis_do_delete(): a reconnect is waited for
			while (rtpe_redis_write->reconnecting)
				cond_wait(&rtpe_redis_write->reconnect_cond, &rtpe_redis_write->lock);
			redis_select_db(rtpe_redis_write, rtpe_redis_write->db);

			redisCommandNR(rtpe_redis_write->ctx, "DEL " PB, PBSTR(callid));
			mutex_unlock(&rtpe_redis_write->lock);
		}
	}
	if (c)
		obj_put(c);
	release_closed_sockets();
	if (must_release_pop)
		redis_ports_release_pop(false);
	log_info_reset();
}

void redis_call_deserialize(const str *data, const str *callid, bool foreign) {
	json_restore_call(NULL, callid, foreign, data);
}

struct thread_ctx {
	GQueue r_q;
	mutex_t r_m;
	bool foreign;
};

static void restore_thread(void *call_p, void *ctx_p) {
	struct thread_ctx *ctx = ctx_p;
	redisReply *call = call_p;
	struct redis *r;
	str callid = STR_LEN(call->str, call->len);

	rlog(LOG_DEBUG, "Processing call ID '%s%.*s%s' from Redis", FMT_M(REDIS_FMT(call)));

	mutex_lock(&ctx->r_m);
	r = g_queue_pop_head(&ctx->r_q);
	mutex_unlock(&ctx->r_m);

	rtpe_now = now_us();
	json_restore_call(r, &callid, ctx->foreign, NULL);

	mutex_lock(&ctx->r_m);
	g_queue_push_tail(&ctx->r_q, r);
	mutex_unlock(&ctx->r_m);
	release_closed_sockets();
}

int redis_restore(struct redis *r, bool foreign, int db) {
	redisReply *calls = NULL, *call;
	int ret = -1;
	GThreadPool *gtp;
	struct thread_ctx ctx;

	if (!r)
		return 0;

	for (unsigned int i = 0; i < num_log_levels; i++)
		rtpe_config.common.log_levels[i] |= LOG_FLAG_RESTORE;

	rlog(LOG_DEBUG, "Restoring calls from Redis...");

	mutex_lock(&r->lock);
	// coverity[sleep : FALSE]
	if (redis_check_conn(r) == REDIS_STATE_DISCONNECTED) {
		mutex_unlock(&r->lock);
		ret = 0;
		goto err;
	}
	if (db != -1)
		redis_select_db(r, db);

	calls = redis_get(r, REDIS_REPLY_ARRAY, "KEYS *");

	if (db != -1)
		redis_select_db(r, r->db);
	else
		db = r->db;

	mutex_unlock(&r->lock);

	if (!calls) {
		rlog(LOG_ERR, "Could not retrieve call list from Redis: %s",
				r->ctx ? r->ctx->errstr : "No redis context");
		goto err;
	}

	if (calls->elements == 0)
		goto out;

	mutex_init(&ctx.r_m);
	g_queue_init(&ctx.r_q);
	ctx.foreign = foreign;
	for (int i = 0; i < rtpe_config.redis_num_threads; i++) {
		struct redis *dup = redis_dup(r, db);
		if (!dup) {
			rlog(LOG_ERR, "Failed to create thread connection to Redis");
			goto err;
		}
		g_queue_push_tail(&ctx.r_q, dup);
	}
	gtp = g_thread_pool_new(restore_thread, &ctx, rtpe_config.redis_num_threads, TRUE, NULL);

	for (int i = 0; i < calls->elements; i++) {
		call = calls->element[i];
		if (call->type != REDIS_REPLY_STRING)
			continue;

		g_thread_pool_push(gtp, call, NULL);
	}

	g_thread_pool_stop_unused_threads();
	g_thread_pool_set_max_unused_threads(0);

	g_thread_pool_free(gtp, FALSE, TRUE);
	while ((r = g_queue_pop_head(&ctx.r_q)))
		redis_close(r);

out:
	ret = 0;

	freeReplyObject(calls);

err:
	for (unsigned int i = 0; i < num_log_levels; i++)
		if (rtpe_config.common.log_levels[i] > 0)
			rtpe_config.common.log_levels[i] &= ~LOG_FLAG_RESTORE;
	return ret;
}

#define JSON_ADD_LIST_STRING(f,...) do { \
		size_t len = rtpe_snprintf(tmp,sizeof(tmp), f, __VA_ARGS__); \
		char enc[len * 3 + 1]; \
		str encstr = parser->escape(enc, tmp, len); \
		parser->list_add_str_dup(inner, &encstr); \
	} while (0)
#define JSON_SET_NSTRING(a,b,c,...) do { \
		char tmp1[128]; \
		size_t len = rtpe_snprintf(tmp1, sizeof(tmp1), c, __VA_ARGS__); \
		char enc[len * 3 + 1]; \
		str encstr = parser->escape(enc, tmp1, len); \
		char tmp2[256]; \
		snprintf(tmp2, sizeof(tmp2), a, b); \
		parser->dict_add_str_dup_dup(inner, tmp2, &encstr); \
	} while (0)
#define JSON_SET_NSTRING_CSTR(a,b,d) JSON_SET_NSTRING_LEN(a, b, strlen(d), d)
#define JSON_SET_NSTRING_LEN(a,b,l,d) do { \
		char enc[l * 3 + 1]; \
		str encstr = parser->escape(enc, d, l); \
		char tmp[256]; \
		snprintf(tmp, sizeof(tmp), a, b); \
		parser->dict_add_str_dup_dup(inner, tmp, &encstr); \
	} while (0)
#define JSON_SET_SIMPLE(a,c,...) do { \
		char tbuf[128]; \
		size_t len = rtpe_snprintf(tbuf, sizeof(tbuf), c, __VA_ARGS__); \
		char enc[len * 3 + 1]; \
		str encstr = parser->escape(enc, tbuf, len); \
		parser->dict_add_str_dup(inner, a, &encstr); \
	} while (0)
#define JSON_SET_SIMPLE_LEN(a,l,d) do { \
		char enc[l * 3 + 1]; \
		str encstr = parser->escape(enc, d, l); \
		parser->dict_add_str_dup(inner, a, &encstr); \
	} while (0)
#define JSON_SET_SIMPLE_CSTR(a,d) parser->dict_add_str_dup(inner, a, STR_PTR(d))
#define JSON_SET_SIMPLE_STR(a,d) parser->dict_add_str_dup(inner, a, d)

void redis_encode_codec_store(const ng_parser_t *parser, parser_arg list,
		const struct codec_store *store)
{
	char tmp[1024];
	for (auto_iter(l, store->codec_prefs.head); l; l = l->next) {
		rtp_payload_type *pt = l->data;
		size_t len = rtpe_snprintf(tmp, sizeof(tmp), "%u/" STR_FORMAT "/%u/" STR_FORMAT
				"/%i/%i/" STR_FORMAT "/" STR_FORMAT,
				pt->payload_type, STR_FMT(&pt->encoding), pt->clock_rate,
				STR_FMT(&pt->encoding_parameters), pt->bitrate, pt->ptime,
				STR_FMT(&pt->format_parameters), STR_FMT(&pt->codec_opts));
		char encoded[len * 3 + 1];
		str value = parser->escape(encoded, tmp, len);
		parser->list_add_str_dup(list, &value);
	}
}

static void json_update_crypto_params(const ng_parser_t *parser, parser_arg inner,
		const char *key, struct crypto_params *p)
{
	if (!p->crypto_suite)
		return;

	JSON_SET_NSTRING_CSTR("%s-crypto_suite", key, p->crypto_suite->name);
	JSON_SET_NSTRING_LEN("%s-master_key", key, sizeof(p->master_key), (char *) p->master_key);
	JSON_SET_NSTRING_LEN("%s-master_salt", key, sizeof(p->master_salt), (char *) p->master_salt);

	JSON_SET_NSTRING("%s-unenc-srtp", key, "%i", p->session_params.unencrypted_srtp);
	JSON_SET_NSTRING("%s-unenc-srtcp", key, "%i", p->session_params.unencrypted_srtcp);
	JSON_SET_NSTRING("%s-unauth-srtp", key, "%i", p->session_params.unauthenticated_srtp);

	if (p->mki_len && p->mki_len <= 128) {
		char b[128];
		mki_cpy(b, p->mki_len, p->mki);
		JSON_SET_NSTRING_LEN("%s-mki", key, p->mki_len, b);
	}
}

int redis_encode_sdes_params(const ng_parser_t *parser, parser_arg inner, const char *k,
		const sdes_q *q)
{
	unsigned int iter = 0;
	char keybuf[32];
	const char *key = k;

	for (auto_iter(l, q->head); l; l = l->next) {
		struct crypto_params_sdes *cps = l->data;
		struct crypto_params *p = &cps->params;

		if (!p->crypto_suite)
			return -1;

		JSON_SET_NSTRING("%s_tag", key, "%u", cps->tag);
		json_update_crypto_params(parser, inner, key, p);

		snprintf(keybuf, sizeof(keybuf), "%s-%u", k, iter++);
		key = keybuf;
	}

	return 0;
}

void redis_encode_dtls_fingerprint(const ng_parser_t *parser, parser_arg inner,
		const struct dtls_fingerprint *f)
{
	if (!f->hash_func)
		return;

	JSON_SET_SIMPLE_CSTR("hash_func",f->hash_func->name);
	JSON_SET_SIMPLE_LEN("fingerprint", sizeof(f->digest), (char *) f->digest);
}

static void json_update_detected_endpoints(const ng_parser_t *parser, parser_arg inner,
		const struct packet_stream *ps)
{
	/* NSTRING: the key is built at runtime, so the parser must duplicate it */
	for (unsigned int i = 0; i < G_N_ELEMENTS(ps->detected_endpoints); i++)
		JSON_SET_NSTRING_CSTR("detected_endpoint-%u", i,
				ps->detected_endpoints[i].address.family
				? endpoint_print_buf(&ps->detected_endpoints[i]) : "");
}


static void redis_encode_ml_basic(struct call_monologue *ml, const ng_parser_t *parser, parser_arg root) {
	char tmp[128];

	snprintf(tmp, sizeof(tmp), "tag-%u", ml->unique_id);
	parser_arg inner = parser->dict_add_dict_dup(root, tmp);

	JSON_SET_SIMPLE("created", "%" PRId64, ml->created_us);
	JSON_SET_SIMPLE("deleted", "%" PRId64, ml->deleted_us);
	JSON_SET_SIMPLE("block_dtmf", "%i", ml->block_dtmf);
	JSON_SET_SIMPLE("ml_flags", "%" PRIu64, atomic64_get_na(&ml->ml_flags));
	JSON_SET_SIMPLE_CSTR("desired_family", ml->desired_family ? ml->desired_family->rfc_name : "");
	if (ml->logical_intf)
		JSON_SET_SIMPLE_STR("logical_intf", &ml->logical_intf->name);

	if (ml->tag.s)
		JSON_SET_SIMPLE_STR("tag", &ml->tag);
	if (ml->call_id.s)
		JSON_SET_SIMPLE_STR("call_id", &ml->call_id);
	if (ml->viabranch.s)
		JSON_SET_SIMPLE_STR("via-branch", &ml->viabranch);
	if (ml->label.s)
		JSON_SET_SIMPLE_STR("label", &ml->label);
	if (ml->metadata.s)
		JSON_SET_SIMPLE_STR("metadata", &ml->metadata);

	JSON_SET_SIMPLE_STR("sdp_session_name", &ml->sdp_session_name);
	JSON_SET_SIMPLE_STR("sdp_session_timing", &ml->sdp_session_timing);

	if (ml->sdp_orig_in.parsed) {
		JSON_SET_SIMPLE_STR("sdp_orig_username", &ml->sdp_orig_in.username);
		JSON_SET_SIMPLE_STR("sdp_orig_session_id", &ml->sdp_orig_in.session_id);
		JSON_SET_SIMPLE("sdp_orig_version_num", "%llu", ml->sdp_orig_in.version_num);
		JSON_SET_SIMPLE("sdp_orig_parsed", "%u", ml->sdp_orig_in.parsed);
		JSON_SET_SIMPLE_STR("sdp_orig_address_network_type", &ml->sdp_orig_in.address.network_type);
		JSON_SET_SIMPLE_STR("sdp_orig_address_address_type", &ml->sdp_orig_in.address.address_type);
		JSON_SET_SIMPLE_STR("sdp_orig_address_address", &ml->sdp_orig_in.address.address);
	}
	if (ml->sdp_orig_out.parsed) {
		JSON_SET_SIMPLE_STR("last_sdp_orig_username", &ml->sdp_orig_out.username);
		JSON_SET_SIMPLE_STR("last_sdp_orig_session_id", &ml->sdp_orig_out.session_id);
		JSON_SET_SIMPLE("last_sdp_orig_version_num", "%llu", ml->sdp_orig_out.version_num);
		JSON_SET_SIMPLE("last_sdp_orig_parsed", "%u", ml->sdp_orig_out.parsed);
		JSON_SET_SIMPLE_STR("last_sdp_orig_address_network_type", &ml->sdp_orig_out.address.network_type);
		JSON_SET_SIMPLE_STR("last_sdp_orig_address_address_type", &ml->sdp_orig_out.address.address_type);
		JSON_SET_SIMPLE_STR("last_sdp_orig_address_address", &ml->sdp_orig_out.address.address);
	}

	if (ml->sdp_session_bandwidth.as >= 0)
		JSON_SET_SIMPLE("sdp_session_as", "%ld", ml->sdp_session_bandwidth.as);
	if (ml->sdp_session_bandwidth.ct >= 0)
		JSON_SET_SIMPLE("sdp_session_ct", "%ld", ml->sdp_session_bandwidth.ct);
	if (ml->sdp_session_bandwidth.rr >= 0)
		JSON_SET_SIMPLE("sdp_session_rr", "%ld", ml->sdp_session_bandwidth.rr);
	if (ml->sdp_session_bandwidth.rs >= 0)
		JSON_SET_SIMPLE("sdp_session_rs", "%ld", ml->sdp_session_bandwidth.rs);
	if (ml->sdp_session_bandwidth.tias >= 0)
		JSON_SET_SIMPLE("sdp_session_tias", "%ld", ml->sdp_session_bandwidth.tias);
	if (ml->last_out_sdp && ml->last_out_sdp->len)
		JSON_SET_SIMPLE_LEN("last_out_sdp", ml->last_out_sdp->len,
				ml->last_out_sdp->str);

	snprintf(tmp, sizeof(tmp), "medias-%u", ml->unique_id);
	inner = parser->dict_add_list_dup(root, tmp);
	for (unsigned int j = 0; j < ml->medias->len; j++) {
		struct call_media *media = ml->medias->pdata[j];
		JSON_ADD_LIST_STRING("%u", media ? media->unique_id : -1);
	}

}


static void redis_encode_ssrc_table(const ng_parser_t *parser, parser_arg root, unsigned int media_id,
		struct ssrc_hash *ht, const struct ssrc_table_keys *k)
{
	char tmp[128];

	LOCK(&ht->lock);
	snprintf(tmp, sizeof(tmp), "%s-%u", k->list, media_id);
	parser_arg list = parser->dict_add_list_dup(root, tmp);
	for (__auto_type m = ht->nq.head; m; m = m->next) {
		struct ssrc_entry_call *se = m->data;
		parser_arg inner = parser->list_add_dict(list);

		JSON_SET_SIMPLE("ssrc", "%" PRIu32, se->h.ssrc);
		JSON_SET_SIMPLE(k->srtp_index, "%u", atomic_get_na(&se->stats->ext_seq));
		JSON_SET_SIMPLE(k->srtcp_index, "%u", atomic_get_na(&se->stats->rtcp_seq));
		JSON_SET_SIMPLE(k->payload_type, "%i", se->tracker.most[0]);
		// XXX add rest of info
	}
}

static parser_arg redis_encode_media_basic(struct call_media *media, const ng_parser_t *parser, parser_arg root) {
	char tmp[128];

	snprintf(tmp, sizeof(tmp), "payload_types-%u", media->unique_id);
	parser_arg inner = parser->dict_add_list_dup(root, tmp);
	redis_encode_codec_store(parser, inner, &media->codecs);

	// SSRC table dump
	redis_encode_ssrc_table(parser, root, media->unique_id, &media->ssrc_hash_in,
			&ssrc_table_keys_in);
	redis_encode_ssrc_table(parser, root, media->unique_id, &media->ssrc_hash_out,
			&ssrc_table_keys_out);

	snprintf(tmp, sizeof(tmp), "media-%u", media->unique_id);
	inner = parser->dict_add_dict_dup(root, tmp);

	JSON_SET_SIMPLE("tag","%u", media->monologue->unique_id);
	JSON_SET_SIMPLE("index","%u", media->index);
	JSON_SET_SIMPLE_STR("type", &media->type);
	if (media->format_str.s)
		JSON_SET_SIMPLE_STR("format_str", &media->format_str);
	if (media->media_id.s)
		JSON_SET_SIMPLE_STR("media_id", &media->media_id);
	if (media->label.s)
		JSON_SET_SIMPLE_STR("label", &media->label);
	JSON_SET_SIMPLE_CSTR("protocol", media->protocol ? media->protocol->name : "");
	JSON_SET_SIMPLE_CSTR("desired_family", media->desired_family ? media->desired_family->rfc_name : "");
	if (media->logical_intf)
		JSON_SET_SIMPLE_STR("logical_intf", &media->logical_intf->name);
	JSON_SET_SIMPLE("ptime","%i", media->ptime);
	JSON_SET_SIMPLE("maxptime","%i", media->maxptime);
	JSON_SET_SIMPLE("media_flags", "%" PRIu64, atomic64_get_na(&media->media_flags));

	if (media->sdp_media_bandwidth.as >= 0)
		JSON_SET_SIMPLE("bandwidth_as","%ld", media->sdp_media_bandwidth.as);
	if (media->sdp_media_bandwidth.rr >= 0)
		JSON_SET_SIMPLE("bandwidth_rr","%ld", media->sdp_media_bandwidth.rr);
	if (media->sdp_media_bandwidth.rs >= 0)
		JSON_SET_SIMPLE("bandwidth_rs","%ld", media->sdp_media_bandwidth.rs);
	if (media->sdp_media_bandwidth.ct >= 0)
		JSON_SET_SIMPLE("bandwidth_ct","%ld", media->sdp_media_bandwidth.ct);
	if (media->sdp_media_bandwidth.tias >= 0)
		JSON_SET_SIMPLE("bandwidth_tias","%ld", media->sdp_media_bandwidth.tias);

	redis_encode_sdes_params(parser, inner, "sdes_in", &media->sdes_in);
	redis_encode_sdes_params(parser, inner, "sdes_out", &media->sdes_out);
	redis_encode_dtls_fingerprint(parser, inner, &media->fingerprint);

	return inner;
}


static parser_arg redis_encode_stream_basic(struct packet_stream *ps, const ng_parser_t *parser, parser_arg root) {
	char tmp[128];

	snprintf(tmp, sizeof(tmp), "stream_sfds-%u", ps->unique_id);
	parser_arg inner = parser->dict_add_list_dup(root, tmp);
	for (__auto_type k = ps->sfds.head; k; k = k->next) {
		stream_fd *sfd = k->data;
		JSON_ADD_LIST_STRING("%u", sfd->unique_id);
	}

	snprintf(tmp, sizeof(tmp), "stream-%u", ps->unique_id);
	inner = parser->dict_add_dict_dup(root, tmp);

	JSON_SET_SIMPLE("media","%u",ps->media->unique_id);
	JSON_SET_SIMPLE("sfd","%u",ps->selected_sfd ? ps->selected_sfd->unique_id : -1);
	JSON_SET_SIMPLE("rtcp_sibling","%u",ps->rtcp_sibling ? ps->rtcp_sibling->unique_id : -1);
	JSON_SET_SIMPLE("ps_flags", "%" PRIu64, atomic64_get_na(&ps->ps_flags));
	JSON_SET_SIMPLE("component","%u",ps->component);
	JSON_SET_SIMPLE_CSTR("endpoint",endpoint_print_buf(&ps->endpoint));
	JSON_SET_SIMPLE_CSTR("advertised_endpoint",endpoint_print_buf(&ps->advertised_endpoint));
	JSON_SET_SIMPLE_CSTR("learned_endpoint",
			ps->learned_endpoint.address.family
			? endpoint_print_buf(&ps->learned_endpoint) : "");
	JSON_SET_SIMPLE("el_flags", "%u", (unsigned int) ps->el_flags);

	JSON_SET_SIMPLE("stats-packets","%" PRIu64, atomic64_get_na(&ps->stats_in->packets));
	JSON_SET_SIMPLE("stats-bytes","%" PRIu64, atomic64_get_na(&ps->stats_in->bytes));
	JSON_SET_SIMPLE("stats-errors","%" PRIu64, atomic64_get_na(&ps->stats_in->errors));

	json_update_crypto_params(parser, inner, "", &ps->crypto.params);

	return inner;
}


static str redis_encode_json_ml(ng_parser_ctx_t *ctx, call_t *c, void **to_free,
		struct call_monologue *ml)
{
	char tmp[128];
	const ng_parser_t *parser = ctx->parser;

	parser_arg root = parser->dict(ctx);

	parser_arg inner;

	redis_encode_ml_basic(ml, parser, root);

	for (unsigned int i = 0; i < ml->medias->len; i++) {
		__auto_type media = ml->medias->pdata[i];
		if (!media)
			continue;

		inner = redis_encode_media_basic(media, parser, root);

		if (media->tls_id.s)
			JSON_SET_SIMPLE_STR("tls_id", &media->tls_id);
		if (media->fp_hash_func)
			JSON_SET_SIMPLE_CSTR("preferred_hash_func",
					media->fp_hash_func->name);
		if (media->endpoint_map)
			JSON_SET_SIMPLE("endpoint_map", "%u",
					media->endpoint_map->unique_id);

		unsigned int num_cands = 0;
		for (__auto_type m = media->ice_candidates.head; m; m = m->next)
			num_cands++;
		JSON_SET_SIMPLE("num_ice_candidates", "%u", num_cands);
		JSON_SET_SIMPLE("had_ice", "%i", media->ice_agent ? 1 : 0);
		if (media->ice_agent) {
			JSON_SET_SIMPLE_STR("ice_ufrag_local", &media->ice_agent->ufrag[0]);
			JSON_SET_SIMPLE_STR("ice_ufrag_remote", &media->ice_agent->ufrag[1]);
			JSON_SET_SIMPLE_STR("ice_pwd_local", &media->ice_agent->pwd[0]);
			JSON_SET_SIMPLE_STR("ice_pwd_remote", &media->ice_agent->pwd[1]);
		}

		unsigned int ci = 0;
		for (__auto_type m = media->ice_candidates.head; m; m = m->next, ci++) {
			const struct ice_candidate *cand = m->data;
			snprintf(tmp, sizeof(tmp), "ice_candidate-%u-%u", media->unique_id, ci);
			inner = parser->dict_add_dict_dup(root, tmp);
			JSON_SET_SIMPLE_STR("foundation", &cand->foundation);
			JSON_SET_SIMPLE("component", "%lu", (unsigned long) cand->component_id);
			JSON_SET_SIMPLE_CSTR("transport",
					cand->transport ? cand->transport->name : "");
			JSON_SET_SIMPLE("priority", "%lu", (unsigned long) cand->priority);
			JSON_SET_SIMPLE("type", "%u", cand->type);
			JSON_SET_SIMPLE_STR("ufrag", &cand->ufrag);
			JSON_SET_SIMPLE_CSTR("endpoint",
					cand->endpoint.address.family
					? endpoint_print_buf(&cand->endpoint) : "");
			JSON_SET_SIMPLE_CSTR("related",
					cand->related.address.family
					? endpoint_print_buf(&cand->related) : "");
		}

		snprintf(tmp, sizeof(tmp), "offered_payload_types-%u", media->unique_id);
		inner = parser->dict_add_list_dup(root, tmp);
		redis_encode_codec_store(parser, inner, &media->offered_codecs);

		IQUEUE_FOREACH(&media->streams, ps) {
			if (!ps->media)
				continue;

			LOCK(&ps->lock);

			inner = redis_encode_stream_basic(ps, parser, root);

			JSON_SET_SIMPLE_CSTR("last_local_endpoint",
					ps->last_local_endpoint.address.family
					? endpoint_print_buf(&ps->last_local_endpoint) : "");
			JSON_SET_SIMPLE("ep_detect_signal", "%" PRId64, ps->ep_detect_signal);
			json_update_detected_endpoints(parser, inner, ps);
		}
	}

	return parser->collapse(ctx, root, to_free);
}


static str redis_encode_json(ng_parser_ctx_t *ctx, call_t *c, void **to_free)
{
	char tmp[128];
	const ng_parser_t *parser = ctx->parser;

	parser_arg root = parser->dict(ctx);

	parser_arg inner;

	inner = parser->dict_add_dict(root, "json");
	JSON_SET_SIMPLE("created","%" PRId64, c->created);
	JSON_SET_SIMPLE("destroyed","%" PRId64, c->destroyed);
	JSON_SET_SIMPLE("last_signal","%" PRId64, c->last_signal_us);
	JSON_SET_SIMPLE("tos","%u", (int) c->tos);
	JSON_SET_SIMPLE("deleted","%" PRId64, c->deleted_us);
	JSON_SET_SIMPLE("num_sfds","%u", t_queue_get_length(&c->stream_fds));
	JSON_SET_SIMPLE("num_streams","%u", t_queue_get_length(&c->streams));
	JSON_SET_SIMPLE("num_medias","%u", t_queue_get_length(&c->medias));
	JSON_SET_SIMPLE("num_tags","%u", t_queue_get_length(&c->monologues));
	JSON_SET_SIMPLE("num_maps","%u", t_queue_get_length(&c->endpoint_maps));
	JSON_SET_SIMPLE("ml_deleted","%" PRId64, c->ml_deleted_us);
	JSON_SET_SIMPLE("redis_hosted_db","%u", c->redis_hosted_db);
	JSON_SET_SIMPLE_STR("recording_metadata", &c->metadata);
	JSON_SET_SIMPLE("block_dtmf","%i", c->block_dtmf);
	JSON_SET_SIMPLE("call_flags", "%" PRIu64, atomic64_get_na(&c->call_flags));

	if (c->created_from.len)
		JSON_SET_SIMPLE_STR("created_from", &c->created_from);
	if (c->recording_meta_prefix.len)
		JSON_SET_SIMPLE_STR("recording_meta_prefix", &c->recording_meta_prefix);
	if (c->recording_file.len)
		JSON_SET_SIMPLE_STR("recording_file", &c->recording_file);
	if (c->recording_path.len)
		JSON_SET_SIMPLE_STR("recording_path", &c->recording_path);
	if (c->recording_pattern.len)
		JSON_SET_SIMPLE_STR("recording_pattern", &c->recording_pattern);
	if (c->recording_random_tag.len)
		JSON_SET_SIMPLE_STR("recording_random_tag", &c->recording_random_tag);

	for (__auto_type l = c->stream_fds.head; l; l = l->next) {
		stream_fd *sfd = l->data;

		snprintf(tmp, sizeof(tmp), "sfd-%u", sfd->unique_id);
		inner = parser->dict_add_dict_dup(root, tmp);

		JSON_SET_SIMPLE_CSTR("pref_family", sfd->local_intf->logical->preferred_family->rfc_name);
		JSON_SET_SIMPLE("localport","%u", sfd->socket.local.port);
		JSON_SET_SIMPLE("fd", "%i", sfd->socket.fd);
		JSON_SET_SIMPLE_STR("logical_intf", &sfd->local_intf->logical->name);
		JSON_SET_SIMPLE("local_intf_uid","%u", sfd->local_intf->unique_id);
		JSON_SET_SIMPLE("stream","%u", sfd->stream->unique_id);
		JSON_SET_SIMPLE("confirmed", "%i", sfd->confirmed);

		json_update_crypto_params(parser, inner, "", &sfd->crypto.params);

	} // --- for

	IQUEUE_FOREACH(&c->streams, ps) {
		if (!ps->media)
			continue;

		LOCK(&ps->lock);

		redis_encode_stream_basic(ps, parser, root);

		snprintf(tmp, sizeof(tmp), "rtp_sinks-%u", ps->unique_id);
		inner = parser->dict_add_list_dup(root, tmp);
		for (__auto_type k = ps->rtp_sinks.head; k; k = k->next) {
			struct sink_handler *sh = k->data;
			struct packet_stream *sink = sh->sink;
			JSON_ADD_LIST_STRING("%u", sink->unique_id);
		}

		snprintf(tmp, sizeof(tmp), "rtcp_sinks-%u", ps->unique_id);
		inner = parser->dict_add_list_dup(root, tmp);
		for (__auto_type k = ps->rtcp_sinks.head; k; k = k->next) {
			struct sink_handler *sh = k->data;
			struct packet_stream *sink = sh->sink;
			JSON_ADD_LIST_STRING("%u", sink->unique_id);
		}
	} // --- for streams.head

	IQUEUE_FOREACH(&c->monologues, ml) {
		redis_encode_ml_basic(ml, parser, root);

		if (ml->checkpoint) {
			snprintf(tmp, sizeof(tmp), "checkpoint-%u", ml->unique_id);
			inner = parser->dict_add_dict_dup(root, tmp);
			JSON_SET_SIMPLE("pending", "%i", ml->checkpoint->pending ? 1 : 0);
			if (ml->checkpoint->snapshot.len) {
				/* nested as a string; heap buffer rather than a VLA, as escape() can
				 * need up to 3x the input */
				char *enc = g_malloc_n(ml->checkpoint->snapshot.len + 1, 3);
				str encs = parser->escape(enc, ml->checkpoint->snapshot.s,
						ml->checkpoint->snapshot.len);
				parser->dict_add_str_dup(inner, "snapshot", &encs);
				g_free(enc);
			}
		}

		GList *k = g_hash_table_get_values(ml->associated_tags);
		snprintf(tmp, sizeof(tmp), "associated_tags-%u", ml->unique_id);
		inner = parser->dict_add_list_dup(root, tmp);
		for (GList *m = k; m; m = m->next) {
			struct call_monologue *ml2 = m->data;
			JSON_ADD_LIST_STRING("%u", ml2->unique_id);
		}
		g_list_free(k);

		snprintf(tmp, sizeof(tmp), "tag_aliases-%u", ml->unique_id);
		inner = parser->dict_add_list_dup(root, tmp);
		for (__auto_type alias = ml->tag_aliases.head; alias; alias = alias->next)
			JSON_ADD_LIST_STRING(STR_FORMAT, STR_FMT(alias->data));
	} // --- for monologues.head

	IQUEUE_FOREACH(&c->medias, media) {
		/* store media subscriptions */
		snprintf(tmp, sizeof(tmp), "media-subscriptions-%u", media->unique_id);
		inner = parser->dict_add_list_dup(root, tmp);

		IQUEUE_FOREACH(&media->media_subscriptions, ms) {
			JSON_ADD_LIST_STRING("%u/%u/%u/%u/%u",
					ms->media->unique_id,
					ms->attrs.offer_answer,
					ms->attrs.rtcp_only,
					ms->attrs.egress,
					ms->attrs.inject);
		}

		redis_encode_media_basic(media, parser, root);

		snprintf(tmp, sizeof(tmp), "streams-%u", media->unique_id);
		inner = parser->dict_add_list_dup(root, tmp);
		IQUEUE_FOREACH(&media->streams, ps)
			JSON_ADD_LIST_STRING("%u", ps->unique_id);

		snprintf(tmp, sizeof(tmp), "maps-%u", media->unique_id);
		inner = parser->dict_add_list_dup(root, tmp);
		IQUEUE_FOREACH(&media->endpoint_maps, ep)
			JSON_ADD_LIST_STRING("%u", ep->unique_id);

	} // --- for medias.head

	IQUEUE_FOREACH(&c->endpoint_maps, ep) {
		snprintf(tmp, sizeof(tmp), "map-%u", ep->unique_id);
		inner = parser->dict_add_dict_dup(root, tmp);

		{
			JSON_SET_SIMPLE("wildcard","%i", ep->wildcard);
			JSON_SET_SIMPLE("num_ports","%u", ep->num_ports);
			JSON_SET_SIMPLE_CSTR("intf_preferred_family", ep->logical_intf->preferred_family->rfc_name);
			JSON_SET_SIMPLE_STR("logical_intf", &ep->logical_intf->name);
			JSON_SET_SIMPLE_CSTR("endpoint", endpoint_print_buf(&ep->endpoint));

		}

		snprintf(tmp, sizeof(tmp), "map_sfds-%u", ep->unique_id);
		inner = parser->dict_add_list_dup(root, tmp);
		for (__auto_type m = ep->intf_sfds.head; m; m = m->next) {
			struct sfd_intf_list *il = m->data;
			JSON_ADD_LIST_STRING("loc-%u", il->local_intf->unique_id);
			for (__auto_type n = il->list.head; n; n = n->next) {
				stream_fd *sfd = n->data;
				JSON_ADD_LIST_STRING("%u", sfd->unique_id);
			}
		}
	}

	return parser->collapse(ctx, root, to_free);
}


str redis_snapshot_encode(call_t *c, struct call_monologue *ml) {
	ng_parser_ctx_t ctx;
	arena_t bbuf;
	// never leaves the daemon, so the format is ours to pick
	ng_parser_native.init(&ctx, &bbuf);

	void *to_free = NULL;
	str encoded = redis_encode_json_ml(&ctx, c, &to_free, ml);
	str out = STR_NULL;
	if (encoded.len)
		out = str_dup_str(&encoded);

	g_free(to_free);
	arena_free(ctx.buffer);
	return out;
}

void redis_snapshot_free(str *snap) {
	str_free_dup(snap);
}

static stream_fd *snapshot_find_sfd(call_t *c, unsigned int id) {
	for (__auto_type l = c->stream_fds.head; l; l = l->next) {
		stream_fd *sfd = l->data;
		if (sfd->unique_id == id)
			return sfd;
	}
	return NULL;
}

static struct endpoint_map *snapshot_find_map(call_t *c, unsigned int id) {
	IQUEUE_FOREACH(&c->endpoint_maps, map) {
		if (map->unique_id == id)
			return map;
	}
	return NULL;
}

struct snapshot_sfd_iter {
	call_t *call;
	stream_fd_q *out;
};

static const char *snapshot_sfd_iter(str *val, unsigned int idx, helper_arg arg) {
	struct snapshot_sfd_iter *args = arg.generic;
	str *sid = redis_parser->unescape(val->s, val->len);
	int id = str_to_i(sid, -1);
	g_free(sid);
	if (id < 0)
		return NULL;
	stream_fd *sfd = snapshot_find_sfd(args->call, (unsigned int) id);
	if (!sfd)
		return NULL;
	stream_fd_inc(sfd);
	t_queue_push_tail(args->out, sfd);
	return NULL;
}

static void snapshot_apply_stream(call_t *c, struct packet_stream *ps,
		const struct redis_hash *rh, parser_arg root)
{
	int64_t iv;
	str s;

	dtls_shutdown(ps);

	int64_t sfd_id = -1;
	redis_hash_get_int64_t(&sfd_id, rh, "sfd");
	/* a socket that no longer exists, or was never bound here after a takeover:
	 * keep the live binding, as restoring an unbound one would silence the call */
	stream_fd *want_sfd = sfd_id >= 0 ? snapshot_find_sfd(c, (unsigned int) sfd_id) : NULL;
	bool live_is_usable = ps->selected_sfd && ps->selected_sfd->socket.local.port;
	bool want_is_usable = want_sfd && want_sfd->socket.local.port;

	if (want_is_usable && want_sfd != ps->selected_sfd) {
		char lkey[64];
		snprintf(lkey, sizeof(lkey), "stream_sfds-%u", ps->unique_id);
		parser_arg list = redis_parser->dict_get_expect(root, lkey, BENCODE_LIST);
		stream_fd_q restored = TYPED_GQUEUE_INIT;
		if (list.gen) {
			struct snapshot_sfd_iter args = { .call = c, .out = &restored };
			redis_parser->list_iter(redis_parser, list, snapshot_sfd_iter, NULL, &args);
		}
		if (!restored.length) {
			stream_fd_inc(want_sfd);
			t_queue_push_tail(&restored, want_sfd);
		}
		t_queue_clear_full(&ps->sfds, stream_fd_dec);
		ps->sfds = restored;
		ps->selected_sfd = want_sfd;
	}
	else if (!live_is_usable && want_sfd) {
		ps->selected_sfd = want_sfd;
	}

	// propagated rather than ignored, so a malformed snapshot isn't applied piecemeal
	if (redis_decode_stream_fields(ps, rh))
		return;
	if (!redis_hash_get_str(&s, rh, "last_local_endpoint") && s.len)
		redis_hash_get_endpoint(&ps->last_local_endpoint, rh, "last_local_endpoint");

	for (unsigned int i = 0; i < G_N_ELEMENTS(ps->detected_endpoints); i++) {
		/* an absent endpoint is an empty string, which would parse as 0.0.0.0:0 */
		if (!redis_hash_get_str_f(&s, rh, "detected_endpoint-%u", i) && s.len)
			redis_hash_get_endpoint_f(&ps->detected_endpoints[i], rh,
					"detected_endpoint-%u", i);
		else
			ZERO(ps->detected_endpoints[i]);
	}

	if (!redis_hash_get_int64_t(&iv, rh, "ep_detect_signal"))
		ps->ep_detect_signal = iv;

	/* only recorded when a suite is in use, so an absent one means the rejected
	 * offer's context has to go, or a plain-RTP media keeps SRTP configured */
	if (redis_hash_get_str(&s, rh, "-crypto_suite"))
		crypto_reset(&ps->crypto);
}

static void snapshot_apply_media_crypto(struct call_media *m, const struct redis_hash *rh) {
	str s;

	/* cleared first: the fingerprint decoder reports absence as success, and SDES appends */
	crypto_params_sdes_queue_clear(&m->sdes_in);
	crypto_params_sdes_queue_clear(&m->sdes_out);
	redis_decode_sdes_params(&m->sdes_in, rh, "sdes_in");
	redis_decode_sdes_params(&m->sdes_out, rh, "sdes_out");

	if (!redis_hash_get_str(&s, rh, "hash_func"))
		redis_decode_dtls_fingerprint(&m->fingerprint, rh);
	else
		ZERO(m->fingerprint);
}

static void snapshot_apply_media_codecs(struct call_media *m, parser_arg root) {
	static const struct {
		const char *key;
		size_t offset;
	} stores[] = {
		{ "payload_types-%u",         G_STRUCT_OFFSET(struct call_media, codecs) },
		{ "offered_payload_types-%u", G_STRUCT_OFFSET(struct call_media, offered_codecs) },
	};

	for (unsigned int i = 0; i < G_N_ELEMENTS(stores); i++) {
		char key[64];
		snprintf(key, sizeof(key), stores[i].key, m->unique_id);
		parser_arg list = redis_parser->dict_get_expect(root, key, BENCODE_LIST);
		if (!list.gen)
			continue;
		struct codec_store *cs = &G_STRUCT_MEMBER(struct codec_store, m, stores[i].offset);
		codec_store_cleanup(cs);
		codec_store_init(cs, m);
		redis_decode_codec_store(redis_parser, list, cs);
	}

	codec_handlers_free(m);
}

static void snapshot_apply_media_ice(struct call_media *m, const struct redis_hash *rh,
		parser_arg root)
{
	str s;
	int64_t iv;

	/* not rewound: applying the offer already reset the agent, so restoring the
	 * accepted credentials lets connectivity checks rebuild the state */
	int64_t had_ice = 0;
	redis_hash_get_int64_t(&had_ice, rh, "had_ice");
	if (!had_ice) {
		ice_candidates_free(&m->ice_candidates);
		ice_shutdown(&m->ice_agent);
		return;
	}

	/* The agent keeps these, so they must outlive the hash they are read from. */
	str ufrag[2] = {STR_NULL, STR_NULL}, pwd[2] = {STR_NULL, STR_NULL};
	static const char *const ice_keys[4] = {
		"ice_ufrag_local", "ice_ufrag_remote", "ice_pwd_local", "ice_pwd_remote",
	};
	str *ice_vals[4] = { &ufrag[0], &ufrag[1], &pwd[0], &pwd[1] };
	for (unsigned int i = 0; i < G_N_ELEMENTS(ice_keys); i++) {
		str raw;
		if (!redis_hash_get_str(&raw, rh, ice_keys[i]))
			*ice_vals[i] = call_str_cpy(&raw);
	}

	candidate_q cands = TYPED_GQUEUE_INIT;
	int64_t num_cands = 0;
	redis_hash_get_int64_t(&num_cands, rh, "num_ice_candidates");
	for (int64_t i = 0; i < num_cands; i++) {
		char ckey[64];
		snprintf(ckey, sizeof(ckey), "ice_candidate-%u-%lld", m->unique_id, (long long) i);
		struct redis_hash ch;
		if (json_get_hash(&ch, ckey, -1, root))
			continue;
		struct ice_candidate *cand = g_new0(__typeof(*cand), 1);
		if (!redis_hash_get_str(&s, &ch, "foundation"))
			cand->foundation = call_str_cpy(&s);
		if (!redis_hash_get_str(&s, &ch, "ufrag"))
			cand->ufrag = call_str_cpy(&s);
		if (!redis_hash_get_str(&s, &ch, "transport"))
			cand->transport = get_socket_type(&s);
		if (!redis_hash_get_int64_t(&iv, &ch, "component"))
			cand->component_id = iv;
		if (!redis_hash_get_int64_t(&iv, &ch, "priority"))
			cand->priority = iv;
		if (!redis_hash_get_int64_t(&iv, &ch, "type"))
			cand->type = iv;
		/* an absent endpoint is an empty string; parsing it would yield 0.0.0.0:0 */
		if (!redis_hash_get_str(&s, &ch, "endpoint") && s.len)
			redis_hash_get_endpoint(&cand->endpoint, &ch, "endpoint");
		if (!redis_hash_get_str(&s, &ch, "related") && s.len)
			redis_hash_get_endpoint(&cand->related, &ch, "related");
		t_queue_push_tail(&cands, cand);
		redis_hash_destroy(&ch);
	}

	/* the media keeps its own list too: it's what the record and any regenerated
	 * SDP are built from, so restoring only the agent loses them */
	ice_candidates_free(&m->ice_candidates);
	for (__auto_type l = cands.head; l; l = l->next) {
		struct ice_candidate *copy = g_new0(__typeof(*copy), 1);
		*copy = *(struct ice_candidate *) l->data;
		t_queue_push_tail(&m->ice_candidates, copy);
	}
	ice_agent_init(&m->ice_agent, m);
	ice_rollback(m->ice_agent, ufrag, pwd, &cands);
	ice_candidates_free(&cands);
}

static void snapshot_apply_media(call_t *c, struct call_media *m,
		const struct redis_hash *rh, parser_arg root)
{
	int64_t iv;
	str s;

	if (redis_decode_media_fields(m, rh))
		return;

	// assigned unconditionally: these are written only when set, so an absent key
	// means the rejected offer put it there and it has to go
	memory_arena_str_cpy_free(&m->protocol_str, !redis_hash_get_str(&s, rh, "protocol") ? &s : NULL);
	memory_arena_str_cpy_free(&m->tls_id, !redis_hash_get_str(&s, rh, "tls_id") ? &s : NULL);
	m->fp_hash_func = !redis_hash_get_str(&s, rh, "preferred_hash_func")
			? dtls_find_hash_func(&s) : NULL;
	m->endpoint_map = !redis_hash_get_int64_t(&iv, rh, "endpoint_map")
			? snapshot_find_map(c, (unsigned int) iv) : NULL;
	m->sdp_media_bandwidth.ct = !redis_hash_get_int64_t(&iv, rh, "bandwidth_ct") ? iv : -1;
	m->sdp_media_bandwidth.tias = !redis_hash_get_int64_t(&iv, rh, "bandwidth_tias") ? iv : -1;

	// a media always has one, so fall back to the default rather than to nothing
	if (redis_hash_get_str(&s, rh, "logical_intf")
			|| !(m->logical_intf = get_logical_interface(&s, m->desired_family, 0)))
		m->logical_intf = get_logical_interface(NULL, m->desired_family, 0);

	if (!redis_hash_get_int64_t(&iv, rh, "media_flags"))
		atomic64_set_na(&m->media_flags, (uint64_t) iv);

	snapshot_apply_media_crypto(m, rh);

	snapshot_apply_media_codecs(m, root);

	snapshot_apply_media_ice(m, rh, root);
}

static void snapshot_apply_monologue(struct call_monologue *ml, const struct redis_hash *rh) {
	int64_t iv;
	str s;

	redis_decode_monologue_sdp(ml, rh);

	if (!redis_hash_get_str(&s, rh, "desired_family"))
		ml->desired_family = get_socket_family_rfc(&s);
	if (!redis_hash_get_str(&s, rh, "logical_intf")
			&& !(ml->logical_intf = get_logical_interface(&s, ml->desired_family, 0)))
		ml->logical_intf = get_logical_interface(NULL, ml->desired_family, 0);
	if (!redis_hash_get_int64_t(&iv, rh, "ml_flags"))
		atomic64_set_na(&ml->ml_flags, (uint64_t) iv);
	if (ml->last_out_sdp)
		g_string_free(ml->last_out_sdp, TRUE);
	ml->last_out_sdp = !redis_hash_get_str(&s, rh, "last_out_sdp")
		? g_string_new_len(s.s, s.len) : NULL;
}

static const char *snapshot_count_iter(str *val, unsigned int idx, helper_arg arg) {
	unsigned int *n = arg.generic;
	(*n)++;
	return NULL;
}

static unsigned int snapshot_medias_len(struct call_monologue *ml, parser_arg root) {
	char key[64];
	snprintf(key, sizeof(key), "medias-%u", ml->unique_id);
	parser_arg list = redis_parser->dict_get_expect(root, key, BENCODE_LIST);
	if (!list.gen)
		return ml->medias->len;
	unsigned int n = 0;
	redis_parser->list_iter(redis_parser, list, snapshot_count_iter, NULL, &n);
	return n;
}

static void snapshot_apply_medias(call_t *c, struct call_monologue *ml, parser_arg root) {
	for (unsigned int j = 0; j < ml->medias->len; j++) {
		struct call_media *m = ml->medias->pdata[j];
		struct redis_hash rh;
		if (!m || json_get_hash(&rh, "media", m->unique_id, root))
			continue;
		snapshot_apply_media(c, m, &rh, root);
		redis_hash_destroy(&rh);
	}
}

static void snapshot_apply_monologues(struct call_monologue *ml, parser_arg root) {
	struct redis_hash rh;
	if (!json_get_hash(&rh, "tag", ml->unique_id, root)) {
		snapshot_apply_monologue(ml, &rh);
		redis_hash_destroy(&rh);
	}
	unsigned int keep = snapshot_medias_len(ml, root);
	for (unsigned int j = keep; j < ml->medias->len; j++)
		call_media_stop(ml->medias->pdata[j]);
	if (keep < ml->medias->len)
		t_ptr_array_set_size(ml->medias, keep);
}

static void snapshot_apply_streams(call_t *c, struct call_monologue *ml, parser_arg root) {
	for (unsigned int j = 0; j < ml->medias->len; j++) {
		struct call_media *m = ml->medias->pdata[j];
		if (!m)
			continue;
		IQUEUE_FOREACH(&m->streams, ps) {
			struct redis_hash rh;
			if (json_get_hash(&rh, "stream", ps->unique_id, root))
				continue;
			snapshot_apply_stream(c, ps, &rh, root);
			redis_hash_destroy(&rh);
			__init_stream(ps);
		}
	}
}

bool redis_snapshot_apply(call_t *c, struct call_monologue *a, struct call_monologue *b) {
	struct call_monologue *mls[2] = { a, b };
	struct redis_parsed_record parsed[2] = {0};
	parser_arg root[2] = {0};
	bool live[2] = { false, false };
	bool ok = false;

	for (unsigned int i = 0; i < G_N_ELEMENTS(mls); i++) {
		struct call_monologue *ml = mls[i];
		if (!ml || !ml->checkpoint || !ml->checkpoint->pending)
			continue;
		if (!ml->checkpoint->snapshot.len)
			continue;
		if (redis_parse_record(&ml->checkpoint->snapshot, &root[i], &parsed[i]))
			goto out;
		live[i] = true;
	}

	if (!live[0] && !live[1])
		goto out;

	// order matters: monologues need the medias, subscriptions need the
	// monologues, and initialising the streams needs both
	for (unsigned int i = 0; i < G_N_ELEMENTS(mls); i++) {
		if (!live[i])
			continue;
		redis_parser = parsed[i].parser;
		snapshot_apply_medias(c, mls[i], root[i]);
	}
	for (unsigned int i = 0; i < G_N_ELEMENTS(mls); i++) {
		if (!live[i])
			continue;
		redis_parser = parsed[i].parser;
		snapshot_apply_monologues(mls[i], root[i]);
	}

	update_init_monologue_subscribers(a, OP_OFFER);
	update_init_monologue_subscribers(b, OP_ANSWER);

	for (unsigned int i = 0; i < G_N_ELEMENTS(mls); i++) {
		if (!live[i])
			continue;
		redis_parser = parsed[i].parser;
		snapshot_apply_streams(c, mls[i], root[i]);
	}

	for (unsigned int i = 0; i < G_N_ELEMENTS(mls); i++) {
		if (!live[i])
			continue;
		redis_snapshot_free(&mls[i]->checkpoint->snapshot);
		mls[i]->checkpoint->pending = false;
	}
	ok = true;

out:
	for (unsigned int i = 0; i < G_N_ELEMENTS(mls); i++)
		redis_parsed_record_free(&parsed[i]);
	return ok;
}


/* still in the call table, so not destroyed: its deletion has not started */
static bool redis_call_live(call_t *c) {
	rwlock_lock_r(&rtpe_callhash_lock);
	bool live = t_hash_table_lookup(rtpe_callhash, &c->callid) == c;
	rwlock_unlock_r(&rtpe_callhash_lock);
	return live;
}

/* called with r->lock held: a call created with this ID, other than c, is in
 * the call table, so the key is its own. If it was never written, it takes
 * the key's DB, so that its own deletion deletes the key. */
static bool redis_key_taken(const str *callid, call_t *c, int db) {
	rwlock_lock_r(&rtpe_callhash_lock);
	call_t *o = t_hash_table_lookup(rtpe_callhash, callid);
	bool taken = o && o != c && !str_cmp_str(&o->callid, callid);
	if (taken && o->redis_hosted_db < 0)
		o->redis_hosted_db = db;
	rwlock_unlock_r(&rtpe_callhash_lock);
	return taken;
}

/* called with r->lock held: 1 if written, 0 if there was nothing to write,
 * -1 if the call is to be written again (it is then marked for
 * --redis-repair-writes) */
static int redis_write_call(call_t *c, struct redis *r) {
	unsigned int redis_expires_s;
	unsigned int released = r->released;

	// coverity[sleep : FALSE]
	if (redis_check_conn(r) == REDIS_STATE_DISCONNECTED) {
		// not if destroyed meanwhile: its deletion has dealt with its key
		if (r->released == released || redis_call_live(c))
			redis_repair_mark(c);
		return -1;
	}
	// not destroyed while redis_check_conn() let go of the lock (a reconnect)
	if (r->released != released && !redis_call_live(c))
		return 0;

	atomic64_set_na(&c->last_redis_update_us, rtpe_now);

	rwlock_lock_r(&c->master_lock);

	if (IS_FOREIGN_CALL(c)) {
		rwlock_unlock_r(&c->master_lock);
		return 0;
	}

	redis_expires_s = rtpe_config.redis_expires_secs;

	c->redis_hosted_db = r->db;
	if (redis_select_db(r, c->redis_hosted_db)) {
		rlog(LOG_ERR, " >>>>>>>>>>>>>>>>> Redis error.");
		goto err;
	}

	ng_parser_ctx_t ctx;
	arena_t bbuf;
	redis_format_parsers[rtpe_config.redis_format]->init(&ctx, &bbuf);

	void *to_free = NULL;
	str result = redis_encode_json(&ctx, c, &to_free);
	int consume_ret = 0;
	// nothing to write if the encoding failed: the connection is fine
	if (result.len) {
		redis_pipe(r, "SET " PB " " PB " EX %i", PBSTR(&c->callid), PBSTR(&result), redis_expires_s);
		consume_ret = redis_consume(r);
	}

	g_free(to_free);
	arena_free(ctx.buffer);

	if (consume_ret < 0)
		goto err;
	if (consume_ret > 0)
		redis_repair_mark(c);
	else if (result.len)
		redis_repair_done(c);

	rwlock_unlock_r(&c->master_lock);

	if (consume_ret)
		return -1;
	return result.len ? 1 : 0;
err:
	redis_repair_mark(c);
	if (r->ctx && r->ctx->err)
		rlog(LOG_ERR, "Redis error: %s", r->ctx->errstr);
	redisFree(r->ctx);
	r->ctx = NULL;

	rwlock_unlock_r(&c->master_lock);
	return -1;
}

str redis_call_serialize(call_t *c, arena_t *buf, void **to_free) {
	ng_parser_ctx_t ctx;
	redis_format_parsers[rtpe_config.redis_format]->init(&ctx, buf);
	return redis_encode_json(&ctx, c, to_free);
}

void redis_update_onekey(call_t *c, struct redis *r) {
	if (cluster_update_hook) {
		// as below: not a call that has been destroyed meanwhile
		if (redis_call_live(c))
			cluster_update_hook(c);
		return;
	}
	if (!r)
		return;
	if (IS_FOREIGN_CALL(c))
		return;

	redis_lock_waiters_add(r, 1);	// the repair pass lets this go first
	LOCK(&r->lock);
	redis_lock_waiters_add(r, -1);
	// not a call destroyed while this waited (a timer can hold one)
	if (!redis_call_live(c))
		return;
	redis_write_call(c, r);
}

/* must be called lock-free */
static void redis_do_delete(call_t *c, struct redis *r) {
	int delete_async = rtpe_config.redis_delete_async;
	rlog(LOG_DEBUG, "Redis delete_async=%d", delete_async);

	if (!r)
		return;

	if (delete_async) {
		redis_repair_done(c);	// the DEL is queued
		if (c->redis_hosted_db < 0)
			return;
		LOCK(&r->async_lock);
		rwlock_lock_r(&c->master_lock);
		redis_delete_async_call_json(c, r);
		rwlock_unlock_r(&c->master_lock);
		return;
	}

	redis_lock_waiters_add(r, 1);	// the repair pass lets this go first
	LOCK(&r->lock);
	redis_lock_waiters_add(r, -1);
	// never written: nothing to delete. Decided under the lock, so that a
	// write of the call already under way comes first and is deleted.
	if (c->redis_hosted_db < 0) {
		redis_repair_done(c);	// a skipped write: no DEL either
		return;
	}
	if (IS_OWN_CALL(c))
		redis_resync_note_del(&c->callid, c->redis_hosted_db);
	// a reconnect made by another thread is waited for until it ends, as
	// when it held the lock: skipped, the DEL would leave the key behind
	while (r->reconnecting)
		cond_wait(&r->reconnect_cond, &r->lock);
	// coverity[sleep : FALSE]
	if (redis_check_conn(r) == REDIS_STATE_DISCONNECTED) {
		if (IS_OWN_CALL(c))
			redis_repair_mark_del(&c->callid, c->redis_hosted_db, c);
		return;
	}
	// a new call with the same ID owns the key now
	if (redis_key_taken(&c->callid, c, c->redis_hosted_db)) {
		redis_repair_done(c);
		return;
	}
	rwlock_lock_r(&c->master_lock);

	if (redis_select_db(r, c->redis_hosted_db))
		goto err;

	int del_ret = redis_delete_call_json(c, r);
	if (del_ret < 0)
		goto err;
	if (IS_OWN_CALL(c)) {
		if (del_ret > 0)
			redis_repair_mark_del(&c->callid, c->redis_hosted_db, c);
		else
			redis_repair_done(c);
	}

	rwlock_unlock_r(&c->master_lock);
	return;

err:
	if (IS_OWN_CALL(c))
		redis_repair_mark_del(&c->callid, c->redis_hosted_db, c);
	if (r->ctx && r->ctx->err)
		rlog(LOG_ERR, "Redis error: %s", r->ctx->errstr);
	redisFree(r->ctx);
	r->ctx = NULL;

	rwlock_unlock_r(&c->master_lock);
}

/* must be called lock-free */
void redis_delete(call_t *c, struct redis *r) {
	if (cluster_delete_hook) {
		// as in redis_do_delete(): a new call with the same ID owns the key now
		if (!IS_FOREIGN_CALL(c) && c->redis_hosted_db >= 0
				&& !redis_key_taken(&c->callid, c, c->redis_hosted_db))
			cluster_delete_hook(c);
		return;
	}
	if (IS_FOREIGN_CALL(c)) {
		redis_repair_done(c);	// marked while it was own
		return;
	}

	redis_do_delete(c, r);
}





void redis_wipe(struct redis *r) {
	if (!r)
		return;

	LOCK(&r->lock);
	// coverity[sleep : FALSE]
	if (redis_check_conn(r) == REDIS_STATE_DISCONNECTED)
		return;
	redisCommandNR(r->ctx, "DEL calls");
}



/* --redis-repair-writes: own calls whose last write (SET or DEL) was not
 * stored, by call ID. A call still in the call table is held; a key whose
 * call is gone is kept by ID only (a deleted call keeps its memory until its
 * last reference is dropped).
 *
 * Lock order: r->lock, then c->master_lock or rtpe_callhash_lock, then
 * redis_repair_lock, under which no other lock is taken. redis_resync_lock
 * is taken alone or under r->lock, with nothing under it. The resync's walk
 * over the calls takes, for one call at a time, the call iterator's lock,
 * then rtpe_callhash_lock, then redis_repair_lock, never r->lock. */
struct redis_repair_entry {
	str		*id;	/* the key: &call->callid, or a copy */
	call_t		*call;	/* held, or NULL once the call is gone */
	int		db;	/* DB of a gone call's key */
};

static void redis_repair_entry_free(struct redis_repair_entry *e) {
	if (e->call) {
		// The last reference frees the call, which leaves this thread
		// without a memory arena (as a merge does): keep the caller's. It
		// is never the freed call's: whoever set it holds that call.
		__auto_type arena = memory_arena;
		obj_put(e->call);
		memory_arena = arena;
	}
	else
		str_free(e->id);
	g_free(e);
}

TYPED_GHASHTABLE(redis_repair_ht, str, struct redis_repair_entry, str_hash, str_equal, NULL,
		redis_repair_entry_free)

static mutex_t redis_repair_lock = MUTEX_STATIC_INIT;
static cond_t redis_repair_cond = COND_STATIC_INIT;
static redis_repair_ht redis_repair_pending;
static unsigned int redis_repair_overflow;

static bool redis_repair_enabled(void) {
	return rtpe_config.redis_repair_writes || rtpe_config.redis_resync_on_master_change;
}

/* called with redis_repair_lock held: the entry for a new key, unless the
 * table is full */
static bool redis_repair_room(void) {
	if (t_hash_table_size(redis_repair_pending) < 100000)
		return true;
	redis_repair_overflow++;
	return false;
}

/* a call in the call table, whose SET is to be repaired. It supersedes an
 * older DEL of its ID: if it was never written, it takes that key over, as
 * in redis_key_taken() (with r->lock held: the resync marks only calls
 * written before). */
static void redis_repair_mark(call_t *c) {
	if (!redis_repair_enabled())
		return;
	struct redis_repair_entry *old = NULL;
	{
		LOCK(&redis_repair_lock);
		struct redis_repair_entry *e = t_hash_table_lookup(redis_repair_pending, &c->callid);
		if (e && e->call == c)
			return;
		if (e)
			t_hash_table_steal_extended(redis_repair_pending, &c->callid, NULL, &old);
		else if (!redis_repair_room())
			return;
		if (old && !old->call && c->redis_hosted_db < 0)
			c->redis_hosted_db = old->db;
		e = g_new(__typeof(*e), 1);
		*e = (__typeof(*e)) { .id = &c->callid, .call = obj_get(c), .db = -1 };
		t_hash_table_insert(redis_repair_pending, e->id, e);
		cond_signal(&redis_repair_cond);
	}
	// outside the lock: the last reference to a call gone without a deletion
	if (old)
		redis_repair_entry_free(old);
}

/* called with r->lock held: the DEL of a key whose call is gone (deleted is
 * that call, or NULL), unless a call that has the ID now has a SET to
 * repair, which supersedes it; that call takes the key over if it was never
 * written */
static void redis_repair_mark_del(const str *callid, int db, call_t *deleted) {
	if (!redis_repair_enabled() || db < 0)
		return;
	LOCK(&redis_repair_lock);
	struct redis_repair_entry *e = t_hash_table_lookup(redis_repair_pending, callid);
	if (e && e->call && e->call != deleted) {
		if (e->call->redis_hosted_db < 0)
			e->call->redis_hosted_db = db;
		return;
	}
	if (e && !e->call) {
		e->db = db;
		cond_signal(&redis_repair_cond);
		return;
	}
	if (e)
		t_hash_table_remove(redis_repair_pending, e->id);
	else if (!redis_repair_room())
		return;
	e = g_new(__typeof(*e), 1);
	*e = (__typeof(*e)) { .id = str_dup(callid), .call = NULL, .db = db };
	t_hash_table_insert(redis_repair_pending, e->id, e);
	cond_signal(&redis_repair_cond);
}

/* counts the signalling threads waiting for r->lock (see redis_repair_give_way()) */
static void redis_lock_waiters_add(struct redis *r, int n) {
	if (!redis_repair_enabled())
		return;
	atomic64_add(&r->lock_waiters, n);
	if (n < 0)
		cond_signal(&r->lock_waiters_cond);
}

/* the call's write was stored, or it has none to make: nothing to repair for
 * its ID, unless another call that has it now has a SET to repair */
static void redis_repair_done(call_t *c) {
	if (!redis_repair_enabled())
		return;
	LOCK(&redis_repair_lock);
	struct redis_repair_entry *e = t_hash_table_lookup(redis_repair_pending, &c->callid);
	if (e && (!e->call || e->call == c))
		t_hash_table_remove(redis_repair_pending, &c->callid);
}

/* called with r->lock held: waiting signalling writes go first, for 100 ms at most */
static void redis_repair_give_way(struct redis *r) {
	int64_t until = now_us() + 100000;
	while (atomic64_get(&r->lock_waiters) && now_us() < until)
		cond_timedwait(&r->lock_waiters_cond, &r->lock, until);
}

/* unless a new call has the ID, which is in the call table before its first
 * write */
static int redis_repair_del(struct redis *r, const str *callid, int db) {
	LOCK(&r->lock);
	redis_repair_give_way(r);
	if (redis_key_taken(callid, NULL, db))
		return 0;
	unsigned int released = r->released;
	// coverity[sleep : FALSE]
	if (redis_check_conn(r) == REDIS_STATE_DISCONNECTED)
		goto fail;
	// or since, while redis_check_conn() let go of the lock
	if (r->released != released && redis_key_taken(callid, NULL, db))
		return 0;
	if (redis_select_db(r, db))
		goto drop;
	redis_pipe(r, "DEL " PB, PBSTR(callid));
	int ret = redis_consume(r);
	if (ret < 0)
		goto drop;
	if (ret > 0)
		goto fail;
	return 1;

drop:
	if (r->ctx && r->ctx->err)
		rlog(LOG_ERR, "Redis error: %s", r->ctx->errstr);
	redisFree(r->ctx);
	r->ctx = NULL;
fail:
	redis_repair_mark_del(callid, db, NULL);
	return -1;
}

/* 1 if written, 0 if there was nothing to write, -1 if to be tried again */
static int redis_repair_one(struct redis *r, struct redis_repair_entry *e) {
	if (e->call) {
		LOCK(&r->lock);
		redis_repair_give_way(r);
		// deleted since it was marked: its deletion took care of its key
		if (!redis_call_live(e->call) || !IS_OWN_CALL(e->call))
			return 0;
		return redis_write_call(e->call, r);
	}
	return redis_repair_del(r, e->id, e->db);
}

/* --redis-resync-on-master-change: own calls and recent own DELs are queued
 * for the repair pass when the master's replication ID changes */
struct redis_resync_del {
	char		*callid;
	int		db;
	int64_t		when;
};

static mutex_t redis_resync_lock = MUTEX_STATIC_INIT;
static GQueue redis_resync_dels = G_QUEUE_INIT;
static unsigned int redis_resync_del_dropped;
static bool redis_resync_requested;	/* under redis_repair_lock */
static int64_t redis_resync_started_us;

static void redis_resync_del_free(struct redis_resync_del *d) {
	g_free(d->callid);
	g_free(d);
}

static void redis_resync_note_del(const str *callid, int db) {
	if (!rtpe_config.redis_resync_on_master_change || db < 0)
		return;
	int64_t now = now_us();
	struct redis_resync_del *d = g_new(__typeof(*d), 1);
	*d = (__typeof(*d)) { .callid = g_strndup(callid->s, callid->len), .db = db, .when = now };
	LOCK(&redis_resync_lock);
	g_queue_push_tail(&redis_resync_dels, d);
	// the last --redis-resync-delete-window, at most --redis-resync-delete-max:
	// count what is dropped
	int64_t since = now - rtpe_config.redis_resync_delete_window * 1000LL;
	while ((d = g_queue_peek_head(&redis_resync_dels))) {
		if (d->when >= since && redis_resync_dels.length <= rtpe_config.redis_resync_delete_max)
			break;
		if (d->when >= since)
			redis_resync_del_dropped++;
		redis_resync_del_free(g_queue_pop_head(&redis_resync_dels));
	}
}

/* from redis_connect() with the INFO reply, by the thread that connects r */
static void redis_resync_note_replid(struct redis *r, const char *info) {
	char id[sizeof(r->master_replid)] = "";
	const char *p = info ? strstr(info, "master_replid:") : NULL;
	if (p) {
		p += strlen("master_replid:");
		g_strlcpy(id, p, MIN(sizeof(id), strcspn(p, "\r\n") + 1));
	}
	if (!id[0])
		return;
	if (r->master_replid[0] && strcmp(id, r->master_replid)
			&& rtpe_config.redis_resync_on_master_change
			&& r->role == MASTER_REDIS_ROLE && r == rtpe_redis_write)
	{
		rlog(LOG_NOTICE, "Redis %s has a new replication ID (%s, was %s): a new master; "
				"writing own calls and recent deletions again",
				endpoint_print_buf(&r->endpoint), id, r->master_replid);
		LOCK(&redis_repair_lock);
		redis_resync_requested = true;
		cond_signal(&redis_repair_cond);
	}
	g_strlcpy(r->master_replid, id, sizeof(r->master_replid));
}

static void redis_resync_queue(struct redis *r) {
	unsigned int dels = 0, calls = 0, dropped;
	int64_t now = now_us();
	int64_t since = now - rtpe_config.redis_resync_delete_window * 1000LL;
	GQueue recent = G_QUEUE_INIT;
	struct redis_resync_del *d;

	// copied, so that r->lock is taken for one DEL at a time, and not
	// together with redis_resync_lock
	{
		LOCK(&redis_resync_lock);
		for (GList *l = redis_resync_dels.head; l; l = l->next) {
			d = l->data;
			if (d->when < since)
				continue;
			struct redis_resync_del *copy = g_new(__typeof(*copy), 1);
			*copy = (__typeof(*copy)) { .callid = g_strdup(d->callid), .db = d->db };
			g_queue_push_tail(&recent, copy);
		}
		dropped = redis_resync_del_dropped;
		redis_resync_del_dropped = 0;
	}
	while ((d = g_queue_pop_head(&recent))) {
		{
			LOCK(&r->lock);	// for the hand-over in redis_repair_mark_del()
			str id = STR(d->callid);
			redis_repair_mark_del(&id, d->db, NULL);
		}
		redis_resync_del_free(d);
		dels++;
	}

	// own calls stored at least once (not those with no-redis-update), one
	// call at a time. A call created meanwhile is written to the new master
	// anyway. One deleted meanwhile is skipped once out of the call table:
	// its deletion has dealt with its key, and the table lock orders the
	// mark before a deletion that has not removed it yet.
	ITERATE_CALL_LIST_START(CALL_ITERATOR_MAIN, c);
		if (IS_OWN_CALL(c) && c->redis_hosted_db >= 0) {
			RWLOCK_R(&rtpe_callhash_lock);
			if (t_hash_table_lookup(rtpe_callhash, &c->callid) == c) {
				redis_repair_mark(c);
				calls++;
			}
		}
	ITERATE_CALL_LIST_NEXT_END(c);

	rlog(LOG_NOTICE, "Redis: resync after a master change: %u own calls and %u deletions queued%s",
			calls, dels, dropped ? " (some older deletions were dropped: too many)" : "");
	RTPE_STATS_INC(redis_resyncs);
	RTPE_STATS_ADD(redis_resync_calls, calls);
	RTPE_STATS_ADD(redis_resync_deletes, dels);
	redis_resync_started_us = now;
}

static void redis_repair_loop(void *d) {
	struct thread_waker waker = { .lock = &redis_repair_lock, .cond = &redis_repair_cond };
	int64_t next_us = 0, report_us = 0;
	unsigned int repaired = 0;

	thread_waker_add(&waker);

	while (!rtpe_shutdown) {
		rtpe_now = now_us();
		// read each time: the CLI's redisdisable moves writes to --redis
		struct redis *r = rtpe_redis_write;

		bool resync = false;
		struct redis_repair_entry *e = NULL;
		{
			LOCK(&redis_repair_lock);
			// set under this lock, and checked before every wait
			resync = redis_resync_requested;
			redis_resync_requested = false;
			unsigned int pending = t_hash_table_size(redis_repair_pending);
			if (redis_resync_started_us && !pending) {
				rlog(LOG_NOTICE, "Redis: resync after a master change done in %" PRId64 " ms",
						(now_us() - redis_resync_started_us) / 1000);
				redis_resync_started_us = 0;
			}
			if ((repaired || redis_repair_overflow) && rtpe_now - report_us >= 1000000) {
				unsigned int overflow = redis_repair_overflow;
				redis_repair_overflow = 0;
				rlog(LOG_NOTICE, "Redis: %u writes repaired, %u still pending%s",
						repaired, pending,
						overflow ? " (some calls could not be queued: queue full)" : "");
				repaired = 0;
				report_us = rtpe_now;
			}
			if (!resync && rtpe_now >= next_us && pending) {
				__auto_type it = t_hash_table_iter(redis_repair_pending);
				str *id;
				if (t_hash_table_iter_next(&it, &id, &e))
					t_hash_table_steal_extended(redis_repair_pending, id, NULL, NULL);
			}
			if (!e && !resync) {
				int64_t until = rtpe_now + 1000000;
				if (next_us > rtpe_now)
					until = MIN(until, next_us);
				cond_timedwait(&redis_repair_cond, &redis_repair_lock, until);
				continue;
			}
		}

		if (resync) {
			redis_resync_queue(r);	// takes r->lock: not under redis_repair_lock
			next_us = 0;
			continue;
		}

		int ret = redis_repair_one(r, e);
		if (ret > 0) {
			repaired++;
			RTPE_STATS_INC(redis_repaired_writes);
		}
		else if (ret < 0)
			next_us = now_us() + 1000000;	// marked again
		redis_repair_entry_free(e);
	}

	thread_waker_del(&waker);
}

/* from main(), before the threads that write call data start */
void redis_repair_start(void) {
	if (!redis_repair_enabled())
		return;
	redis_repair_pending = redis_repair_ht_new();
	if (rtpe_redis_write)
		// not idle scheduling: it holds r->lock, which signalling waits for
		thread_create_detach(redis_repair_loop, NULL, "redis repair");
}

/* at shutdown, after the threads are gone and before the calls are freed */
void redis_repair_free(void) {
	g_queue_clear_full(&redis_resync_dels, (GDestroyNotify) redis_resync_del_free);
	if (!t_hash_table_is_set(redis_repair_pending))
		return;
	unsigned int n = t_hash_table_size(redis_repair_pending);
	if (n)
		ilog(LOG_WARN, "Redis: %u writes not repaired at shutdown", n);
	t_hash_table_destroy_ptr(&redis_repair_pending);
}
