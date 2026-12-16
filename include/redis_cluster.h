#ifndef __REDIS_CLUSTER_H__
#define __REDIS_CLUSTER_H__

#ifdef HAVE_LIBVALKEY

#include <glib.h>
#include <valkey/valkey.h>
#include <valkey/cluster.h>
#include <valkey/async.h>
#include <event2/event.h>

#include "compat.h"
#include "call.h"
#include "str.h"

enum cluster_state {
	CLUSTER_STATE_DISCONNECTED = 0,
	CLUSTER_STATE_CONNECTED,
};

struct cluster_notify_node {
	valkeyAsyncContext	*actx;
	char			*host;
	int			port;
	struct redis_cluster	*vc;
	bool			subscribed;
};

struct redis_cluster {
	valkeyClusterContext	*cc;		/* sync context for SET/DEL/SCAN */
	valkeyClusterContext	*notify_cc;	/* sync context for GET during notifications */

	char			*seed_nodes;	/* comma-separated host:port list */
	int			db;
	char			*auth;
	bool			tls;		/* with the TLS context of redis_tls_init() */
	mutex_t			lock;

	enum cluster_state	state;
	int			consecutive_errors;
	int64_t			restore_tick_us;   /* cooldown: skip commands until this timestamp */

	/* notification state */
	struct event_base	*notify_ev_base;
	GPtrArray		*notify_nodes;	/* array of struct cluster_notify_node * */
	mutex_t			notify_lock;
	bool			notify_running;
};

extern struct redis_cluster *rtpe_valkey_cluster;

struct redis_cluster *valkey_cluster_new(const char *seed_nodes, int db, const char *auth,
		bool tls);
void valkey_cluster_close(struct redis_cluster *vc);
void valkey_cluster_update_onekey(call_t *c, struct redis_cluster *vc);
void valkey_cluster_delete(call_t *c, struct redis_cluster *vc);
int valkey_cluster_restore(struct redis_cluster *vc, bool foreign);
void valkey_cluster_wipe(struct redis_cluster *vc);
void valkey_cluster_notify_loop(void *d);

/* Lifecycle — called from main.c */
int valkey_cluster_init(void);	/* returns 1 if cluster active, 0 if not configured, -1 on error */
void valkey_cluster_stop(void);

#endif /* HAVE_LIBVALKEY */
#endif /* __REDIS_CLUSTER_H__ */
