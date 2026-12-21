#ifndef __REDIS_COMPAT_H__
#define __REDIS_COMPAT_H__

/*
 * Compatibility header: hiredis → libvalkey abstraction.
 *
 * When HAVE_LIBVALKEY is defined, only libvalkey is linked — no libhiredis.
 * This eliminates the freeReplyObject() ABI collision between the two
 * libraries (different valkeyReply/redisReply struct layouts cause SIGSEGV
 * when the wrong free function runs on the wrong struct type).
 *
 * redis.c continues to use hiredis-style names (redisContext, redisCommand,
 * REDIS_REPLY_STRING, etc.) — this header maps them to libvalkey equivalents
 * at compile time. All struct field names (type, str, len, elements, element,
 * integer, err, errstr, fd) are identical in both libraries, so field access
 * works unchanged.
 *
 * redis_cluster.c includes libvalkey headers directly and uses valkey names.
 */

#ifdef HAVE_LIBVALKEY

#include <valkey/valkey.h>
#include <valkey/async.h>
#include <valkey/adapters/libevent.h>

/* --- Types --- */
typedef valkeyContext     redisContext;
typedef valkeyReply       redisReply;
typedef valkeyAsyncContext redisAsyncContext;

/* --- Sync connection --- */
#define redisConnect              valkeyConnect
#define redisConnectWithTimeout   valkeyConnectWithTimeout
#define redisFree                 valkeyFree
#define redisReconnect            valkeyReconnect
#define redisSetTimeout           valkeySetTimeout

/* --- Sync commands --- */
#define redisCommand              valkeyCommand
#define redisvCommand             valkeyvCommand
#define redisCommandArgv          valkeyCommandArgv
#define redisAppendCommand        valkeyAppendCommand
#define redisvAppendCommand       valkeyvAppendCommand
#define redisAppendCommandArgv    valkeyAppendCommandArgv
#define redisGetReply             valkeyGetReply

/* freeReplyObject — same name in both libraries, no mapping needed */

/* --- Async --- */
#define redisAsyncConnect                valkeyAsyncConnect
#define redisAsyncCommand                valkeyAsyncCommand
#define redisAsyncDisconnect             valkeyAsyncDisconnect
#define redisAsyncFree                   valkeyAsyncFree
#define redisAsyncSetConnectCallback     valkeyAsyncSetConnectCallback
#define redisAsyncSetDisconnectCallback  valkeyAsyncSetDisconnectCallback

/* --- Adapter --- */
#define redisLibeventAttach       valkeyLibeventAttach

/* --- TLS (the hiredis_ssl API) --- */
#ifdef HAVE_LIBVALKEY_TLS
#include <valkey/tls.h>
#define redisInitiateSSL          valkeyInitiateTLS
#endif

/* --- Reply type constants --- */
#define REDIS_REPLY_STRING   VALKEY_REPLY_STRING
#define REDIS_REPLY_ARRAY    VALKEY_REPLY_ARRAY
#define REDIS_REPLY_INTEGER  VALKEY_REPLY_INTEGER
#define REDIS_REPLY_NIL      VALKEY_REPLY_NIL
#define REDIS_REPLY_STATUS   VALKEY_REPLY_STATUS
#define REDIS_REPLY_ERROR    VALKEY_REPLY_ERROR

/* --- Status constants --- */
#define REDIS_OK             VALKEY_OK
#define REDIS_ERR            VALKEY_ERR

#else /* !HAVE_LIBVALKEY — standard hiredis */

#include <hiredis/hiredis.h>
#include <hiredis/async.h>
#include <hiredis/adapters/libevent.h>
#ifdef HAVE_HIREDIS_SSL
#include <hiredis/hiredis_ssl.h>
#endif

#endif /* HAVE_LIBVALKEY */

#endif /* __REDIS_COMPAT_H__ */
