#ifndef _NS_PLUGIN_H_
#define _NS_PLUGIN_H_

// Public ABI for rtpengine noise suppression plugins. A plugin is a shared object named <module>.so
// that exports one symbol: `const struct ns_module_v1 ns_module_v1;`
// Plugins must not depend on FFmpeg or rtpengine internals.

#include <stddef.h>
#include <stdint.h>

#define NS_ABI_V1 1

// Logger handed to init(); level is a syslog(3) level (LOG_ERR, LOG_WARNING, ...). Safe to call from any
// plugin function, any thread. Messages end up in rtpengine's log.
typedef void (*ns_log_fn)(int level, const char *fmt, ...) __attribute__((format(printf, 2, 3)));

struct ns_module_v1 {
	int abi_version;			// must be NS_ABI_V1
	const char *name;			// module name, matches the file name
	const char *const *opts;		// NULL-terminated list of per-call option keys this module understands (may be NULL)
	// One-time setup from config. kv = NULL-terminated "key=value" strings; log = rtpengine's logger, keep it
	// for later use. Return 0 on success. May be NULL.
	int (*init)(const char *const *kv, ns_log_fn log);
	// Per-stream instance. kv = NULL-terminated "key=value" per-call options. NULL return = this stream
	// can't be served and its audio passes through unchanged.
	void *(*open)(int rate, const char *const *kv);
	// Clean n mono s16 samples in place. Samples out == samples in.
	void (*process)(void *inst, int16_t *pcm, size_t n);
	void (*close)(void *inst);
};

#endif
