#include "noise_suppress.h"

#if defined(WITH_TRANSCODING) && defined(WITH_NOISE_SUPPRESS)

#include <string.h>
#include <glib.h>
#include "log_d.h"

// Adding a backend (e.g. RNNoise):
//  1. write daemon/noise_suppress_rnnoise.c implementing new/frame/free and exporting
//     `const struct ns_backend ns_backend_rnnoise` (copy noise_suppress_alkove.c as a template);
//  2. add `extern const struct ns_backend ns_backend_rnnoise;` and one line in backends[] below,
//     both under #ifdef WITH_RNNOISE;
//  3. in daemon/Makefile add a with_rnnoise=yes block: SRCS += noise_suppress_rnnoise.c,
//     CFLAGS += -DWITH_RNNOISE -DWITH_NOISE_SUPPRESS, LDLIBS += ...
// Select at runtime with env RTPENGINE_NS_BACKEND=rnnoise (default: first one compiled in).
// ponytail: global choice; per-call choice needs the name stored on the monologue.

#ifdef WITH_ALKOVE
extern const struct ns_backend ns_backend_alkove;
#endif

static const struct ns_backend *const backends[] = {
#ifdef WITH_ALKOVE
	&ns_backend_alkove,
#endif
	NULL
};

struct noise_suppress {
	const struct ns_backend *be;
	void *inst;
};

static const struct ns_backend *backend_pick(void) {
	const char *want = getenv("RTPENGINE_NS_BACKEND");
	for (const struct ns_backend *const *b = backends; *b; b++)
		if (!want || !strcmp(want, (*b)->name))
			return *b;
	ilog(LOG_ERR, "noise-suppress: backend '%s' not compiled in", want);
	return NULL;
}

struct noise_suppress *noise_suppress_new(int clockrate) {
	const struct ns_backend *be = backend_pick();
	if (!be)
		return NULL;
	void *inst = be->new(clockrate);
	if (!inst)
		return NULL;
	struct noise_suppress *ns = g_new0(struct noise_suppress, 1);
	ns->be = be;
	ns->inst = inst;
	return ns;
}

AVFrame *noise_suppress_frame(struct noise_suppress *ns, AVFrame *frame) {
	return ns ? ns->be->frame(ns->inst, frame) : frame;
}

void noise_suppress_free(struct noise_suppress **p) {
	struct noise_suppress *ns = *p;
	if (!ns)
		return;
	ns->be->free(ns->inst);
	g_free(ns);
	*p = NULL;
}

#endif
