#ifndef RTPE_TC_OFFLOAD_H_
#define RTPE_TC_OFFLOAD_H_

#include <stdbool.h>

struct packet_stream;

#if defined(HAVE_TC_OFFLOAD) && defined(__linux__)

bool tc_offload_wanted(void);
bool tc_offload_is_active(void);
bool tc_offload_init(void);
void tc_offload_shutdown(void);
bool tc_offload_add_stream(struct packet_stream *stream);
void tc_offload_del_stream(struct packet_stream *stream);
void tc_offload_sync_stats(struct packet_stream *stream);

#else

#include "compat.h"

INLINE bool tc_offload_wanted(void) { return false; }
INLINE bool tc_offload_is_active(void) { return false; }
INLINE bool tc_offload_init(void) { return true; }
INLINE void tc_offload_shutdown(void) { }
INLINE bool tc_offload_add_stream(struct packet_stream *stream) {
	(void) stream;
	return false;
}
INLINE void tc_offload_del_stream(struct packet_stream *stream) {
	(void) stream;
}
INLINE void tc_offload_sync_stats(struct packet_stream *stream) {
	(void) stream;
}

#endif
#endif
