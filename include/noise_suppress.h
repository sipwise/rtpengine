#ifndef _NOISE_SUPPRESS_H_
#define _NOISE_SUPPRESS_H_

// Noise suppression inside the transcoding path. One instance per output SSRC handler.
// The framework (noise_suppress.c) is backend-agnostic; engines plug in through struct ns_backend.
// Adding an engine: see the "Adding a backend" notes in noise_suppress.c.

struct noise_suppress;

#if defined(WITH_TRANSCODING) && defined(WITH_NOISE_SUPPRESS)

#include <libavutil/frame.h>

// What an engine implements. All three run on the media thread for that stream, one instance per stream.
struct ns_backend {
	const char *name;				// value of the `noise-suppress-backend` setting
	void *(*new)(int clockrate);			// NULL = this engine can't serve the stream (frames pass through)
	// Cleans one decoded frame. Same sample count, format and pts out; may return a new frame
	// (then `frame` must have been freed). On any error return `frame` unchanged.
	AVFrame *(*frame)(void *inst, AVFrame *frame);
	void (*free)(void *inst);
};

struct noise_suppress *noise_suppress_new(int clockrate);
AVFrame *noise_suppress_frame(struct noise_suppress *, AVFrame *frame);
void noise_suppress_free(struct noise_suppress **);

#else

#define noise_suppress_new(r) NULL
#define noise_suppress_frame(ns, f) (f)
#define noise_suppress_free(p) ((void) 0)

#endif

#endif
