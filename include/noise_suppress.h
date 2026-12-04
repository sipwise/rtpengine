#ifndef _NOISE_SUPPRESS_H_
#define _NOISE_SUPPRESS_H_

// Alkove noise suppression inside the transcoding path: one instance per output SSRC handler.

struct noise_suppress;

#if defined(WITH_TRANSCODING) && defined(WITH_ALKOVE)

#include <libavutil/frame.h>

struct noise_suppress *noise_suppress_new(int clockrate);
// Cleans one decoded frame. Same sample count and pts out; may return a new frame
// (then `frame` has been freed). On any error the frame comes back unchanged.
AVFrame *noise_suppress_frame(struct noise_suppress *, AVFrame *frame);
void noise_suppress_free(struct noise_suppress **);

#else

#define noise_suppress_new(r) NULL
#define noise_suppress_frame(ns, f) (f)
#define noise_suppress_free(p) ((void) 0)

#endif

#endif
