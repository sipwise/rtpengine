// Alkove backend for the noise suppression framework (see noise_suppress.h)
#include "noise_suppress.h"

#if defined(WITH_TRANSCODING) && defined(WITH_ALKOVE)

#include <glib.h>
#include <pthread.h>
#include <string.h>
#include <libavutil/samplefmt.h>
#include <alkove.h>
#include "log_d.h"
#include "codeclib.h"
#include "resample.h"
#include "fix_frame_channel_layout.compat"

struct noise_suppress {	// Alkove instance state (the framework only sees a void *)
	AlkLive *live;
	int rate;
	float *fifo;		// cleaned samples waiting to go out
	size_t fifo_len, fifo_cap;
	float *out;		// scratch for alk_live_push
	size_t out_cap;
	resample_t to_flt, from_flt;
};

static const AlkModel *focus, *cue;
// optional enrolled caller voice (ponytail: one voice for every call, loaded from files; per-call enrolment later):
// ALKOVE_PRINT = 192 float32 (LE) voiceprint, ALKOVE_SAMPLE = a few seconds of the voice, 16 kHz s16 (LE) mono
static float *enr_print, *enr_sample;
static size_t enr_print_n, enr_sample_n;
static pthread_once_t models_once = PTHREAD_ONCE_INIT;

// {lowPower: false} in Alkove's value encoding: full quality always, so CPU per call is predictable
// (the default adapts to load, which makes capacity planning impossible with many calls)
// plus {normalize: false}: no loudness levelling, so the call's level isn't changed
static const uint8_t live_options[] = { 6, 2,0,0,0,
	8,0,0,0, 'l','o','w','P','o','w','e','r', 1,
	9,0,0,0, 'n','o','r','m','a','l','i','z','e', 1 };

static void err_log(const char *what, AlkError *err) {
	ilog(LOG_ERR | LOG_FLAG_LIMIT, "noise-suppress: %s: %.*s", what,
			(int) err->message.len, err->message.ptr ? (char *) err->message.ptr : "");
	alk_bytes_free(err->message);
	*err = (AlkError) {0};
}

static const AlkModel *model_load(const char *dir, const char *file) {
	g_autofree char *path = g_build_filename(dir, file, NULL);
	g_autofree char *data = NULL;
	gsize len = 0;
	if (!g_file_get_contents(path, &data, &len, NULL)) {
		ilog(LOG_ERR, "noise-suppress: cannot read model '%s'", path);
		return NULL;
	}
	AlkError err = {0};
	const AlkModel *m = alk_model_load((const uint8_t *) data, len, &err);
	if (!m)
		err_log(path, &err);
	return m;
}

static void models_init(void) {
	// ponytail: env var instead of a config option; promote to rtpengine.conf if this sticks
	const char *dir = getenv("ALKOVE_MODELS");
	if (!dir)
		dir = "/etc/rtpengine/alkove";
	focus = model_load(dir, "alkove-focus-1.alk");
	cue = model_load(dir, "alkove-cue-1.alk");
	if (focus && cue)
		ilog(LOG_INFO, "noise-suppress: Alkove models loaded from '%s'", dir);

	const char *pf = getenv("ALKOVE_PRINT"), *sf = getenv("ALKOVE_SAMPLE");
	g_autofree char *pd = NULL, *sd = NULL;
	gsize pl = 0, sl = 0;
	if (pf && sf && g_file_get_contents(pf, &pd, &pl, NULL) && g_file_get_contents(sf, &sd, &sl, NULL)
			&& pl >= sizeof(float) && sl >= sizeof(int16_t)) {
		enr_print_n = pl / sizeof(float);
		enr_print = g_malloc(enr_print_n * sizeof(float));
		memcpy(enr_print, pd, enr_print_n * sizeof(float));
		enr_sample_n = sl / sizeof(int16_t);
		enr_sample = g_new(float, enr_sample_n);
		for (size_t i = 0; i < enr_sample_n; i++)
			enr_sample[i] = ((const int16_t *) sd)[i] / 32768.0f;
		ilog(LOG_INFO, "noise-suppress: enrolled voice loaded (%zu print values, %.1f s sample)",
				enr_print_n, enr_sample_n / 16000.0);
	}
	else if (pf || sf)
		ilog(LOG_ERR, "noise-suppress: need both ALKOVE_PRINT and ALKOVE_SAMPLE (readable), voice not enrolled");
}

static void *alkove_new(int clockrate) {
	pthread_once(&models_once, models_init);
	if (!focus || !cue || clockrate <= 0)
		return NULL;

	AlkError err = {0};
	AlkLive *live = alk_live_new(focus, cue, NULL, clockrate, live_options, sizeof(live_options), &err);
	if (!live) {
		err_log("alk_live_new", &err);
		return NULL;
	}
	if (enr_print) {
		alk_live_set_print(live, enr_print, enr_print_n, &err);
		if (err.kind)
			err_log("alk_live_set_print", &err);
		else if (!alk_live_set_sample(live, enr_sample, enr_sample_n, &err) && err.kind)
			err_log("alk_live_set_sample", &err);
	}
	struct noise_suppress *ns = g_new0(struct noise_suppress, 1);
	ns->live = live;
	ns->rate = clockrate;
	return ns;
}

static void fifo_push(struct noise_suppress *ns, const float *x, size_t n) {
	size_t max = ns->rate;	// keep at most 1 s backlog
	if (ns->fifo_len + n > ns->fifo_cap) {
		ns->fifo_cap = ns->fifo_len + n;
		ns->fifo = g_renew(float, ns->fifo, ns->fifo_cap);
	}
	memcpy(ns->fifo + ns->fifo_len, x, n * sizeof(float));
	ns->fifo_len += n;
	if (ns->fifo_len > max) {
		memmove(ns->fifo, ns->fifo + (ns->fifo_len - max), max * sizeof(float));
		ns->fifo_len = max;
	}
}

static AVFrame *alkove_frame(void *inst, AVFrame *frame) {
	struct noise_suppress *ns = inst;
	if (!ns || !frame || frame->nb_samples <= 0 || GET_CHANNELS(frame) != 1)
		return frame;

	format_t flt = { .clockrate = frame->sample_rate, .channels = 1, .format = AV_SAMPLE_FMT_FLT };
	format_t orig = { .clockrate = frame->sample_rate, .channels = 1, .format = frame->format };

	AVFrame *f = resample_frame(&ns->to_flt, frame, &flt);	// == frame if already float mono
	if (!f)
		return frame;

	size_t n = f->nb_samples;
	float *pcm = (float *) f->extended_data[0];

	// the model may hand back more than one hop at once; it fails cleanly (no write) if this is short
	size_t need = n + ns->rate / 10;
	if (ns->out_cap < need) {
		ns->out = g_renew(float, ns->out, need);
		ns->out_cap = need;
	}

	AlkError err = {0};
	size_t events = 0;
	size_t got = alk_live_push(ns->live, pcm, n, ns->out, ns->out_cap, &events, &err);
	if (err.kind) {
		err_log("alk_live_push", &err);
		goto unchanged;
	}
	fifo_push(ns, ns->out, got);

	// exactly n samples out, so packetisation and RTP timing stay as they were.
	// Until the model's lookahead has filled, the frame goes out silent.
	if (ns->fifo_len >= n) {
		memcpy(pcm, ns->fifo, n * sizeof(float));
		memmove(ns->fifo, ns->fifo + n, (ns->fifo_len - n) * sizeof(float));
		ns->fifo_len -= n;
	}
	else
		memset(pcm, 0, n * sizeof(float));

	if (f == frame)
		return frame;		// was float mono already: cleaned in place

	AVFrame *back = resample_frame(&ns->from_flt, f, &orig);
	if (!back)
		goto unchanged;
	back->pts = frame->pts;
	av_frame_free(&f);
	av_frame_free(&frame);
	return back;

unchanged:
	if (f != frame)
		av_frame_free(&f);
	return frame;
}

static void alkove_free(void *inst) {
	struct noise_suppress *ns = inst;
	alk_live_free(ns->live);
	resample_shutdown(&ns->to_flt);
	resample_shutdown(&ns->from_flt);
	g_free(ns->fifo);
	g_free(ns->out);
	g_free(ns);
}

const struct ns_backend ns_backend_alkove = {
	.name = "alkove",
	.new = alkove_new,
	.frame = alkove_frame,
	.free = alkove_free,
};

#endif
