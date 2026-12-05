/*
 * Copyright (C) 2026 Protocol Hermit <protocolhermit@gmail.com>
 *
 * This file is part of rtpengine.
 *
 * This program is free software: you can redistribute it and/or modify it under the terms of the
 * GNU General Public License as published by the Free Software Foundation, either version 3 of the
 * License, or (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY; without
 * even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU
 * General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License along with this program. If not,
 * see <https://www.gnu.org/licenses/>.
 */

// Alkove noise suppression plugin for rtpengine (see ../ns_plugin.h). Built as alkove.so.
#include "../ns_plugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <alkove.h>

struct inst {
	AlkLive *live;
	int rate;
	float *in;		// int16 -> float scratch
	size_t in_cap;
	float *fifo;		// cleaned samples waiting to go out
	size_t fifo_len, fifo_cap;
	float *out;		// scratch for alk_live_push
	size_t out_cap;
};

static const AlkModel *focus, *cue;
// enrolled voice, loaded once in init(); print = float32 LE voiceprint, sample = 16 kHz s16 LE mono
struct voice {
	float *print, *sample;
	size_t print_n, sample_n;
};
static struct voice global_voice;
static char *models_dir;

// {lowPower: false, normalize: false} in Alkove's value encoding: full quality always so CPU per call is
// predictable, and no loudness levelling so the call's level isn't changed
static const uint8_t live_options[] = { 6, 2,0,0,0,
	8,0,0,0, 'l','o','w','P','o','w','e','r', 1,
	9,0,0,0, 'n','o','r','m','a','l','i','z','e', 1 };

static void log_stderr(int level, const char *fmt, ...) {
	(void) level;
	va_list ap;
	va_start(ap, fmt);
	vfprintf(stderr, fmt, ap);
	va_end(ap);
	fputc('\n', stderr);
}
static ns_log_fn plog = log_stderr;	// replaced by rtpengine's logger in init()

static void err_log(const char *what, AlkError *err) {
	plog(LOG_ERR, "alkove: %s: %.*s", what,
			(int) err->message.len, err->message.ptr ? (const char *) err->message.ptr : "");
	alk_bytes_free(err->message);
	*err = (AlkError) {0};
}

static const char *kv_get(const char *const *kv, const char *key) {
	size_t kl = strlen(key);
	for (; kv && *kv; kv++)
		if (!strncmp(*kv, key, kl) && (*kv)[kl] == '=')
			return *kv + kl + 1;
	return NULL;
}

static void *file_read(const char *path, size_t *len) {
	FILE *f = fopen(path, "rb");
	if (!f)
		return NULL;
	fseek(f, 0, SEEK_END);
	long l = ftell(f);
	fseek(f, 0, SEEK_SET);
	void *buf = l >= 0 ? malloc(l ? l : 1) : NULL;
	if (buf && fread(buf, 1, l, f) != (size_t) l) {
		free(buf);
		buf = NULL;
	}
	fclose(f);
	if (buf)
		*len = l;
	return buf;
}

static const AlkModel *model_load(const char *file) {
	char path[4096];
	snprintf(path, sizeof(path), "%s/%s", models_dir, file);
	size_t len;
	void *data = file_read(path, &len);
	if (!data) {
		plog(LOG_ERR, "alkove: cannot read model '%s'", path);
		return NULL;
	}
	AlkError err = {0};
	const AlkModel *m = alk_model_load(data, len, &err);
	if (!m)
		err_log(path, &err);
	free(data);
	return m;
}

// both paths or neither; returns 0 on success (incl. nothing requested)
static int voice_load(struct voice *v, const char *print_path, const char *sample_path) {
	*v = (struct voice) {0};
	if (!print_path && !sample_path)
		return 0;
	size_t pl = 0, sl = 0;
	void *pd = print_path && sample_path ? file_read(print_path, &pl) : NULL;
	int16_t *sd = pd ? file_read(sample_path, &sl) : NULL;
	if (!pd || !sd || pl < sizeof(float) || sl < sizeof(int16_t)) {
		plog(LOG_ERR, "alkove: need both print and sample (readable), voice not enrolled");
		free(pd);
		free(sd);
		return -1;
	}
	v->print_n = pl / sizeof(float);
	v->print = malloc(v->print_n * sizeof(float));
	memcpy(v->print, pd, v->print_n * sizeof(float));
	v->sample_n = sl / sizeof(int16_t);
	v->sample = malloc(v->sample_n * sizeof(float));
	for (size_t i = 0; i < v->sample_n; i++)
		v->sample[i] = sd[i] / 32768.0f;
	free(pd);
	free(sd);
	return 0;
}

static int p_init(const char *const *kv, ns_log_fn log) {
	if (log)
		plog = log;
	const char *dir = kv_get(kv, "models");
	models_dir = strdup(dir ? dir : "/etc/rtpengine/alkove");
	focus = model_load("alkove-focus-1.alk");
	cue = model_load("alkove-cue-1.alk");
	if (!focus || !cue)
		return -1;
	return voice_load(&global_voice, kv_get(kv, "print"), kv_get(kv, "sample"));
}

static void *p_open(int rate, const char *const *kv) {
	(void) kv;
	if (!focus || !cue || rate <= 0)
		return NULL;

	// the enrolled voice is global and loaded in init(): no file I/O on the media thread
	const struct voice *voice = &global_voice;

	AlkError err = {0};
	AlkLive *live = alk_live_new(focus, cue, NULL, rate, live_options, sizeof(live_options), &err);
	if (!live) {
		err_log("alk_live_new", &err);
		return NULL;
	}
	if (voice->print) {
		alk_live_set_print(live, voice->print, voice->print_n, &err);
		if (err.kind)
			err_log("alk_live_set_print", &err);
		else if (!alk_live_set_sample(live, voice->sample, voice->sample_n, &err) && err.kind)
			err_log("alk_live_set_sample", &err);
	}

	struct inst *i = calloc(1, sizeof(*i));
	i->live = live;
	i->rate = rate;
	return i;
}

static void *grow(void *p, size_t *cap, size_t need) {
	if (*cap >= need)
		return p;
	*cap = need;
	return realloc(p, need * sizeof(float));
}

static void fifo_push(struct inst *i, const float *x, size_t n) {
	size_t max = i->rate;	// keep at most 1 s backlog
	i->fifo = grow(i->fifo, &i->fifo_cap, i->fifo_len + n);
	memcpy(i->fifo + i->fifo_len, x, n * sizeof(float));
	i->fifo_len += n;
	if (i->fifo_len > max) {
		memmove(i->fifo, i->fifo + (i->fifo_len - max), max * sizeof(float));
		i->fifo_len = max;
	}
}

static void p_process(void *inst, int16_t *pcm, size_t n) {
	struct inst *i = inst;
	if (!n)
		return;

	i->in = grow(i->in, &i->in_cap, n);
	for (size_t k = 0; k < n; k++)
		i->in[k] = pcm[k] / 32768.0f;

	// the model may hand back more than one hop at once; it fails cleanly (no write) if this is short
	i->out = grow(i->out, &i->out_cap, n + i->rate / 10);
	AlkError err = {0};
	size_t events = 0;
	size_t got = alk_live_push(i->live, i->in, n, i->out, i->out_cap, &events, &err);
	if (err.kind) {
		err_log("alk_live_push", &err);
		return;		// frame left unchanged
	}
	fifo_push(i, i->out, got);

	// exactly n samples out, so packetisation and RTP timing stay as they were.
	// Until the model's lookahead has filled, the frame goes out silent.
	if (i->fifo_len >= n) {
		for (size_t k = 0; k < n; k++) {
			float v = i->fifo[k] * 32768.0f;
			pcm[k] = v > 32767.0f ? 32767 : v < -32768.0f ? -32768 : (int16_t) v;
		}
		memmove(i->fifo, i->fifo + n, (i->fifo_len - n) * sizeof(float));
		i->fifo_len -= n;
	}
	else
		memset(pcm, 0, n * sizeof(int16_t));
}

static void p_close(void *inst) {
	struct inst *i = inst;
	alk_live_free(i->live);
	free(i->in);
	free(i->fifo);
	free(i->out);
	free(i);
}

// no per-call options: anything that needs file I/O must happen in init(), open() runs on the media thread
static const char *const opts[] = { NULL };

const struct ns_module_v1 ns_module_v1 = {
	.abi_version = NS_ABI_V1,
	.name = "alkove",
	.opts = opts,
	.init = p_init,
	.open = p_open,
	.process = p_process,
	.close = p_close,
};
