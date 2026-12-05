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

#include <assert.h>
#include <string.h>
#include <libavutil/frame.h>
#include "noise_suppress.h"
#include "codeclib.h"
#include "fix_frame_channel_layout.compat"
#include "main.h"

struct rtpengine_config rtpe_config;
struct rtpengine_config initial_rtpe_config;

static AVFrame *mkframe(int fmt, int n, int rate) {
	AVFrame *f = av_frame_alloc();
	f->nb_samples = n;
	f->format = fmt;
	f->sample_rate = rate;
	DEF_CH_LAYOUT(&f->CH_LAYOUT, 1);
	assert(av_frame_get_buffer(f, 0) == 0);
	f->pts = 12345;
	return f;
}

int main(void) {
	rtpe_common_config_ptr = &rtpe_config.common;
	codeclib_init(0);
	const char *dir = "."; // plugins are built next to the test

	assert(noise_suppress_load(dir, "ns-nosuch", NULL) != 0);
	assert(noise_suppress_load(dir, "ns-badabi", NULL) != 0);
	assert(noise_suppress_find(NULL) == NULL);
	assert(noise_suppress_load(dir, "ns-dummy", NULL) == 0);
	assert(noise_suppress_load(dir, "ns-dummy", NULL) != 0); // duplicate
	assert(noise_suppress_find("ns-dummy") != NULL);
	assert(noise_suppress_find("other") == NULL);
	assert(noise_suppress_set_default("other") != 0);
	assert(noise_suppress_set_default("ns-dummy") == 0);
	ns_module_t *m = noise_suppress_find(NULL);
	assert(m == noise_suppress_find("ns-dummy"));

	// s16 mono: in place, same frame
	struct noise_suppress *ns = noise_suppress_open(m, 8000, NULL);
	assert(ns);
	AVFrame *f = mkframe(AV_SAMPLE_FMT_S16, 160, 8000);
	int16_t *p = (int16_t *) f->extended_data[0];
	for (int i = 0; i < 160; i++)
		p[i] = 1000;
	AVFrame *o = noise_suppress_frame(ns, f);
	assert(o && o->nb_samples == 160 && o->pts == 12345 && o->format == AV_SAMPLE_FMT_S16);
	p = (int16_t *) o->extended_data[0];
	assert(p[0] == 500 && p[159] == 500);
	av_frame_free(&o);
	noise_suppress_close(&ns);
	assert(ns == NULL);
	noise_suppress_close(&ns); // closing nothing is fine

	// float mono: converted, cleaned, converted back to the same format
	ns = noise_suppress_open(m, 16000, (const char *const[]) { "gain=2", "bogus=1", NULL });
	assert(ns);
	f = mkframe(AV_SAMPLE_FMT_FLT, 320, 16000);
	float *fp = (float *) f->extended_data[0];
	for (int i = 0; i < 320; i++)
		fp[i] = 0.5f;
	o = noise_suppress_frame(ns, f);
	assert(o && o->nb_samples == 320 && o->format == AV_SAMPLE_FMT_FLT && o->pts == 12345);
	fp = (float *) o->extended_data[0];
	assert(fp[160] > 0.24f && fp[160] < 0.26f);
	av_frame_free(&o);
	noise_suppress_close(&ns);

	// module that can't serve the stream: no instance, frames pass through
	assert(noise_suppress_open(m, 1, NULL) == NULL);
	f = mkframe(AV_SAMPLE_FMT_S16, 10, 8000);
	assert(noise_suppress_frame(NULL, f) == f);
	av_frame_free(&f);

	return 0;
}
