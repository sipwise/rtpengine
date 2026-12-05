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

// Tests the RNNoise plugin's 48 kHz up/down resampling with the denoiser replaced by a copy.
#include <assert.h>
#include <math.h>
#include <string.h>
#include "rnnoise.h"

static int frames;
DenoiseState *rnnoise_create(RNNModel *m) { (void) m; return (DenoiseState *) &frames; }
void rnnoise_destroy(DenoiseState *st) { (void) st; }
float rnnoise_process_frame(DenoiseState *st, float *out, const float *in) {
	(void) st;
	memcpy(out, in, 480 * sizeof(float));
	frames++;
	return 0;
}

#include "../noise-suppress/rnnoise/rnnoise.c"

static void run(int rate, int n, int nframes, double freq, int16_t *out_all) {
	void *inst = ns_module_v1.open(rate, (const char *const[]) { NULL });
	assert(inst);
	for (int f = 0; f < nframes; f++) {
		int16_t pcm[960];
		for (int s = 0; s < n; s++)
			pcm[s] = lrint(10000 * sin(2 * M_PI * freq * (f * n + s) / rate));
		ns_module_v1.process(inst, pcm, n);
		memcpy(out_all + f * n, pcm, n * sizeof(int16_t));
	}
	ns_module_v1.close(inst);
}

int main(void) {
	static int16_t out[960 * 50];

	// rates that don't divide 48 kHz are refused (audio passes through)
	assert(ns_module_v1.open(44100, NULL) == NULL);
	assert(ns_module_v1.open(0, NULL) == NULL);

	// 48 kHz: both filters are a pure delay of 2 * HALF samples
	run(48000, 960, 10, 1000, out);
	for (int s = 2 * HALF; s < 960 * 10; s++) {
		int16_t want = lrint(10000 * sin(2 * M_PI * 1000 * (s - 2 * HALF) / 48000.0));
		assert(abs(out[s] - want) <= 2);
	}

	// 8 kHz / 20 ms: 160 samples = exactly two RNNoise frames per packet
	frames = 0;
	run(8000, 160, 50, 1000, out);
	assert(frames == 100);
	double rms = 0;
	int crossings = 0;
	for (int s = 800; s < 160 * 50; s++) {	// skip the first 100 ms
		rms += (double) out[s] * out[s];
		if ((out[s - 1] < 0) != (out[s] < 0))
			crossings++;
	}
	rms = sqrt(rms / (160 * 50 - 800));
	assert(fabs(rms - 10000 / M_SQRT2) < 0.05 * 10000 / M_SQRT2);	// level kept within 5%
	assert(abs(crossings - 2 * 1000 * (160 * 50 - 800) / 8000) <= 2);	// still 1 kHz

	// 16 kHz / 10 ms = 160 samples = one RNNoise frame: the first packet already carries audio
	run(16000, 160, 5, 500, out);
	int nonzero = 0;
	for (int s = 0; s < 160; s++)
		nonzero += out[s] != 0;
	assert(nonzero > 100);

	return 0;
}
