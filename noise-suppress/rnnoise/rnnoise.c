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

// RNNoise noise suppression plugin for rtpengine (see ../ns_plugin.h). Built as rnnoise.so.
// RNNoise only works on 48 kHz audio in 480-sample frames, so the call's audio (8, 16, 24 kHz ...) is
// resampled up and back down with a small windowed-sinc polyphase filter. For 8 kHz / 20 ms packets
// 160 samples become exactly two RNNoise frames, so the plugin adds no buffering delay beyond the filters.
#include "../ns_plugin.h"

#include <math.h>
#include <stdlib.h>
#include <string.h>
#include <rnnoise.h>

#define HALF 12		// filter half-width in input samples (about 1.5 ms at 8 kHz per stage)

struct inst {
	DenoiseState *st;
	int k;			// 48000 / call rate
	int taps;		// 2 * HALF * k + 1
	float *h;		// lowpass at the call rate's Nyquist, unity DC gain
	float xin[2 * HALF];	// history of input samples (newest first)
	float *hist48;		// history of denoised 48 kHz samples (newest first), taps long
	float in48[480];	// upsampled samples waiting for a full RNNoise frame
	int in48_n;
	float *den;		// denoised 48 kHz samples not yet downsampled
	size_t den_n, den_cap;
};

static void *p_open(int rate, const char *const *kv) {
	(void) kv;
	if (rate <= 0 || rate > 48000 || 48000 % rate)
		return NULL;	// can't serve this rate: audio passes through
	struct inst *i = calloc(1, sizeof(*i));
	i->k = 48000 / rate;
	i->taps = 2 * HALF * i->k + 1;
	i->h = malloc(i->taps * sizeof(float));
	double sum = 0;
	for (int t = 0; t < i->taps; t++) {
		double x = t - (i->taps - 1) / 2.0;			// in 48 kHz samples
		double sinc = x == 0 ? 1.0 : sin(M_PI * x / i->k) / (M_PI * x / i->k);
		double w = 0.42 - 0.5 * cos(2 * M_PI * t / (i->taps - 1)) + 0.08 * cos(4 * M_PI * t / (i->taps - 1));
		i->h[t] = sinc * w;
		sum += i->h[t];
	}
	for (int t = 0; t < i->taps; t++)
		i->h[t] /= sum;
	i->hist48 = calloc(i->taps, sizeof(float));
	i->st = rnnoise_create(NULL);
	return i;
}

static void den_push(struct inst *i, const float *x, size_t n) {
	if (i->den_n + n > i->den_cap) {
		i->den_cap = i->den_n + n + 480;
		i->den = realloc(i->den, i->den_cap * sizeof(float));
	}
	memcpy(i->den + i->den_n, x, n * sizeof(float));
	i->den_n += n;
}

static void p_process(void *inst, int16_t *pcm, size_t n) {
	struct inst *i = inst;
	int k = i->k;

	// up: zero-stuffed convolution, k outputs per input sample (gain k restores the level)
	for (size_t s = 0; s < n; s++) {
		memmove(i->xin + 1, i->xin, (2 * HALF - 1) * sizeof(float));
		i->xin[0] = pcm[s];
		for (int j = 0; j < k; j++) {
			float y = 0;
			// output sample j after the newest input: taps j, j+k, j+2k ... hit the input history
			for (int m = 0, t = j; t < i->taps && m < 2 * HALF; m++, t += k)
				y += i->h[t] * i->xin[m];
			i->in48[i->in48_n++] = y * k;
			if (i->in48_n == 480) {
				float out[480];
				rnnoise_process_frame(i->st, out, i->in48);
				den_push(i, out, 480);
				i->in48_n = 0;
			}
		}
	}

	// down: lowpass the denoised stream and keep every k-th sample; silence while the first frame fills
	for (size_t s = 0; s < n; s++) {
		if (i->den_n < (size_t) k) {
			pcm[s] = 0;
			continue;
		}
		for (int j = 0; j < k; j++) {
			memmove(i->hist48 + 1, i->hist48, (i->taps - 1) * sizeof(float));
			i->hist48[0] = i->den[j];
		}
		i->den_n -= k;
		memmove(i->den, i->den + k, i->den_n * sizeof(float));
		float y = 0;
		for (int t = 0; t < i->taps; t++)
			y += i->h[t] * i->hist48[t];
		pcm[s] = y > 32767.0f ? 32767 : y < -32768.0f ? -32768 : (int16_t) lrintf(y);
	}
}

static void p_close(void *inst) {
	struct inst *i = inst;
	rnnoise_destroy(i->st);
	free(i->h);
	free(i->hist48);
	free(i->den);
	free(i);
}

const struct ns_module_v1 ns_module_v1 = {
	.abi_version = NS_ABI_V1,
	.name = "rnnoise",
	.opts = NULL,
	.init = NULL,
	.open = p_open,
	.process = p_process,
	.close = p_close,
};
