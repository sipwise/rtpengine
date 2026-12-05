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

// Enrolment helper for the Alkove plugin: turns a recording of one speaker into the voiceprint
// the plugin's `print` option expects (192 float32 LE values).
//   enroll alkove-timbre-1.alk sample.s16 print.f32
// sample.s16 = 16 kHz signed 16-bit little-endian mono, a few seconds of ONE clean speaker.
#include <alkove.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void *slurp(const char *path, long *len) {
	FILE *f = fopen(path, "rb");
	if (!f) { perror(path); exit(1); }
	fseek(f, 0, SEEK_END);
	*len = ftell(f);
	fseek(f, 0, SEEK_SET);
	void *b = malloc(*len ? *len : 1);
	if (fread(b, 1, *len, f) != (size_t) *len) { perror(path); exit(1); }
	fclose(f);
	return b;
}

// Alkove's binary Value: tag byte, then 0 null, 1/2 false/true, 3 f64, 4 string(u32 len), 5 list(u32 n, values),
// 6 dict(u32 n, {u32 keylen, key, value}), 7 bytes(u32 len), 8 float32 array(u32 n). Little endian.
// The voiceprint is centers[0].embedding, a list of 192 f64; the plugin wants them as float32.
static const uint8_t *buf, *end;
static uint32_t u32(void) { uint32_t v; memcpy(&v, buf, 4); buf += 4; return v; }

static const float *find_embedding(uint32_t *n) {	// first dict entry named "embedding", searched depth-first
	if (buf >= end) return NULL;
	switch (*buf++) {
	case 3: buf += 8; return NULL;
	case 4: case 7: { uint32_t l = u32(); buf += l; return NULL; }
	case 5: for (uint32_t c = u32(); c--;) { const float *r = find_embedding(n); if (r) return r; } return NULL;
	case 6:
		for (uint32_t c = u32(); c--;) {
			uint32_t kl = u32(); const uint8_t *k = buf; buf += kl;
			if (kl == 9 && !memcmp(k, "embedding", 9) && buf < end && *buf == 5) {	// list of f64
				buf++; *n = u32();
				static float out[4096];
				if (*n > 4096) return NULL;
				for (uint32_t i = 0; i < *n; i++) {
					double d; buf++;	// tag 3
					memcpy(&d, buf, 8); buf += 8;
					out[i] = d;
				}
				return out;
			}
			const float *r = find_embedding(n); if (r) return r;
		}
		return NULL;
	case 8: { uint32_t l = u32(); buf += 4 * (size_t) l; return NULL; }
	default: return NULL;
	}
}

int main(int argc, char **argv) {
	if (argc != 4) { fprintf(stderr, "usage: %s timbre-model.alk sample.s16 print.f32\n", argv[0]); return 2; }
	long ml, sl;
	uint8_t *mdl = slurp(argv[1], &ml);
	int16_t *s = slurp(argv[2], &sl);
	size_t n = sl / 2;
	float *x = malloc(n * sizeof(float));
	for (size_t i = 0; i < n; i++) x[i] = s[i] / 32768.0f;

	AlkError err = {0};
	const AlkModel *m = alk_model_load(mdl, ml, &err);
	if (!m) { fprintf(stderr, "model: %.*s\n", (int) err.message.len, (char *) err.message.ptr); return 1; }
	AlkTimbre *t = alk_timbre_new(m, &err);
	if (!t) { fprintf(stderr, "timbre: %.*s\n", (int) err.message.len, (char *) err.message.ptr); return 1; }
	const uint8_t args[] = { 6, 1,0,0,0, 6,0,0,0,'s','o','u','r','c','e', 4, 3,0,0,0,'r','a','w' };	// {source: "raw"}
	AlkBytes b = alk_timbre_embed(t, x, n, args, sizeof(args), &err);
	if (!b.ptr) { fprintf(stderr, "embed: %.*s\n", (int) err.message.len, (char *) err.message.ptr); return 1; }

	buf = b.ptr; end = b.ptr + b.len;
	uint32_t cnt = 0;
	const float *e = find_embedding(&cnt);
	if (!e) { fprintf(stderr, "no embedding in result (sample too short or silent?)\n"); return 1; }
	FILE *o = fopen(argv[3], "wb");
	if (!o || fwrite(e, sizeof(float), cnt, o) != cnt || fclose(o)) { perror(argv[3]); return 1; }
	fprintf(stderr, "wrote %u floats to %s\n", cnt, argv[3]);
	return 0;
}
