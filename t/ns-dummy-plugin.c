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

// Test plugin: halves every sample. Built as ns-dummy.so (ABI ok) and ns-badabi.so (-DBAD_ABI).
#include "../noise-suppress/ns_plugin.h"
#include <stdlib.h>

static const char *const opts[] = { "gain", NULL };

static void *p_open(int rate, const char *const *kv) {
	return rate == 1 ? NULL : malloc(1); // rate 1 = "can't serve"
}
static void p_process(void *inst, int16_t *pcm, size_t n) {
	for (size_t i = 0; i < n; i++)
		pcm[i] /= 2;
}
static void p_close(void *inst) { free(inst); }

const struct ns_module_v1 ns_module_v1 = {
#ifdef BAD_ABI
	.abi_version = 99,
	.name = "ns-badabi",
#else
	.abi_version = NS_ABI_V1,
	.name = "ns-dummy",
#endif
	.opts = opts,
	.open = p_open,
	.process = p_process,
	.close = p_close,
};
