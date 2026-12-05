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

#ifndef _NOISE_SUPPRESS_H_
#define _NOISE_SUPPRESS_H_

// Generic noise suppression hook. Engines are runtime plugins (see noise-suppress/ns_plugin.h).

struct noise_suppress;
typedef struct ns_module ns_module_t;

#ifdef WITH_TRANSCODING

#include <libavutil/frame.h>
#include "../noise-suppress/ns_plugin.h"

// Load <dir>/<name>.so. module_opts = NULL-terminated "name.key=value" strings; the ones for this
// module are passed (prefix stripped) to its init(). Returns 0 on success.
int noise_suppress_load(const char *dir, const char *name, char *const *module_opts);
// NULL name = the default module. NULL if none.
ns_module_t *noise_suppress_find(const char *name);
// Returns 0 on success, nonzero if `name` isn't loaded.
int noise_suppress_set_default(const char *name);

// kv = NULL-terminated "key=value" per-call options (may be NULL). NULL return = pass through.
struct noise_suppress *noise_suppress_open(ns_module_t *, int rate, const char *const *kv);
// Cleans a decoded frame; returns `frame` itself, or a new frame (then `frame` has been freed).
AVFrame *noise_suppress_frame(struct noise_suppress *, AVFrame *frame);
void noise_suppress_close(struct noise_suppress **);

#else

#define noise_suppress_load(d, n, o) (-1)
#define noise_suppress_find(n) ((ns_module_t *) NULL)
#define noise_suppress_set_default(n) (-1)
#define noise_suppress_open(m, r, kv) ((struct noise_suppress *) NULL)
#define noise_suppress_frame(ns, f) (f)
#define noise_suppress_close(p) ((void) 0)

#endif

#endif
