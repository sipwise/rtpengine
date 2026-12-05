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

#include "noise_suppress.h"

#ifdef WITH_TRANSCODING

#include <dlfcn.h>
#include <string.h>
#include <stdarg.h>
#include <glib.h>
#include "log_d.h"
#include "codeclib.h"
#include "resample.h"
#include "fix_frame_channel_layout.compat"

struct ns_module {
	void *handle;
	const struct ns_module_v1 *m;
};

struct noise_suppress {
	const struct ns_module_v1 *m;
	void *inst;
	resample_t to_s16, from_s16;
};

static GHashTable *modules;	// name -> ns_module_t *
static ns_module_t *default_module;

static void ns_log(int level, const char *fmt, ...) {
	va_list ap;
	va_start(ap, fmt);
	g_autofree char *msg = g_strdup_vprintf(fmt, ap);
	va_end(ap);
	ilog(level | LOG_FLAG_LIMIT, "noise-suppress plugin: %s", msg);
}

int noise_suppress_load(const char *dir, const char *name, char *const *module_opts) {
	if (!modules)
		modules = g_hash_table_new(g_str_hash, g_str_equal);
	if (g_hash_table_contains(modules, name)) {
		ilog(LOG_ERR, "noise-suppress: module '%s' already loaded", name);
		return -1;
	}

	g_autofree char *file = g_strdup_printf("%s.so", name);
	g_autofree char *path = g_build_filename(dir, file, NULL);
	void *h = dlopen(path, RTLD_NOW | RTLD_LOCAL);
	if (!h) {
		ilog(LOG_ERR, "noise-suppress: failed to load '%s': %s", path, dlerror());
		return -1;
	}
	const struct ns_module_v1 *m = dlsym(h, "ns_module_v1");
	if (!m) {
		ilog(LOG_ERR, "noise-suppress: '%s' has no ns_module_v1 symbol", path);
		goto err;
	}
	if (m->abi_version != NS_ABI_V1) {
		ilog(LOG_ERR, "noise-suppress: '%s' has ABI version %i, need %i", path, m->abi_version, NS_ABI_V1);
		goto err;
	}

	if (m->init) {
		// ponytail: kv strings are borrowed from module_opts, not copied; init() must not keep them
		GPtrArray *kv = g_ptr_array_new();
		size_t nl = strlen(name);
		for (char *const *o = module_opts; o && *o; o++)
			if (!strncmp(*o, name, nl) && (*o)[nl] == '.')
				g_ptr_array_add(kv, *o + nl + 1);
		g_ptr_array_add(kv, NULL);
		int ret = m->init((const char *const *) kv->pdata, ns_log);
		g_ptr_array_free(kv, TRUE);
		if (ret) {
			ilog(LOG_ERR, "noise-suppress: init of module '%s' failed (%i)", name, ret);
			goto err;
		}
	}

	ns_module_t *mod = g_new0(ns_module_t, 1);
	mod->handle = h;
	mod->m = m;
	g_hash_table_insert(modules, g_strdup(name), mod);
	ilog(LOG_INFO, "noise-suppress: loaded module '%s' from '%s'", name, path);
	return 0;

err:
	dlclose(h);
	return -1;
}

ns_module_t *noise_suppress_find(const char *name) {
	if (!name)
		return default_module;
	return modules ? g_hash_table_lookup(modules, name) : NULL;
}

int noise_suppress_set_default(const char *name) {
	ns_module_t *m = noise_suppress_find(name);
	if (!m)
		return -1;
	default_module = m;
	return 0;
}

static bool opt_supported(const struct ns_module_v1 *m, const char *kv) {
	size_t kl = strcspn(kv, "=");
	for (const char *const *o = m->opts; o && *o; o++)
		if (strlen(*o) == kl && !strncmp(*o, kv, kl))
			return true;
	return false;
}

struct noise_suppress *noise_suppress_open(ns_module_t *mod, int rate, const char *const *kv) {
	if (!mod)
		return NULL;
	for (const char *const *o = kv; o && *o; o++)
		if (!opt_supported(mod->m, *o))
			ilog(LOG_WARN | LOG_FLAG_LIMIT, "noise-suppress: module '%s' ignores option '%s'",
					mod->m->name, *o);
	static const char *const none[] = { NULL };
	void *inst = mod->m->open(rate, kv ? kv : none);
	if (!inst)
		return NULL;
	struct noise_suppress *ns = g_new0(struct noise_suppress, 1);
	ns->m = mod->m;
	ns->inst = inst;
	return ns;
}

AVFrame *noise_suppress_frame(struct noise_suppress *ns, AVFrame *frame) {
	if (!ns || !frame)
		return frame;

	bool direct = frame->format == AV_SAMPLE_FMT_S16 && GET_CHANNELS(frame) == 1;
	AVFrame *s16 = frame;
	if (!direct) {
		format_t fmt = { .clockrate = frame->sample_rate, .channels = 1, .format = AV_SAMPLE_FMT_S16 };
		s16 = resample_frame(&ns->to_s16, frame, &fmt);
		if (!s16 || s16->nb_samples != frame->nb_samples) {
			// can't convert 1:1; leave the audio alone
			if (s16 && s16 != frame)
				av_frame_free(&s16);
			return frame;
		}
	}

	// cleaned in place: the decoder may still share the buffer
	if (direct && av_frame_make_writable(frame) < 0)
		return frame;
	ns->m->process(ns->inst, (int16_t *) s16->extended_data[0], s16->nb_samples);
	if (direct)
		return frame;

	format_t back = { .clockrate = frame->sample_rate, .channels = GET_CHANNELS(frame), .format = frame->format };
	AVFrame *out = resample_frame(&ns->from_s16, s16, &back);
	av_frame_free(&s16);
	if (!out)
		return frame;
	out->pts = frame->pts;
	av_frame_free(&frame);
	return out;
}

void noise_suppress_close(struct noise_suppress **p) {
	struct noise_suppress *ns = *p;
	if (!ns)
		return;
	ns->m->close(ns->inst);
	resample_shutdown(&ns->to_s16);
	resample_shutdown(&ns->from_s16);
	g_free(ns);
	*p = NULL;
}

#endif
