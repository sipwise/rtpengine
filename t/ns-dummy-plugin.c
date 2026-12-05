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
