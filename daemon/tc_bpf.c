/* Kept apart from tc_offload.c: linux/bpf.h and pcap/bpf.h (via call.h) both define struct bpf_insn. */
#include "tc_bpf.h"

#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#include "log_d.h"

#include "ebpf/rtpengine_tc.h"

/* Distinctive filter id so we do not collide with common handle=1 demos. */
#define RTPE_TC_HANDLE    0x72740001
#define RTPE_TC_PRIORITY  200

static struct bpf_object *tc_obj;
static int prog_fd = -1;
static int flows_fd = -1;

static int libbpf_print(enum libbpf_print_level level, const char *fmt, va_list ap) {
	if (level >= LIBBPF_DEBUG)
		return 0;
	char buf[512];
	vsnprintf(buf, sizeof(buf), fmt, ap);
	ilog(LOG_DEBUG, "libbpf: %s", buf);
	return 0;
}

bool tc_bpf_open(const char *path) {
	libbpf_set_print(libbpf_print);

	tc_obj = bpf_object__open_file(path, NULL);
	if (!tc_obj || libbpf_get_error(tc_obj)) {
		ilog(LOG_ERR, "TC offload: cannot open BPF object '%s': %s",
				path, strerror(errno));
		tc_obj = NULL;
		return false;
	}
	int err = bpf_object__load(tc_obj);
	if (err) {
		ilog(LOG_ERR, "TC offload: bpf_object__load: %s", strerror(-err));
		tc_bpf_close();
		return false;
	}

	struct bpf_program *prog = bpf_object__find_program_by_name(tc_obj, "rtpengine_tc_ingress");
	if (!prog) {
		ilog(LOG_ERR, "TC offload: program rtpengine_tc_ingress not found");
		tc_bpf_close();
		return false;
	}
	struct bpf_map *map = bpf_object__find_map_by_name(tc_obj, "flows");
	if (!map) {
		ilog(LOG_ERR, "TC offload: map 'flows' missing");
		tc_bpf_close();
		return false;
	}
	prog_fd = bpf_program__fd(prog);
	flows_fd = bpf_map__fd(map);
	return true;
}

void tc_bpf_close(void) {
	if (tc_obj)
		bpf_object__close(tc_obj);
	tc_obj = NULL;
	prog_fd = -1;
	flows_fd = -1;
}

bool tc_bpf_attach(int ifindex, const char *ifname) {
	LIBBPF_OPTS(bpf_tc_hook, hook,
		.ifindex = ifindex,
		.attach_point = BPF_TC_INGRESS,
	);
	int err = bpf_tc_hook_create(&hook);
	if (err && err != -EEXIST) {
		ilog(LOG_ERR, "TC offload: bpf_tc_hook_create(%s): %s", ifname, strerror(-err));
		return false;
	}

	LIBBPF_OPTS(bpf_tc_opts, opts,
		.handle = RTPE_TC_HANDLE,
		.priority = RTPE_TC_PRIORITY,
		.prog_fd = prog_fd,
	);
	err = bpf_tc_attach(&hook, &opts);
	if (err == -EEXIST) {
		/* Stale filter from a previous run — replace by detach + attach. */
		tc_bpf_detach(ifindex);
		err = bpf_tc_attach(&hook, &opts);
	}
	if (err) {
		ilog(LOG_ERR, "TC offload: bpf_tc_attach(%s): %s", ifname, strerror(-err));
		return false;
	}
	return true;
}

void tc_bpf_detach(int ifindex) {
	LIBBPF_OPTS(bpf_tc_hook, hook,
		.ifindex = ifindex,
		.attach_point = BPF_TC_INGRESS,
	);
	LIBBPF_OPTS(bpf_tc_opts, opts,
		.handle = RTPE_TC_HANDLE,
		.priority = RTPE_TC_PRIORITY,
	);
	/* Only detach our filter — do not destroy clsact (may be shared). */
	bpf_tc_detach(&hook, &opts);
}

bool tc_bpf_flow_update(const struct rtpengine_tc_key *key, const struct rtpengine_tc_flow *flow) {
	if (bpf_map_update_elem(flows_fd, key, flow, BPF_ANY)) {
		ilog(LOG_WARNING, "TC offload: map update failed: %s", strerror(errno));
		return false;
	}
	return true;
}

bool tc_bpf_flow_lookup(const struct rtpengine_tc_key *key, struct rtpengine_tc_flow *flow) {
	return !bpf_map_lookup_elem(flows_fd, key, flow);
}

void tc_bpf_flow_delete(const struct rtpengine_tc_key *key) {
	bpf_map_delete_elem(flows_fd, key);
}
