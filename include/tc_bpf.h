#ifndef RTPE_TC_BPF_H_
#define RTPE_TC_BPF_H_

#include <stdbool.h>

struct rtpengine_tc_key;
struct rtpengine_tc_flow;

bool tc_bpf_open(const char *path);
void tc_bpf_close(void);
bool tc_bpf_attach(int ifindex, const char *ifname);
void tc_bpf_detach(int ifindex);
bool tc_bpf_flow_update(const struct rtpengine_tc_key *key, const struct rtpengine_tc_flow *flow);
bool tc_bpf_flow_lookup(const struct rtpengine_tc_key *key, struct rtpengine_tc_flow *flow);
void tc_bpf_flow_delete(const struct rtpengine_tc_key *key);

#endif
