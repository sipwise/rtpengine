#include "socket.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

// two users of the same port, with a TOS value each
static void packet_tos(const char *addr, int level, int recv_opt, int type) {
	sockaddr_t sa;
	assert(sockaddr_parse_any(&sa, addr));

	socket_t rx, a;
	if (!open_socket(&rx, SOCK_DGRAM, 0, &sa) || !open_socket(&a, SOCK_DGRAM, 0, &sa)) {
		printf("%s not available, skipped\n", addr);
		return;
	}
	assert(socket_getsockname(&rx));
	int one = 1;
	assert(setsockopt(rx.fd, level, recv_opt, &one, sizeof(one)) == 0);

	socket_t b = a;
	b.fd = dup(a.fd);
	a.duplicate = b.duplicate = true;
	set_tos(&a, 184);
	set_tos(&b, 0);

	for (unsigned int i = 0; i < 8; i++) {
		if (i == 4)
			set_tos(&b, 136);
		socket_t *s = (i & 1) ? &b : &a;
		struct iovec iov = { .iov_base = "x", .iov_len = 1 };
		ssize_t ret = (i & 2) ? socket_sendto(s, "x", 1, &rx.local)
			: socket_sendiov(s, &iov, 1, &rx.local, NULL);
		assert(ret == 1);

		char buf[16], ctrl[64];
		struct iovec riov = { .iov_base = buf, .iov_len = sizeof(buf) };
		struct msghdr mh = { .msg_iov = &riov, .msg_iovlen = 1,
			.msg_control = ctrl, .msg_controllen = sizeof(ctrl) };
		assert(recvmsg(rx.fd, &mh, 0) == 1); // loopback: is there already
		struct cmsghdr *cm = CMSG_FIRSTHDR(&mh);
		assert(cm && cm->cmsg_level == level && cm->cmsg_type == type);
		int tos = 0;
		memcpy(&tos, CMSG_DATA(cm), cm->cmsg_len - CMSG_LEN(0));
		assert(tos == (int) s->tos);
	}

	close_socket(&rx);
	close_socket(&a);
	close_socket(&b);
}

int main(void) {
	socket_init();
	packet_tos("127.0.0.1", IPPROTO_IP, IP_RECVTOS, IP_TOS);
	packet_tos("::1", IPPROTO_IPV6, IPV6_RECVTCLASS, IPV6_TCLASS);
	printf("ok\n");
	return 0;
}
