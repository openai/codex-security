// Exercise the kernel interfaces directly. Node's networking API does not
// expose raw socket families, ptrace, or process_vm_readv/process_vm_writev.
#define _GNU_SOURCE
#include <errno.h>
#include <linux/netlink.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/ptrace.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <unistd.h>

static void expect(long result, int error, const char *call) {
    if (error == 0 ? result < 0 : result != -1 || errno != error) {
        fprintf(stderr, "%s returned %ld with errno %d, expected %d\n",
                call, result, errno, error);
        exit(EXIT_FAILURE);
    }
}
#define ALLOW(call) expect((call), 0, #call)
#define DENY(call) expect((call), EPERM, #call)

int main(void) {
    ALLOW(socket(AF_INET, SOCK_STREAM, 0));
    int ipv6 = socket(AF_INET6, SOCK_STREAM, 0);
    if (ipv6 != -1 || errno != EAFNOSUPPORT)
        ALLOW(ipv6);
    // The fresh user and network namespaces grant CAP_NET_RAW locally.
    ALLOW(socket(AF_INET, SOCK_RAW, IPPROTO_ICMP));
    DENY(socket(AF_INET, SOCK_PACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0));
    DENY(socket(AF_INET6, SOCK_PACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0));
    DENY(socket(AF_PACKET, SOCK_DGRAM, 0));
    int pair[2];
    ALLOW(socketpair(AF_UNIX, SOCK_STREAM, 0, pair));
    ALLOW(socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE));
    DENY(socket(AF_NETLINK, SOCK_RAW, NETLINK_USERSOCK));
    DENY(socketpair(AF_TIPC, SOCK_SEQPACKET, 0, pair));
    DENY(ptrace(PTRACE_TRACEME, 0, NULL, NULL));
    DENY(process_vm_readv(getpid(), NULL, 0, NULL, 0, 0));
    DENY(process_vm_writev(getpid(), NULL, 0, NULL, 0, 0));
    return EXIT_SUCCESS;
}
