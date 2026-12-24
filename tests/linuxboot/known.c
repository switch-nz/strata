/* The processes of a known state, for tests/crosscheck_linuxboot.py: started by its
   init in a virtual machine that exists only for the test. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <fcntl.h>
#include <grp.h>
#include <net/ethernet.h>
#include <netinet/in.h>
#include <netpacket/packet.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <sched.h>
#include <stddef.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

static void *idle(void *x) { for (;;) pause(); return x; }

static int tcp(int family, int port, struct sockaddr_in6 *a, socklen_t *n)
{
	struct sockaddr_in *b = (void *)a;
	memset(a, 0, sizeof *a);
	a->sin6_family = family;
	a->sin6_port = htons(port);
	if (family == AF_INET6)
		a->sin6_addr = in6addr_loopback;
	else
		b->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	*n = family == AF_INET6 ? sizeof *a : sizeof *b;
	return socket(family, SOCK_STREAM, 0);
}

/* Both ends of a TCP connection over the loopback device. */
static void connected(int family, int port, int end[3])
{
	struct sockaddr_in6 a;
	socklen_t n;
	end[0] = tcp(family, port, &a, &n);
	bind(end[0], (void *)&a, n);
	listen(end[0], 5);
	end[1] = tcp(family, port, &a, &n);
	connect(end[1], (void *)&a, n);
	end[2] = accept(end[0], 0, 0);
}

int main(int argc, char **argv)
{
	const char *what = argc > 1 ? argv[1] : "";
	if (!strcmp(what, "threads")) {
		pthread_t t;
		for (int i = 0; i < 7; i++) {
			pthread_create(&t, 0, idle, 0);
			pthread_setname_np(t, "known-thread");
		}
	} else if (!strcmp(what, "user")) {
		if (setgroups(0, 0) || setresgid(1001, 1002, 1003) ||
		    setresuid(2001, 2002, 2003))
			return 1;
	} else if (!strcmp(what, "deleted")) {
		unlink(argv[0]);
	} else if (!strcmp(what, "renamed")) {
		prctl(PR_SET_NAME, "[kworker/9:9]");
		/* As setproctitle does: over the arguments, no NUL at their end. */
		size_t n = argv[argc - 1] + strlen(argv[argc - 1]) + 1 - argv[0];
		memset(argv[0], 'k', n);
	} else if (!strcmp(what, "folder")) {
		if (chdir("/data/inner/deep"))
			return 1;
	} else if (!strcmp(what, "memory")) {
		/* A program that is in no filesystem, run from memory. */
		char b[65536];
		ssize_t n;
		int from = open("/known", O_RDONLY);
		int to = memfd_create("known memfd", MFD_CLOEXEC);
		while ((n = read(from, b, sizeof b)) > 0)
			if (write(to, b, n) != n)
				return 1;
		argv[1] = "from-memory";
		fexecve(to, argv, environ);
		return 1;
	} else if (!strcmp(what, "noaccess")) {
		/* A page that stays in memory with all access to it gone. */
		char *p = mmap(0, 8192, PROT_READ | PROT_WRITE,
			       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
		strcpy(p, "known page without access");
		mprotect(p, 8192, PROT_NONE);
		printf("NOACCESS %d %lx\n", getpid(), (unsigned long)p);
		fflush(stdout);
	} else if (!strcmp(what, "zombie")) {
		if (!fork())
			_exit(3);
	} else if (!strcmp(what, "brief")) {
		return 0;
	} else if (!strcmp(what, "sockets")) {
		struct sockaddr_in a = {.sin_family = AF_INET,
			.sin_port = htons(4242),
			.sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
		int s = socket(AF_INET, SOCK_STREAM, 0);
		bind(s, (void *)&a, sizeof a);
		listen(s, 5);
		int c = socket(AF_INET, SOCK_STREAM, 0);
		connect(c, (void *)&a, sizeof a);
		accept(s, 0, 0);
		struct sockaddr_in6 b = {.sin6_family = AF_INET6,
			.sin6_port = htons(4243), .sin6_addr = in6addr_loopback};
		int u = socket(AF_INET6, SOCK_DGRAM, 0);
		bind(u, (void *)&b, sizeof b);
		open("/data/inner/deep/held.txt", O_RDONLY);
	} else if (!strcmp(what, "more-sockets")) {
		int end[3];
		connected(AF_INET6, 4244, end);
		/* One closed by this end first, which waits (TIME_WAIT). */
		connected(AF_INET, 4245, end);
		close(end[1]);
		usleep(100000);
		close(end[2]);
		struct sockaddr_in a = {.sin_family = AF_INET,
			.sin_port = htons(4246),
			.sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
		int u = socket(AF_INET, SOCK_DGRAM, 0);
		connect(u, (void *)&a, sizeof a);
		socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
		socket(AF_INET6, SOCK_RAW, IPPROTO_UDPLITE);
		struct sockaddr_ll l = {.sll_family = AF_PACKET,
			.sll_protocol = htons(ETH_P_ALL), .sll_ifindex = 1};
		int p = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
		bind(p, (void *)&l, sizeof l);
		struct sockaddr_un x = {.sun_family = AF_UNIX,
			.sun_path = "/data/known.sock"};
		int s = socket(AF_UNIX, SOCK_STREAM, 0);
		bind(s, (void *)&x, sizeof x);
		listen(s, 5);
		struct sockaddr_un y = {.sun_family = AF_UNIX,
			.sun_path = "\0known abstract"};
		int d = socket(AF_UNIX, SOCK_DGRAM, 0);
		bind(d, (void *)&y, offsetof(struct sockaddr_un, sun_path) + 15);
		int c = socket(AF_UNIX, SOCK_STREAM, 0);
		connect(c, (void *)&x, sizeof x);
		accept(s, 0, 0);
		/* Never bound, so in no table: only the process shows it. */
		socket(AF_INET, SOCK_STREAM, 0);
	} else if (!strcmp(what, "files")) {
		int ends[2];
		pipe(ends);
		eventfd(0, 0);
		epoll_create1(0);
		memfd_create("known memfd", 0);
		int f = open("/data/known.txt", O_RDWR | O_CREAT, 0600);
		write(f, "known content", 13);
		lseek(f, 5, SEEK_SET);
		f = open("/data/unlinked.txt", O_WRONLY | O_CREAT | O_APPEND, 0600);
		write(f, "gone", 4);
		unlink("/data/unlinked.txt");
		open("/data/inner", O_RDONLY | O_DIRECTORY);
		open("/proc/self/ns/net", O_RDONLY);
		open("/data", O_PATH);
		/* A number that makes the kernel enlarge the table. */
		dup2(f, 900);
	} else if (!strcmp(what, "netns")) {
		struct sockaddr_in a = {.sin_family = AF_INET,
			.sin_port = htons(4247)};
		unshare(CLONE_NEWNET);
		int s = socket(AF_INET, SOCK_STREAM, 0);
		bind(s, (void *)&a, sizeof a);
		listen(s, 5);
	}
	for (;;)
		pause();
}
