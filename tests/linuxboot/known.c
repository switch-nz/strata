/* The processes of a known state, for tests/crosscheck_linuxboot.py: started by its
   init in a virtual machine that exists only for the test. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <fcntl.h>
#include <grp.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

static void *idle(void *x) { for (;;) pause(); return x; }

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
	}
	for (;;)
		pause();
}
