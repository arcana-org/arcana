/*-
 * SPDX-License-Identifier: BSD-2-Clause
 */

/*
 * A VICI peer on the ATF case's own ./charon.sock. In the default mode,
 * accept exactly one registration per event per connection. Never log
 * arbitrary client bytes. The case triggers writes by creating files.
 */
#include <sys/param.h>
#include <sys/endian.h>
#include <sys/socket.h>
#include <sys/un.h>

#include <err.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

enum { EVENT_REGISTER = 3, EVENT_CONFIRM = 5, EVENT = 7 };

static const char *const events[] = {
	"ike-updown", "ike-rekey", "ike-update", "child-updown", "child-rekey"
};

static void
send_all(int fd, const uint8_t *buf, size_t len)
{
	ssize_t n;

	while (len != 0) {
		n = send(fd, buf, len, MSG_NOSIGNAL);
		if (n <= 0)
			err(1, "send");
		buf += n;
		len -= (size_t)n;
	}
}

static void
subscribe(int fd, unsigned session)
{
	static const uint8_t confirm[] = { 0, 0, 0, 1, EVENT_CONFIRM };
	bool seen[nitems(events)] = { false };
	uint8_t buf[64];
	uint32_t len;
	size_t i, n;

	for (n = 0; n < nitems(events); n++) {
		if (recv(fd, buf, 4, MSG_WAITALL) != 4)
			errx(1, "missing registration header");
		len = be32dec(buf);
		if (len < 3 || len > sizeof(buf) ||
		    recv(fd, buf, len, MSG_WAITALL) != (ssize_t)len ||
		    buf[0] != EVENT_REGISTER || buf[1] != len - 2)
			errx(1, "expected only event registrations");
		for (i = 0; i < nitems(events); i++)
			if (strlen(events[i]) == buf[1] &&
			    memcmp(buf + 2, events[i], buf[1]) == 0)
				break;
		if (i == nitems(events) || seen[i])
			errx(1, "unknown or duplicate subscription");
		seen[i] = true;
		printf("register %u %s\n", session, events[i]);
		send_all(fd, confirm, sizeof(confirm));
	}
	printf("subscribed %u %zu\n", session, n);
}

/* Two VICI key/value elements inside an IKE section. Neither value is
 * authoritative. The actual tunnel endpoint comes from the SA fixture. */
static size_t
event_frame(uint8_t *buf, const char *name)
{
	static const uint8_t body[] =
	    "\001\004edge"
	    "\003\013remote-host\000\014203.0.113.99"
	    "\003\011remote-id\000\024fixture-private-vici"
	    "\002";
	size_t n, len;

	n = strlen(name);
	len = 2 + n + sizeof(body) - 1;
	be32enc(buf, (uint32_t)len);
	buf[4] = EVENT;
	buf[5] = (uint8_t)n;
	memcpy(buf + 6, name, n);
	memcpy(buf + 6 + n, body, sizeof(body) - 1);
	return (4 + len);
}

static bool
trigger(const char *path)
{

	if (unlink(path) == 0)
		return (true);
	if (errno != ENOENT)
		err(1, "%s", path);
	return (false);
}

static void
serve(int fd, unsigned session)
{
	struct pollfd pfd = { .fd = fd, .events = POLLIN };
	uint8_t buf[1024];
	size_t i, len;
	bool held, invalid;
	int n;

	subscribe(fd, session);
	held = invalid = false;
	len = 0;
	for (;;) {
		if ((n = poll(&pfd, 1, 30)) < 0)
			err(1, "poll");
		if (n != 0) {
			if (recv(fd, buf, 1, 0) > 0)
				errx(1, "unexpected request after registration");
			printf("closed %u\n", session);
			return;
		}
		if (invalid)
			continue;	/* the client must close the stream */
		if (held) {
			if (trigger("vici.finish")) {
				send_all(fd, buf + len - 1, 1);
				printf("complete %u\n", session);
				held = false;
			}
		} else if (trigger("vici.fragment")) {
			len = event_frame(buf, "ike-update");
			send_all(fd, buf, 2);
			usleep(30000);
			send_all(fd, buf + 2, len - 3);
			held = true;
			printf("partial %u\n", session);
		} else if (trigger("vici.burst")) {
			len = 0;
			for (i = 0; i < nitems(events); i++)
				len += event_frame(buf + len, events[i]);
			send_all(fd, buf, len);
			printf("burst %u\n", session);
		} else if (trigger("vici.drop")) {
			printf("drop %u\n", session);
			return;
		} else if (trigger("vici.bad")) {
			be32enc(buf, UINT32_MAX);
			send_all(fd, buf, 4);
			invalid = true;
			printf("oversized %u\n", session);
		}
	}
}

/*
 * A stand-in for the scope helper.  Only the named test VNET is eligible.
 * Changing directory simulates attachment before lookup. There is no
 * jail syscall in this process, even without the daemon's test preload.
 */
static int
scoped(char **argv)
{
	struct sockaddr_un sun = { .sun_family = AF_UNIX };
	struct msghdr msg = { 0 };
	struct cmsghdr *cm;
	struct iovec iov;
	union {
		struct cmsghdr hdr;
		char bytes[CMSG_SPACE(sizeof(int))];
	} control = { 0 };
	char dir[MAXPATHLEN], row[MAXPATHLEN + 32], want[sizeof(row)], one;
	FILE *fp, *log;
	int dfd, fd;

	if (strcmp(argv[1], "--scope-helper") != 0 ||
	    strcmp(argv[2], "4") != 0 ||
	    strcmp(argv[3], "ipsec-event-socket") != 0 ||
	    getcwd(dir, sizeof(dir)) == NULL)
		return (1);
	snprintf(want, sizeof(want), "%s/charon.sock", dir);
	if (strcmp(argv[4], want) != 0 || (fp = fopen("jails", "r")) == NULL)
		return (1);
	snprintf(want, sizeof(want), "vpn 4 new %s/vpn\n", dir);
	if (fgets(row, sizeof(row), fp) == NULL || strcmp(row, want) != 0)
		return (1);
	fclose(fp);
	if ((log = fopen("vici.attach", "a")) == NULL)
		return (1);
	if (access("deny-attach", F_OK) == 0) {
		fputs("denied 4\n", log);
		fclose(log);
		return (1);
	}
	dfd = open("vpn", O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
	if (dfd == -1 || fchdir(dfd) != 0)
		return (1);
	close(dfd);
	fputs("attached 4\n", log);
	fclose(log);
	strlcpy(sun.sun_path, "charon.sock", sizeof(sun.sun_path));
	sun.sun_len = SUN_LEN(&sun);
	fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0);
	if (fd == -1 || connect(fd, (struct sockaddr *)&sun, sun.sun_len) != 0)
		return (1);
	one = '1';
	iov.iov_base = &one;
	iov.iov_len = 1;
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;
	msg.msg_control = control.bytes;
	msg.msg_controllen = sizeof(control.bytes);
	cm = CMSG_FIRSTHDR(&msg);
	cm->cmsg_level = SOL_SOCKET;
	cm->cmsg_type = SCM_RIGHTS;
	cm->cmsg_len = CMSG_LEN(sizeof(fd));
	memcpy(CMSG_DATA(cm), &fd, sizeof(fd));
	return (sendmsg(STDOUT_FILENO, &msg, MSG_NOSIGNAL) == 1 ? 0 : 1);
}

/*
 * Observe the native swanctl loader on the fixture socket only. Advertise
 * an empty inventory and accept only the two synthetic parent names.
 */
static void
loader(int fd)
{
	static const uint8_t empty[] = "\001\004\005conns\006";
	static const uint8_t ok[] = "\001\003\007success\000\003yes";
	static const uint8_t get[] = "\000\011get-conns";
	static const uint8_t load[] = "\000\011load-conn\001";
	uint8_t buf[8192], header[4];
	const uint8_t *reply;
	size_t len, n;
	ssize_t got;

	while ((got = recv(fd, header, 4, MSG_WAITALL)) != 0) {
		if (got != 4 || (len = be32dec(header)) > sizeof(buf) ||
		    recv(fd, buf, len, MSG_WAITALL) != (ssize_t)len)
			errx(1, "invalid loader frame");
		if (len == sizeof(get) - 1 && memcmp(buf, get, len) == 0) {
			reply = empty;
			n = sizeof(empty) - 1;
		} else {
			if (len < sizeof(load) || memcmp(buf, load,
			    sizeof(load) - 1) != 0)
				errx(1, "unexpected loader command");
			if (len >= sizeof(load) + 4 &&
			    memcmp(buf + sizeof(load) - 1, "\004edge", 5) == 0)
				puts("edge");
			else if (len >= sizeof(load) + 7 &&
			    memcmp(buf + sizeof(load) - 1, "\007transit", 8) == 0)
				puts("transit");
			else
				errx(1, "unexpected loader parent");
			reply = ok;
			n = sizeof(ok) - 1;
		}
		be32enc(header, n);
		send_all(fd, header, 4);
		send_all(fd, reply, n);
	}
}

int
main(int argc, char **argv)
{
	struct sockaddr_un sun = { .sun_family = AF_UNIX };
	unsigned session;
	int fd, listener;

	if (argc == 5)
		return (scoped(argv));
	if (argc != 1 && (argc != 2 || strcmp(argv[1], "--loader") != 0))
		return (2);
	setlinebuf(stdout);
	strlcpy(sun.sun_path, "charon.sock", sizeof(sun.sun_path));
	sun.sun_len = SUN_LEN(&sun);
	if ((listener = socket(AF_UNIX, SOCK_STREAM, 0)) == -1 ||
	    bind(listener, (struct sockaddr *)&sun, sun.sun_len) == -1 ||
	    listen(listener, 1) == -1)
		err(1, "listen on fixture socket");
	puts("ready");
	for (session = 1; ; session++) {
		if ((fd = accept(listener, NULL, NULL)) == -1)
			err(1, "accept");
		if (argc == 2) {
			loader(fd);
			close(fd);
			return (0);
		}
		serve(fd, session);
		close(fd);
	}
}
