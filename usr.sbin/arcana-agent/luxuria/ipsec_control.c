/*-
 * SPDX-License-Identifier: BSD-2-Clause
 */

/* Single-request VICI streams for a dedicated transit parent. */
#include <sys/param.h>
#include <sys/endian.h>
#include <sys/proc.h>
#include <sys/socket.h>
#include <sys/sysctl.h>
#include <sys/ucred.h>
#include <sys/un.h>
#include <sys/user.h>

#include <errno.h>
#include <inttypes.h>
#include <libutil.h>
#include <limits.h>
#include <poll.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "agent.h"
#include "ipsec_control.h"
#include "ipsec_socket.h"

#define	VICI_DEADLINE_SEC	16
#define	VICI_COMMAND_WAIT	"10000"
#define	VICI_REPLY_MAX		4096

#define	VICI_CMD_REQUEST	0
#define	VICI_CMD_RESPONSE	1
#define	VICI_EVENT_REGISTER	3
#define	VICI_EVENT_CONFIRM	5
#define	VICI_EVENT		7

#define	VICI_LIST_FRAME_MAX	(128 * 1024)
#define	VICI_LIST_BYTES_MAX	(2 * 1024 * 1024)
#define	VICI_LIST_EVENTS_MAX	2048
#define	VICI_LIST_ELEMENTS_MAX	32768

#define	VICI_SECTION_START	1
#define	VICI_SECTION_END	2
#define	VICI_KEY_VALUE		3
#define	VICI_LIST_START		4
#define	VICI_LIST_ITEM		5
#define	VICI_LIST_END		6

struct vici_packet {
	uint8_t	data[1024];	/* Includes the four-byte length. */
	size_t	len;
	bool	overflow;
};

int
ipsec_control_jid(struct work *w)
{
	struct jinfo		 ji;
	struct kinfo_proc	*kp;
	size_t			 len;
	int			 jid, vnet;

	if (w->jail != NULL) {
		if (w->jid <= 0 || w->jroot == NULL ||
		    jail_named(w, w->jail, &ji) != w->jid || !ji.vnet ||
		    ji.path == NULL || strcmp(ji.path, w->jroot) != 0)
			return (-1);
		return (w->jid);
	}
	if (w->jid != 0 || w->jroot != NULL ||
	    (kp = kinfo_getproc(getpid())) == NULL)
		return (-1);
	jid = kp->ki_jid;
	free(kp);
	/* A local agent can be in a jail. Refuse a shared network stack. */
	if (jid != 0) {
		len = sizeof(vnet);
		if (sysctlbyname("security.jail.vnet", &vnet, &len, NULL, 0) ==
		    -1 || len != sizeof(vnet) || vnet != 1)
			return (-1);
	}
	return (jid);
}

static bool
vici_peer(int fd, int jid, struct ipsec_daemon *daemon)
{
	struct kinfo_proc	*kp;
	struct xucred		 cred;
	socklen_t		 len;
	bool			 match;

	len = sizeof(cred);
	if (getsockopt(fd, SOL_LOCAL, LOCAL_PEERCRED, &cred, &len) == -1 ||
	    len != sizeof(cred) || cred.cr_version != XUCRED_VERSION ||
	    cred.cr_uid != 0 || cred.cr_pid <= 1 ||
	    (kp = kinfo_getproc(cred.cr_pid)) == NULL)
		return (false);
	match = kp->ki_pid == cred.cr_pid && kp->ki_jid == jid &&
	    kp->ki_uid == cred.cr_uid && kp->ki_stat != SZOMB &&
	    kp->ki_start.tv_sec > 0 && kp->ki_start.tv_usec >= 0 &&
	    kp->ki_start.tv_usec < 1000000 &&
	    memcmp(kp->ki_comm, "charon", sizeof("charon")) == 0;
	if (match) {
		daemon->pid = kp->ki_pid;
		daemon->start = kp->ki_start;
	}
	free(kp);
	return (match);
}

static int
vici_connect(struct work *w, struct ipsec_daemon *daemon)
{
	int fd, jid;

	if (opts.ipsec_vici == NULL || opts.ipsec_vici[0] != '/' ||
	    (jid = ipsec_control_jid(w)) < 0 ||
	    (fd = ipsec_event_socket(w->jid, opts.ipsec_vici)) == -1)
		return (-1);
	if (!vici_peer(fd, jid, daemon) || ipsec_control_jid(w) != jid) {
		close(fd);
		return (-1);
	}
	return (fd);
}

bool
ipsec_daemon_read(struct work *w, struct ipsec_daemon *out)
{
	struct ipsec_daemon daemon;
	int fd;

	if (out == NULL || (fd = vici_connect(w, &daemon)) == -1)
		return (false);
	close(fd);
	*out = daemon;
	return (true);
}

bool
ipsec_daemon_same(const struct ipsec_daemon *a, const struct ipsec_daemon *b)
{

	return (a != NULL && b != NULL && a->pid > 1 && a->pid == b->pid &&
	    timercmp(&a->start, &b->start, ==));
}

static void
vici_append(struct vici_packet *p, const void *data, size_t len)
{

	if (len > sizeof(p->data) - p->len) {
		p->overflow = true;
		return;
	}
	memcpy(p->data + p->len, data, len);
	p->len += len;
}

static void
vici_name(struct vici_packet *p, uint8_t type, const char *name)
{
	uint8_t	hdr[2];
	size_t	len;

	len = strlen(name);
	if (len > UINT8_MAX) {
		p->overflow = true;
		return;
	}
	hdr[0] = type;
	hdr[1] = (uint8_t)len;
	vici_append(p, hdr, sizeof(hdr));
	vici_append(p, name, len);
}

static void
vici_value(struct vici_packet *p, const char *value)
{
	uint8_t	hdr[2];
	size_t	len;

	len = strlen(value);
	if (len > UINT16_MAX) {
		p->overflow = true;
		return;
	}
	be16enc(hdr, (uint16_t)len);
	vici_append(p, hdr, sizeof(hdr));
	vici_append(p, value, len);
}

static void
vici_key(struct vici_packet *p, const char *name, const char *value)
{

	vici_name(p, VICI_KEY_VALUE, name);
	vici_value(p, value);
}

static void
vici_list(struct vici_packet *p, const char *name, const char *first,
    const char *second)
{
	const uint8_t	item = VICI_LIST_ITEM, end = VICI_LIST_END;

	vici_name(p, VICI_LIST_START, name);
	vici_append(p, &item, sizeof(item));
	vici_value(p, first);
	if (second != NULL) {
		vici_append(p, &item, sizeof(item));
		vici_value(p, second);
	}
	vici_append(p, &end, sizeof(end));
}

static void
vici_auth(struct vici_packet *p, const char *side, const char *id)
{
	const uint8_t end = VICI_SECTION_END;

	vici_name(p, VICI_SECTION_START, side);
	vici_key(p, "auth", "pubkey");
	vici_key(p, "id", id);
	vici_append(p, &end, sizeof(end));
}

static void
vici_load(struct vici_packet *p, const struct arc_job_spec *sp)
{
	const uint8_t ends[] = {
		VICI_SECTION_END, VICI_SECTION_END, VICI_SECTION_END,
	};
	char reqid[sizeof("16383")];

	snprintf(reqid, sizeof(reqid), "%u", sp->reqid);
	vici_name(p, VICI_SECTION_START, sp->conn);
	vici_key(p, "version", "2");
	vici_key(p, "unique", "keep");
	vici_list(p, "local_addrs", sp->tunnel_local, NULL);
	vici_list(p, "remote_addrs", sp->tunnel_remote, NULL);
	vici_auth(p, "local", sp->local_id);
	vici_auth(p, "remote", sp->remote_id);
	vici_name(p, VICI_SECTION_START, "children");
	vici_name(p, VICI_SECTION_START, sp->child);
	vici_key(p, "mode", "tunnel");
	vici_key(p, "policies", "no");
	vici_key(p, "reqid", reqid);
	vici_key(p, "start_action", "none");
	vici_list(p, "local_ts", "0.0.0.0/0", "::/0");
	vici_list(p, "remote_ts", "0.0.0.0/0", "::/0");
	vici_append(p, ends, sizeof(ends));
}

static bool
vici_request(struct vici_packet *p, const struct arc_job_spec *sp,
    enum ipsec_control_action action, uint32_t ike)
{
	char id[sizeof("2147483647")];

	p->len = sizeof(uint32_t);
	p->overflow = false;
	if (action != IPSEC_TERMINATE && ike != 0)
		return (false);
	switch (action) {
	case IPSEC_LOAD:
		vici_name(p, VICI_CMD_REQUEST, "load-conn");
		vici_load(p, sp);
		break;
	case IPSEC_UNLOAD:
		vici_name(p, VICI_CMD_REQUEST, "unload-conn");
		vici_key(p, "name", sp->conn);
		break;
	case IPSEC_INITIATE:
		if (strcmp(sp->tunnel_remote, "%any") == 0)
			return (false);
		vici_name(p, VICI_CMD_REQUEST, "initiate");
		vici_key(p, "ike", sp->conn);
		vici_key(p, "child", sp->child);
		vici_key(p, "timeout", VICI_COMMAND_WAIT);
		break;
	case IPSEC_TERMINATE:
		if (ike == 0 || ike > INT_MAX)
			return (false);
		snprintf(id, sizeof(id), "%" PRIu32, ike);
		vici_name(p, VICI_CMD_REQUEST, "terminate");
		vici_key(p, "ike-id", id);
		vici_key(p, "timeout", VICI_COMMAND_WAIT);
		break;
	default:
		return (false);
	}
	if (p->overflow)
		return (false);
	be32enc(p->data, (uint32_t)(p->len - sizeof(uint32_t)));
	return (true);
}

static bool
vici_equal(const uint8_t *p, size_t len, const char *text)
{

	return (len == strlen(text) && memcmp(p, text, len) == 0);
}

static bool
vici_count(const uint8_t *p, size_t len)
{
	static const char max[] = "4294967295";
	size_t i;

	if (len == 0 || len >= sizeof(max) || (len > 1 && p[0] == '0'))
		return (false);
	for (i = 0; i < len; i++)
		if (p[i] < '0' || p[i] > '9')
			return (false);
	return (len < sizeof(max) - 1 || memcmp(p, max, len) <= 0);
}

static enum ipsec_control_result
vici_response(const uint8_t *p, size_t len, enum ipsec_control_action action)
{
	enum { SUCCESS = 1, ERRMSG = 2, MATCHES = 4, TERMINATED = 8 };
	const uint8_t	*key, *value;
	size_t		 keylen, valuelen;
	unsigned int	 field, seen, one;
	bool		 success;

	if (len == 0 || p[0] != VICI_CMD_RESPONSE)
		return (IPSEC_CONTROL_UNKNOWN);
	p++;
	len--;
	seen = one = 0;
	success = false;
	while (len != 0) {
		if (len < 4 || p[0] != VICI_KEY_VALUE || p[1] == 0 ||
		    p[1] > len - 4)
			return (IPSEC_CONTROL_UNKNOWN);
		keylen = p[1];
		key = p + 2;
		valuelen = be16dec(key + keylen);
		value = key + keylen + 2;
		len -= 4 + keylen;
		if (valuelen > len)
			return (IPSEC_CONTROL_UNKNOWN);
		if (vici_equal(key, keylen, "success")) {
			field = SUCCESS;
			success = vici_equal(value, valuelen, "yes");
			if (!success && !vici_equal(value, valuelen, "no"))
				return (IPSEC_CONTROL_UNKNOWN);
		} else if (vici_equal(key, keylen, "errmsg"))
			field = ERRMSG;
		else if (action == IPSEC_TERMINATE && vici_equal(key, keylen,
		    "matches"))
			field = MATCHES;
		else if (action == IPSEC_TERMINATE && vici_equal(key, keylen,
		    "terminated"))
			field = TERMINATED;
		else
			return (IPSEC_CONTROL_UNKNOWN);
		if ((seen & field) != 0)
			return (IPSEC_CONTROL_UNKNOWN);
		if (field == MATCHES || field == TERMINATED) {
			if (!vici_count(value, valuelen))
				return (IPSEC_CONTROL_UNKNOWN);
			if (vici_equal(value, valuelen, "1"))
				one |= field;
		}
		seen |= field;
		p = value + valuelen;
		len -= valuelen;
	}
	if ((seen & SUCCESS) == 0)
		return (IPSEC_CONTROL_UNKNOWN);
	if (!success)
		return (IPSEC_CONTROL_REJECTED);
	if ((seen & ERRMSG) != 0 ||
	    (action == IPSEC_TERMINATE && one != (MATCHES | TERMINATED)))
		return (IPSEC_CONTROL_UNKNOWN);
	return (IPSEC_CONTROL_OK);
}

static bool
vici_remaining(const struct timespec *deadline, struct timespec *left)
{
	struct timespec now;

	if (clock_gettime(CLOCK_MONOTONIC, &now) == -1 ||
	    timespeccmp(&now, deadline, >=))
		return (false);
	timespecsub(deadline, &now, left);
	return (true);
}

static bool
vici_transfer(int fd, short events, uint8_t *data, size_t len,
    const struct timespec *deadline, size_t *done)
{
	struct timespec	left;
	struct pollfd	pfd = { .fd = fd, .events = events };
	ssize_t		n;
	int		ready;

	*done = 0;
	while (*done < len && vici_remaining(deadline, &left)) {
		if (events == POLLOUT)
			n = send(fd, data + *done, len - *done,
			    MSG_DONTWAIT | MSG_NOSIGNAL);
		else
			n = recv(fd, data + *done, len - *done, MSG_DONTWAIT);
		if (n > 0)
			*done += (size_t)n;
		else if (n == 0)
			return (false);
		else if (errno == EAGAIN || errno == EWOULDBLOCK) {
			if (!vici_remaining(deadline, &left))
				return (false);
			ready = ppoll(&pfd, 1, &left, NULL);
			if (ready == -1 && errno == EINTR)
				continue;
			if (ready != 1 || (pfd.revents & events) == 0)
				return (false);
		} else if (errno != EINTR)
			return (false);
	}
	return (*done == len);
}

static enum ipsec_control_result
vici_exchange(int fd, struct vici_packet *p, enum ipsec_control_action action,
    const struct timespec *deadline)
{
	enum ipsec_control_result	result;
	uint8_t				header[4], reply[VICI_REPLY_MAX];
	size_t				done, len;

	if (!vici_transfer(fd, POLLOUT, p->data, p->len, deadline, &done))
		return (done == 0 ? IPSEC_CONTROL_UNSENT : IPSEC_CONTROL_UNKNOWN);
	if (!vici_transfer(fd, POLLIN, header, sizeof(header), deadline, &done))
		return (IPSEC_CONTROL_UNKNOWN);
	len = be32dec(header);
	if (len == 0 || len > sizeof(reply))
		return (IPSEC_CONTROL_UNKNOWN);
	result = vici_transfer(fd, POLLIN, reply, len, deadline, &done) ?
	    vici_response(reply, len, action) : IPSEC_CONTROL_UNKNOWN;
	explicit_bzero(reply, len);
	return (result);
}

enum ipsec_control_result
ipsec_control(struct work *w, const struct arc_job_spec *sp,
    enum ipsec_control_action action, uint32_t ike,
    const struct ipsec_daemon *expected)
{
	enum ipsec_control_result	 result;
	struct ipsec_daemon		 daemon;
	struct vici_packet		 packet;
	struct timespec			 deadline;
	const char			*jail;
	int				 fd;

	if (w->dry || sp == NULL || expected == NULL || expected->pid <= 1 ||
	    sp->kind != ARC_JOB_KIND_IPSEC || !sp->safe || sp->verb == NULL ||
	    strcmp(sp->verb, "route-transit") != 0 || ipsec_check(sp) != NULL)
		return (IPSEC_CONTROL_UNSENT);
	jail = sp->jail;
	if (jail != NULL && jail[0] == '\0')
		jail = NULL;
	if ((jail == NULL) != (w->jail == NULL) ||
	    (jail != NULL && strcmp(jail, w->jail) != 0) ||
	    !vici_request(&packet, sp, action, ike) ||
	    clock_gettime(CLOCK_MONOTONIC, &deadline) == -1)
		return (IPSEC_CONTROL_UNSENT);
	deadline.tv_sec += VICI_DEADLINE_SEC;
	if ((fd = vici_connect(w, &daemon)) == -1)
		return (IPSEC_CONTROL_UNSENT);
	result = ipsec_daemon_same(&daemon, expected) ?
	    vici_exchange(fd, &packet, action, &deadline) : IPSEC_CONTROL_UNSENT;
	close(fd);
	return (result);
}

struct vici_listing {
	const char	*option;
	const char	*command;
	const char	*event;
	const char	*children;
};

static const struct vici_listing *
vici_listing(const char *what)
{
	static const struct vici_listing commands[] = {
		{ "--list-conns", "list-conns", "list-conn", "children" },
		{ "--list-sas", "list-sas", "list-sa", "child-sas" },
		{ "--list-pols", "list-policies", "list-policy", "children" },
	};
	size_t i;

	for (i = 0; what != NULL && i < nitems(commands); i++)
		if (strcmp(what, commands[i].option) == 0)
			return (&commands[i]);
	return (NULL);
}

static bool
vici_list_send(int fd, uint8_t type, const char *name,
    const struct timespec *deadline)
{
	struct vici_packet	packet = { .len = sizeof(uint32_t) };
	size_t			done;

	vici_name(&packet, type, name);
	be32enc(packet.data, (uint32_t)(packet.len - sizeof(uint32_t)));
	return (!packet.overflow && vici_transfer(fd, POLLOUT, packet.data,
	    packet.len, deadline, &done));
}

static size_t
vici_list_frame(int fd, uint8_t *buf, size_t cap,
    const struct timespec *deadline)
{
	uint8_t	header[4];
	size_t	done, len;

	if (!vici_transfer(fd, POLLIN, header, sizeof(header), deadline, &done))
		return (0);
	len = be32dec(header);
	if (len == 0 || len > cap)
		return (0);
	if (!vici_transfer(fd, POLLIN, buf, len, deadline, &done)) {
		explicit_bzero(buf, done);
		return (0);
	}
	return (len);
}

struct vici_message {
	const uint8_t	*p;
	size_t		left;
};

static const uint8_t *
vici_take(struct vici_message *msg, size_t len)
{
	const uint8_t *p;

	if (msg->left < len)
		return (NULL);
	p = msg->p;
	msg->p += len;
	msg->left -= len;
	return (p);
}

static bool
vici_text(const uint8_t *p, size_t len)
{
	size_t i;

	if (p == NULL || (len > 0 && p[len - 1] == ' '))
		return (false);
	for (i = 0; i < len; i++)
		if (p[i] < ' ' || p[i] > '~')
			return (false);
	return (true);
}

/* Keep numbers and string fields as the existing inventory reader does. */
static ucl_object_t *
vici_scalar(struct vici_message *msg, const char *key)
{
	const uint8_t	*p;
	size_t		 len, i;
	int64_t		 value;

	if ((p = vici_take(msg, 2)) == NULL)
		return (NULL);
	len = be16dec(p);
	if ((p = vici_take(msg, len)) == NULL || !vici_text(p, len))
		return (NULL);
	if (key == NULL && (len == 0 || p[0] == ' '))
		return (NULL);
	if (key != NULL && len > 0 && len < 19 &&
	    strstr(key, "spi") == NULL && strcmp(key, "name") != 0 &&
	    strcmp(key, "child") != 0 && strcmp(key, "ike") != 0 &&
	    strcmp(key, "id") != 0 && strcmp(key, "local-id") != 0 &&
	    strcmp(key, "remote-id") != 0) {
		value = 0;
		for (i = 0; i < len && p[i] >= '0' && p[i] <= '9'; i++)
			value = value * 10 + (p[i] - '0');
		if (i == len)
			return (ucl_object_fromint(value));
	}
	return (len == 0 ? ucl_object_fromstring("") :
	    ucl_object_fromlstring((const char *)p, len));
}

static bool
vici_insert(ucl_object_t *obj, ucl_object_t *value, const char *key)
{

	if (value == NULL)
		return (false);
	if (ucl_object_insert_key(obj, value, key, 0, true))
		return (true);
	ucl_object_unref(value);
	return (false);
}

static bool
vici_array_add(ucl_object_t *arr, ucl_object_t *value)
{

	if (value == NULL)
		return (false);
	if (ucl_array_append(arr, value))
		return (true);
	ucl_object_unref(value);
	return (false);
}

/* An event contains named sections. Parse bytes directly, without
 * letting names or values form tokens in a textual rendering. */
static ucl_object_t *
vici_parse(const uint8_t *data, size_t len, size_t *budget)
{
	struct vici_message	 msg = { .p = data, .left = len };
	ucl_object_t		*stack[16], *parent, *list, *value;
	const uint8_t		*p;
	char			 key[UINT8_MAX + 1];
	size_t			 depth, keylen;
	uint8_t			 type;

	if ((stack[0] = ucl_object_typed_new(UCL_OBJECT)) == NULL)
		return (NULL);
	depth = 1;
	list = NULL;
	while (msg.left != 0) {
		if (*budget == 0)
			goto fail;
		(*budget)--;
		type = *vici_take(&msg, 1);
		if (list != NULL) {
			if (type == VICI_LIST_END)
				list = NULL;
			else if (type != VICI_LIST_ITEM ||
			    !vici_array_add(list, vici_scalar(&msg, NULL)))
				goto fail;
			continue;
		}
		if (type == VICI_SECTION_END) {
			if (depth == 1)
				goto fail;
			depth--;
			continue;
		}
		if (depth == 1 && type != VICI_SECTION_START)
			goto fail;
		if ((p = vici_take(&msg, 1)) == NULL || (keylen = *p) == 0 ||
		    (p = vici_take(&msg, keylen)) == NULL || p[0] == ' ' ||
		    !vici_text(p, keylen))
			goto fail;
		memcpy(key, p, keylen);
		key[keylen] = '\0';
		parent = stack[depth - 1];
		if (ucl_object_lookup(parent, key) != NULL)
			goto fail;
		switch (type) {
		case VICI_SECTION_START:
			if (depth == nitems(stack))
				goto fail;
			value = ucl_object_typed_new(UCL_OBJECT);
			break;
		case VICI_KEY_VALUE:
			value = vici_scalar(&msg, key);
			break;
		case VICI_LIST_START:
			value = ucl_object_typed_new(UCL_ARRAY);
			break;
		default:
			goto fail;
		}
		if (!vici_insert(parent, value, key))
			goto fail;
		if (type == VICI_SECTION_START)
			stack[depth++] = value;
		else if (type == VICI_LIST_START)
			list = value;
	}
	if (depth == 1 && list == NULL)
		return (stack[0]);
fail:
	ucl_object_unref(stack[0]);
	return (NULL);
}

/* As with the pretty inventory, an explicit SA child name takes
 * precedence over the section name (which includes the instance ID). */
static bool
vici_rows(ucl_object_t *arr, const ucl_object_t *obj, const char *kids)
{
	const ucl_object_t	*item, *name, *old;
	ucl_object_t		*row, *children;
	ucl_object_iter_t	 it;

	if (ucl_object_type(obj) != UCL_OBJECT)
		return (false);
	it = NULL;
	while ((item = ucl_object_iterate(obj, &it, true)) != NULL) {
		if (ucl_object_type(item) != UCL_OBJECT)
			return (false);
		row = __DECONST(ucl_object_t *, item);
		name = ucl_object_lookup(row, "name");
		if (name != NULL) {
			if (ucl_object_type(name) != UCL_STRING ||
			    ucl_object_tostring(name)[0] == '\0')
				return (false);
		} else if (!vici_insert(row,
		    ucl_object_fromstring(ucl_object_key(row)), "name"))
			return (false);
		if (kids != NULL) {
			if (strcmp(kids, "children") != 0 &&
			    ucl_object_lookup(row, "children") != NULL)
				return (false);
			old = ucl_object_lookup(row, kids);
			children = ucl_object_typed_new(UCL_ARRAY);
			if (children == NULL)
				return (false);
			if (old != NULL && !vici_rows(children, old, NULL)) {
				ucl_object_unref(children);
				return (false);
			}
			ucl_object_delete_key(row, kids);
			if (!vici_insert(row, children, "children"))
				return (false);
		}
		if (!vici_array_add(arr, ucl_object_ref(row)))
			return (false);
	}
	return (true);
}

/* Listing events are delivered on the requesting socket between a
 * registration confirmation and the final empty command response. */
static ucl_object_t *
vici_list_exchange(int fd, const struct vici_listing *spec,
    const struct timespec *deadline)
{
	ucl_object_t	*arr, *obj;
	uint8_t		confirm, *buf;
	size_t		len, events, bytes, elements, prefix;
	bool		valid;

	if (!vici_list_send(fd, VICI_EVENT_REGISTER, spec->event, deadline) ||
	    vici_list_frame(fd, &confirm, sizeof(confirm), deadline) != 1 ||
	    confirm != VICI_EVENT_CONFIRM ||
	    !vici_list_send(fd, VICI_CMD_REQUEST, spec->command, deadline))
		return (NULL);
	if ((arr = ucl_object_typed_new(UCL_ARRAY)) == NULL)
		return (NULL);
	if ((buf = malloc(VICI_LIST_FRAME_MAX)) == NULL) {
		ucl_object_unref(arr);
		return (NULL);
	}
	valid = false;
	prefix = 2 + strlen(spec->event);
	elements = VICI_LIST_ELEMENTS_MAX;
	bytes = VICI_LIST_BYTES_MAX;
	events = 0;
	while (bytes > 4 && (len = vici_list_frame(fd, buf,
	    MIN(VICI_LIST_FRAME_MAX, bytes - 4), deadline)) != 0) {
		if (len == 1 && buf[0] == VICI_CMD_RESPONSE) {
			valid = true;
			break;
		}
		if (events >= VICI_LIST_EVENTS_MAX || len <= prefix ||
		    buf[0] != VICI_EVENT || buf[1] != prefix - 2 ||
		    memcmp(buf + 2, spec->event, prefix - 2) != 0)
			break;
		obj = vici_parse(buf + prefix, len - prefix, &elements);
		if (obj == NULL)
			break;
		valid = vici_rows(arr, obj, spec->children);
		ucl_object_unref(obj);
		if (!valid)
			break;
		valid = false;
		events++;
		bytes -= len + 4;
	}
	explicit_bzero(buf, VICI_LIST_FRAME_MAX);
	free(buf);
	if (valid)
		return (arr);
	ucl_object_unref(arr);
	return (NULL);
}

ucl_object_t *
ipsec_control_list(struct work *w, const struct ipsec_daemon *expected,
    const char *what)
{
	const struct vici_listing	*spec;
	struct ipsec_daemon		 daemon;
	struct timespec			 deadline;
	ucl_object_t			*list;
	int				 fd;

	if (expected == NULL || expected->pid <= 1 ||
	    (spec = vici_listing(what)) == NULL ||
	    clock_gettime(CLOCK_MONOTONIC, &deadline) == -1)
		return (NULL);
	deadline.tv_sec += VICI_DEADLINE_SEC;
	if ((fd = vici_connect(w, &daemon)) == -1)
		return (NULL);
	list = ipsec_daemon_same(&daemon, expected) ?
	    vici_list_exchange(fd, spec, &deadline) : NULL;
	close(fd);
	return (list);
}
