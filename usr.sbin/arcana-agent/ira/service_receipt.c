/*-
 * SPDX-License-Identifier: BSD-2-Clause
 */

/*
 * One durable claim per console, tenant, owner, host and submission ID.
 * A second submit must match the whole review. A later authorized lookup
 * needs only the target, so loss of the original connection or expiry of
 * a review cannot turn a retry into a second execution.
 */
#include <sys/param.h>
#include <sys/stat.h>

#include <errno.h>
#include <fcntl.h>
#include <openssl/evp.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "service_guard.h"

#define HASH_LEN 32
#define NAME_LEN (2 * HASH_LEN + 1)

/* Only byte arrays on disk. A missing final byte means outcome unknown. */
struct claim {
	unsigned char	version[4];
	unsigned char	target[HASH_LEN];
	unsigned char	review[HASH_LEN];
};

/* NUL separates the bounded text fields, including the empty tenant. */
static int
fingerprint(const char *const fields[], size_t n, unsigned char *out)
{
	EVP_MD_CTX *ctx;
	unsigned int len;
	int error = EIO;

	if ((ctx = EVP_MD_CTX_new()) == NULL)
		return (ENOMEM);
	if (EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) != 1)
		goto out;
	for (size_t i = 0; i < n; i++) {
		if (fields[i] == NULL || strnlen(fields[i], 4097) > 4096) {
			error = EINVAL;
			goto out;
		}
		if (EVP_DigestUpdate(ctx, fields[i], strlen(fields[i]) + 1) != 1)
			goto out;
	}
	if (EVP_DigestFinal_ex(ctx, out, &len) == 1 && len == HASH_LEN)
		error = 0;
out:
	EVP_MD_CTX_free(ctx);
	return (error);
}

static int
key(int dir, const struct service_submission *s, const char *jail,
    const char *service, char name[NAME_LEN], struct claim *c)
{
	const char *scope[] = { "service-v1", s->console, s->tenant, s->owner,
	    s->host, s->id };
	const char *target[] = { "start", jail, service };
	unsigned char hash[HASH_LEN];
	struct stat st;
	int error;

	if (s->console == NULL || *s->console == '\0' || s->owner == NULL ||
	    *s->owner == '\0' || s->host == NULL || strlen(s->host) != 8 ||
	    strspn(s->host, "0123456789abcdef") != 8 || s->id == NULL ||
	    strlen(s->id) != 32 || strspn(s->id, "0123456789abcdef") != 32 ||
	    jail == NULL || *jail == '\0' || service == NULL || *service == '\0')
		return (EINVAL);
	if (fstat(dir, &st) == -1 || !S_ISDIR(st.st_mode) ||
	    st.st_uid != geteuid() || (st.st_mode & 077) != 0)
		return (EACCES);
	if ((error = fingerprint(scope, nitems(scope), hash)) != 0)
		return (error);
	for (size_t i = 0; i < sizeof(hash); i++)
		snprintf(name + 2 * i, 3, "%02x", hash[i]);
	memcpy(c->version, "AS01", sizeof(c->version));
	return (fingerprint(target, nitems(target), c->target));
}

static int
read_claim(int dir, const char *name, const struct claim *want, bool submit,
    enum service_outcome *result)
{
	struct claim c;
	struct stat st;
	unsigned char buf[sizeof(c) + 2];
	ssize_t n;
	int fd, error = EIO;

	fd = openat(dir, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
	if (fd == -1)
		return (errno);
	if (fstat(fd, &st) == -1 || !S_ISREG(st.st_mode) || st.st_nlink != 1 ||
	    st.st_uid != geteuid() || (st.st_mode & 077) != 0)
		goto out;
	n = read(fd, buf, sizeof(buf));
	if (n != sizeof(c) && n != sizeof(c) + 1)
		goto out;
	memcpy(&c, buf, sizeof(c));
	if (memcmp(c.version, want->version, sizeof(c.version)) != 0)
		goto out;
	if (memcmp(c.target, want->target, HASH_LEN) != 0 ||
	    (submit && memcmp(c.review, want->review, HASH_LEN) != 0)) {
		error = submit ? EEXIST : ENOENT;
		goto out;
	}
	if (n == sizeof(c) + 1) {
		switch (buf[sizeof(c)]) {
		case 'A':
			*result = SERVICE_ACKNOWLEDGED;
			break;
		case 'R':
			*result = SERVICE_REFUSED;
			break;
		default:
			goto out;
		}
	}
	error = 0;
out:
	close(fd);
	return (error);
}

int
service_lookup(int dir, const struct service_submission *s, const char *jail,
    const char *service, enum service_outcome *result)
{
	struct claim c;
	char name[NAME_LEN];
	int error;

	*result = SERVICE_UNKNOWN;
	if ((error = key(dir, s, jail, service, name, &c)) != 0)
		return (error);
	return (read_claim(dir, name, &c, false, result));
}

int
service_submit(int dir, const struct service_submission *s,
    struct service_guard **gp, const struct service_review *r,
    enum service_outcome *result)
{
	struct claim c;
	char name[NAME_LEN], tmp[40], generation[32], jid[16], deadline[32], mark;
	const char *review[] = { generation, jid, deadline, r->warnings };
	int error, fd, rc, saved;

	*result = SERVICE_UNKNOWN;
	if ((error = key(dir, s, r->jail, r->service, name, &c)) != 0)
		goto out;
	snprintf(generation, sizeof(generation), "%ju", (uintmax_t)r->generation);
	snprintf(jid, sizeof(jid), "%d", r->jid);
	snprintf(deadline, sizeof(deadline), "%jd", (intmax_t)r->deadline);
	if ((error = fingerprint(review, nitems(review), c.review)) != 0)
		goto out;
	if (*gp == NULL) {
		error = read_claim(dir, name, &c, true, result);
		goto out;
	}
	/*
	 * A racing reader sees a complete claim or no record. Only the
	 * winner of the no-replace rename can dispatch, and only after
	 * the name is durable. Never remove a published claim.
	 */
	snprintf(tmp, sizeof(tmp), ".start-%08x%08x%08x%08x",
	    arc4random(), arc4random(), arc4random(), arc4random());
	fd = openat(dir, tmp, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC |
	    O_NOFOLLOW, 0600);
	if (fd == -1) {
		error = errno;
		goto out;
	}
	error = EIO;
	saved = 0;
	if (write(fd, &c, sizeof(c)) != sizeof(c) || fsync(fd) == -1)
		saved = EIO;
	else if (renameat2(dir, tmp, dir, name, AT_RENAME_NOREPLACE) != 0)
		saved = errno;
	if (saved != 0) {
		(void)funlinkat(dir, tmp, fd, 0);
		close(fd);
		if (saved == EEXIST)
			error = read_claim(dir, name, &c, true, result);
		goto out;
	}
	if (fsync(dir) == 0) {
		rc = service_guard_start(gp, r);
		if (rc == 0 || rc == ESTALE) {
			mark = rc == 0 ? 'A' : 'R';
			if (write(fd, &mark, 1) == 1 && fsync(fd) == 0) {
				*result = rc == 0 ? SERVICE_ACKNOWLEDGED :
				    SERVICE_REFUSED;
				error = 0;
			}
		} else
			error = 0;	/* Durable, outcome unknown. */
	}
	if (close(fd) == -1) {
		error = EIO;
		*result = SERVICE_UNKNOWN;
	}
out:
	service_guard_close(gp);
	return (error);
}
