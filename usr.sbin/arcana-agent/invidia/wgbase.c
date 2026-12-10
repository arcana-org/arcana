/*-
 * SPDX-License-Identifier: BSD-2-Clause
 */

/* Restore the base wg(8) configuration after netif creates the interface. */
#include <sys/param.h>
#include <sys/stat.h>

#include <dirent.h>
#include <errno.h>
#include <net/if.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "agent.h"

#define WG_BOOT_PREFIX "arcana.wg."

bool
wg_base(void)
{

	return (strcmp(opts.wg_bin, PATH_WG_BIN) == 0);
}

static bool
boot_name(const char *name)
{

	return (strncmp(name, "wg", 2) == 0 && name[2] != '\0' &&
	    name[2 + strspn(name + 2, "0123456789")] == '\0' &&
	    strlen(name) < IFNAMSIZ);
}

static int
boot_apply(struct work *w, const char *name, bool only_empty)
{
	const char *why;
	char *state;
	struct execres res;
	struct stat st;
	const char *const args[] = { opts.ifconfig_bin, name, "up", NULL };
	char path[sizeof("/etc/" WG_BOOT_PREFIX) + IFNAMSIZ], *text;
	size_t len;
	int error;

	if (!boot_name(name))
		return (EINVAL);
	snprintf(path, sizeof(path), "/etc/%s%s", WG_BOOT_PREFIX, name);
	if ((text = scope_slurp_stat(w, path, &len, &st)) == NULL)
		return (errno);
	error = 0;
	if (st.st_uid != 0 || (st.st_mode & ALLPERMS) != 0600 ||
	    memchr(text, '\0', len) != NULL) {
		error = EPERM;
		goto done;
	}
	if (only_empty) {
		if (wg_showconf(w, name, &state, &why) != 0) {
			error = EIO;
			goto done;
		}
		error = strstr(state, "PrivateKey = ") != NULL ? EALREADY : 0;
		explicit_bzero(state, strlen(state));
		free(state);
		if (error != 0)
			goto done;
	}
	if (wg_syncconf(w, name, text, &why) != 0 ||
	    run_exec(w, __DECONST(char **, args), &res) != 0)
		error = EIO;
done:
	explicit_bzero(text, len);
	return (error == EALREADY ? 0 : error);
}

int
wg_base_boot(const char *name)
{
	struct work w;
	int error;

	if (geteuid() != 0)
		return (1);
	work_init(&w);
	error = boot_apply(&w, name, false);
	if (error != 0)
		fprintf(stderr, "%s: restore WireGuard: %s\n", name, strerror(error));
	work_free(&w);
	return (error != 0 ? 1 : 0);
}

/* Find boot files in the scoped filesystem. Only VNET jails can use them. */
static int
boot_jail_names(struct work *w, char (*names)[JAIL_IFNAMSIZ], int max)
{
	struct dirent *entry;
	const char *name;
	DIR *dir;
	int fd, n = 0;

	if ((fd = scope_dirfd(w, "/etc")) == -1)
		return (-1);
	if ((dir = fdopendir(fd)) == NULL) {
		close(fd);
		return (-1);
	}
	while (n < max && (entry = readdir(dir)) != NULL) {
		if (strncmp(entry->d_name, WG_BOOT_PREFIX,
		    sizeof(WG_BOOT_PREFIX) - 1) != 0)
			continue;
		name = entry->d_name + sizeof(WG_BOOT_PREFIX) - 1;
		if (boot_name(name))
			strlcpy(names[n++], name, JAIL_IFNAMSIZ);
	}
	closedir(dir);
	return (n);
}

static int
wg_wants(const char *jail, int jid, char (*names)[JAIL_IFNAMSIZ], int max)
{
	struct work w;
	const char *why;
	int n = -1;

	work_init(&w);
	if (scope_enter(&w, jail, &why) == 0 && w.jid == jid)
		n = boot_jail_names(&w, names, max);
	work_free(&w);
	return (n > 0 ? n : -1);
}

static int
wg_follow(struct work *w, const char *jail, const char **why)
{
	char names[JAIL_IFS_MAX][JAIL_IFNAMSIZ];
	int n, error;

	if (scope_enter(w, jail, why) != 0)
		return (-1);
	if ((n = boot_jail_names(w, names, JAIL_IFS_MAX)) < 0) {
		*why = wfmt(w, "read WireGuard boot files: %s", strerror(errno));
		return (-1);
	}
	for (int i = 0; i < n; i++) {
		if ((error = boot_apply(w, names[i], true)) != 0) {
			*why = wfmt(w, "%s: %s", names[i], strerror(error));
			return (-1);
		}
	}
	return (0);
}

static void
wg_gone(const char *jail __unused, int jid __unused)
{
}

void
wg_base_follow(void)
{
	static const struct jail_follower follower = {
	    .what = "WireGuard", .wants = wg_wants, .apply = wg_follow,
	    .gone = wg_gone
	};

	if (wg_base())
		jail_follow(&follower);
}
