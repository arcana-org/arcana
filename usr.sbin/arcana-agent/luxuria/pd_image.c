/*-
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <sys/param.h>
#include <sys/disk/gpt.h>
#include <sys/endian.h>
#include <sys/mount.h>
#include <sys/stat.h>

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <openssl/evp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <zlib.h>
#include <ufs/ffs/fs.h>

#include "agent.h"
#include "pd_image.h"

#define	IMAGE_DIR	"builder-images"
#define	IMAGE_SCOPE	"host"
#define	IMAGE_RAW	"disk.raw"
#define	IMAGE_META	"metadata.ucl"
#define	IMAGE_LIMIT	16
#define	IMAGE_COUNT	256
#define	IMAGE_MIB	((off_t)1024 * 1024)
#define	IMAGE_GIB	(1024 * IMAGE_MIB)
#define	IMAGE_SLACK	(32 * IMAGE_MIB)
#define	IMAGE_META_MAX	4096
#define	IMAGE_SECTOR	512
#define	IMAGE_TIMEOUT	3600

static const char alpha[] =
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

bool
pd_image_name(const char *s)
{

	/* makefs(8) uses this name as the UFS volume label. */
	return (s != NULL && s[0] != '\0' && strchr(alpha, s[0]) != NULL &&
	    strlen(s) <= 31 && s[strspn(s,
	    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-")] ==
	    '\0');
}

static int
image_size(const char *s)
{
	int	n;

	if (s == NULL || s[0] == '\0' || strlen(s) > 2 ||
	    s[strspn(s, "0123456789")] != '\0' || s[0] == '0')
		return (0);
	n = atoi(s);
	return (n <= IMAGE_LIMIT ? n : 0);
}

const char *
pd_image_check(const char *jail, const char *name, const char *size)
{

	if (jail == NULL || jail[0] == '\0' || jail[0] == '-' ||
	    strlen(jail) > 64 || jail[strspn(jail,
	    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_:+-")]
	    != '\0')
		return ("image needs jail= with a Poudriere build jail name");
	if (!pd_image_name(name))
		return ("image needs name= with 1 to 31 ASCII letters, digits, "
		    "underscores or hyphens, starting with a letter or digit");
	if (image_size(size) == 0)
		return ("image needs size= as an integer from 1 to 16 GiB");
	return (NULL);
}

/*
 * The host paths used here have only administrator-owned ancestors.
 * Sticky directories such as /tmp can hold a private fixture or
 * administrator-owned directory without granting replacement of it.
 */
static bool
trusted(const struct stat *sb)
{

	return ((sb->st_uid == 0 || sb->st_uid == geteuid()) &&
	    (sb->st_mode & (S_IWGRP | S_IWOTH)) == 0);
}

static int
trusted_dir(const char *path)
{
	struct stat	 sb;
	char		 buf[MAXPATHLEN], *rest, *part;
	int		 fd, next;

	if (path == NULL || path[0] != '/' ||
	    strlcpy(buf, path, sizeof(buf)) >= sizeof(buf)) {
		errno = EINVAL;
		return (-1);
	}
	fd = open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (fd == -1)
		return (-1);
	rest = buf + 1;
	while ((part = strsep(&rest, "/")) != NULL) {
		if (part[0] == '\0')
			continue;
		if (strcmp(part, ".") == 0 || strcmp(part, "..") == 0) {
			close(fd);
			errno = EINVAL;
			return (-1);
		}
		next = openat(fd, part, O_RDONLY | O_DIRECTORY | O_NOFOLLOW |
		    O_CLOEXEC);
		close(fd);
		if (next == -1)
			return (-1);
		fd = next;
		if (fstat(fd, &sb) == -1 || (!trusted(&sb) &&
		    !((sb.st_uid == 0 || sb.st_uid == geteuid()) &&
		    (sb.st_mode & S_ISTXT) != 0))) {
			close(fd);
			errno = EPERM;
			return (-1);
		}
	}
	return (fd);
}

static int
private_dir(int parent, const char *name, bool create)
{
	struct stat	sb;
	int		fd;

	if (create && mkdirat(parent, name, 0700) == -1 && errno != EEXIST)
		return (-1);
	fd = openat(parent, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW |
	    O_CLOEXEC);
	if (fd != -1 && (fstat(fd, &sb) == -1 || sb.st_uid != geteuid() ||
	    (sb.st_mode & ALLPERMS) != 0700)) {
		close(fd);
		errno = EPERM;
		return (-1);
	}
	return (fd);
}

static const char *
state_path(struct work *w)
{
	char		 buf[MAXPATHLEN], cwd[MAXPATHLEN];

	sdwan_conf_path(IMAGE_DIR, buf, sizeof(buf));
	if (strlen(buf) == sizeof(buf) - 1)
		return (NULL);
	if (buf[0] == '/')
		return (wstrdup(w, buf));
	if (getcwd(cwd, sizeof(cwd)) == NULL)
		return (NULL);
	return (wfmt(w, "%s/%s", cwd, buf));
}

static int
state_parent(struct work *w)
{
	const char	*path, *slash;

	if ((path = state_path(w)) == NULL)
		return (-1);
	slash = strrchr(path, '/');
	return (trusted_dir(slash == path ? "/" :
	    wstrndup(w, path, (size_t)(slash - path))));
}

static int
state_scope(struct work *w, bool create)
{
	int	base, parent, scope;

	if (w->jail != NULL || (base = state_parent(w)) == -1)
		return (-1);
	parent = private_dir(base, IMAGE_DIR, create);
	close(base);
	if (parent == -1)
		return (-1);
	scope = private_dir(parent, IMAGE_SCOPE, create);
	close(parent);
	return (scope);
}

static int
file_open(int dir, const char *name, struct stat *sb, bool private)
{
	int	fd;

	fd = openat(dir, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
	if (fd != -1 && (fstat(fd, sb) == -1 || !S_ISREG(sb->st_mode) ||
	    !trusted(sb) || sb->st_size <= 0 ||
	    (private && (sb->st_uid != geteuid() || sb->st_nlink != 1 ||
	    (sb->st_mode & ALLPERMS) != 0600)))) {
		close(fd);
		errno = EPERM;
		return (-1);
	}
	return (fd);
}

/* Single bounded text values in the real Poudriere inventory. */
static bool
entry_read(int dir, const char *key, char *value, size_t capacity)
{
	struct stat	sb;
	ssize_t		n;
	int		fd;

	fd = file_open(dir, key, &sb, false);
	if (fd == -1)
		return (false);
	n = -1;
	if ((uintmax_t)sb.st_size < capacity)
		n = pread(fd, value, (size_t)sb.st_size, 0);
	close(fd);
	if (n != sb.st_size || memchr(value, '\0', (size_t)n) != NULL)
		return (false);
	if (value[n - 1] == '\n')
		n--;
	value[n] = '\0';
	return (n > 0 && strchr(value, '\n') == NULL);
}

static bool
path_word(const char *s)
{

	return (s != NULL && s[0] == '/' && s[1] != '\0' &&
	    s[strspn(s,
	    "/abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.:+-")]
	    == '\0');
}

static bool
config_file(int dir, const char *name, bool *present)
{
	struct stat	sb;

	if (fstatat(dir, name, &sb, AT_SYMLINK_NOFOLLOW) == -1)
		return (errno == ENOENT);
	*present = true;
	return (S_ISREG(sb.st_mode) && trusted(&sb));
}

static bool
backend_ready(struct work *w, const char *jail, const char **error)
{
	static const char *const tools[] = { "/usr/bin/bc",
	    "/usr/bin/cap_mkdb", "/usr/bin/mkimg", "/usr/sbin/makefs",
	    "/usr/sbin/pwd_mkdb", "/usr/sbin/sysrc", "/usr/sbin/chroot" };
	bool		present, extra, ok;
	int		dir;
	size_t		i;

	*error = "Poudriere needs a trusted host configuration for images";
	if (!path_word(opts.poudriere_etc) ||
	    (dir = trusted_dir(opts.poudriere_etc)) == -1)
		return (false);
	present = extra = false;
	ok = config_file(dir, "poudriere.conf", &present);
	close(dir);
	if (!ok || (dir = trusted_dir(wfmt(w, "%s/poudriere.d",
	    opts.poudriere_etc))) == -1)
		return (false);
	ok = config_file(dir, "poudriere.conf", &present) &&
	    config_file(dir, wfmt(w, "%s-poudriere.conf", jail), &extra) &&
	    config_file(dir, "src.conf", &extra) &&
	    config_file(dir, wfmt(w, "%s-src.conf", jail), &extra) &&
	    config_file(dir, wfmt(w, "image-%s-src.conf", jail), &extra) &&
	    config_file(dir, wfmt(w, "image-%s--src.conf", jail), &extra);
	close(dir);
	if (!ok || !present)
		return (false);
	for (i = 0; i < nitems(tools); i++) {
		if (access(tools[i], X_OK) == 0)
			continue;
		*error = wfmt(w, "Poudriere image needs the base tool %s", tools[i]);
		return (false);
	}
	return (true);
}

static bool
build_jail(struct work *w, const char *jail, char mnt[MAXPATHLEN],
    char version[128], const char **error)
{
	static const char *const boot[] = { "boot/kernel/kernel",
	    "boot/loader.efi", "boot/pmbr", "boot/gptboot" };
	struct stat	 sb;
	char		 arch[16];
	int		 dir, fd;
	size_t		 i;

	*error = "no trusted Poudriere inventory entry for the build jail";
	dir = trusted_dir(wfmt(w, "%s/poudriere.d/jails/%s",
	    opts.poudriere_etc, jail));
	if (dir == -1)
		return (false);
	if (!entry_read(dir, "arch", arch, sizeof(arch)) ||
	    !entry_read(dir, "mnt", mnt, MAXPATHLEN) ||
	    !entry_read(dir, "version", version, 128)) {
		close(dir);
		return (false);
	}
	close(dir);
	if (strcmp(arch, "amd64") != 0) {
		*error = "the Poudriere build jail must be amd64";
		return (false);
	}
	if (version[strspn(version,
	    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.+-")]
	    != '\0' || !path_word(mnt) ||
	    (dir = trusted_dir(mnt)) == -1)
		return (false);
	close(dir);
	for (i = 0; i < nitems(boot); i++) {
		dir = trusted_dir(wfmt(w, "%s/%.*s", mnt,
		    (int)(strrchr(boot[i], '/') - boot[i]), boot[i]));
		if (dir == -1)
			break;
		fd = file_open(dir, strrchr(boot[i], '/') + 1, &sb, false);
		close(dir);
		if (fd == -1)
			break;
		close(fd);
	}
	if (i == nitems(boot))
		return (true);
	*error = "the Poudriere build jail needs its kernel, loader.efi, "
	    "pmbr and gptboot";
	return (false);
}

static bool
enough(const struct statfs *fs, off_t bytes)
{

	return (fs->f_bsize > 0 && fs->f_bavail > 0 &&
	    (uint64_t)fs->f_bavail >= howmany((uint64_t)bytes, fs->f_bsize));
}

static bool
image_preflight(struct work *w, const char *name, const char *data,
    off_t requested, const char **error)
{
	struct stat	 sb;
	struct statfs	 storefs, workfs;
	int		 fd, images, parent, root, scope;

	*error = "Poudriere needs a trusted local data directory for images";
	if (!path_word(data) || (fd = trusted_dir(data)) == -1)
		return (false);
	images = openat(fd, "images", O_RDONLY | O_DIRECTORY | O_NOFOLLOW |
	    O_CLOEXEC);
	if (images != -1) {
		close(fd);
		fd = images;
		if (fstat(fd, &sb) == -1 || !trusted(&sb)) {
			close(fd);
			return (false);
		}
	} else if (errno != ENOENT) {
		close(fd);
		return (false);
	}
	if (fstatfs(fd, &workfs) == -1) {
		close(fd);
		return (false);
	}
	close(fd);
	*error = "the host image registry is not private or accessible";
	parent = state_parent(w);
	if (parent == -1)
		return (false);
	root = private_dir(parent, IMAGE_DIR, false);
	if (root == -1 && errno != ENOENT) {
		close(parent);
		return (false);
	}
	scope = root == -1 ? -1 : private_dir(root, IMAGE_SCOPE, false);
	if (scope == -1 && root != -1 && errno != ENOENT) {
		close(root);
		close(parent);
		return (false);
	}
	fd = scope != -1 ? scope : root != -1 ? root : parent;
	if (fstatfs(fd, &storefs) == -1)
		goto fail;
	if (scope != -1) {
		if (fstatat(scope, name, &sb, AT_SYMLINK_NOFOLLOW) == 0) {
			*error = "an image already has that name";
			goto fail;
		}
		if (errno != ENOENT)
			goto fail;
	}
	close(parent);
	if (root != -1)
		close(root);
	if (scope != -1)
		close(scope);
	/* The copied world, temporary UFS image and generated GPT disk. */
	if (!enough(&workfs, 3 * requested) || !enough(&storefs, requested) ||
	    (memcmp(&workfs.f_fsid, &storefs.f_fsid, sizeof(fsid_t)) == 0 &&
	    !enough(&storefs, 4 * requested))) {
		*error = "insufficient space for the Poudriere work and image";
		return (false);
	}
	return (true);

fail:
	close(parent);
	if (root != -1)
		close(root);
	if (scope != -1)
		close(scope);
	return (false);
}

static bool
image_bytes(off_t bytes, int gib)
{
	off_t	requested;

	requested = gib * IMAGE_GIB;
	return (gib > 0 && gib <= IMAGE_LIMIT && bytes <= requested &&
	    bytes >= requested - IMAGE_SLACK && bytes % IMAGE_SECTOR == 0);
}

static bool
gpt_header(int fd, uint64_t lba, uint64_t alt, struct gpt_hdr *hdr)
{
	uint32_t	crc;

	if (pread(fd, hdr, sizeof(*hdr), (off_t)lba * IMAGE_SECTOR) !=
	    sizeof(*hdr) ||
	    memcmp(hdr->hdr_sig, GPT_HDR_SIG, sizeof(hdr->hdr_sig)) != 0 ||
	    le32toh(hdr->hdr_revision) != GPT_HDR_REVISION ||
	    le32toh(hdr->hdr_size) != offsetof(struct gpt_hdr, padding) ||
	    le64toh(hdr->hdr_lba_self) != lba ||
	    le64toh(hdr->hdr_lba_alt) != alt ||
	    le32toh(hdr->hdr_entsz) != sizeof(struct gpt_ent))
		return (false);
	crc = le32toh(hdr->hdr_crc_self);
	hdr->hdr_crc_self = 0;
	return (crc32(0, (const Bytef *)hdr, le32toh(hdr->hdr_size)) == crc);
}

static bool
gpt_filesystem(int fd, uint64_t first, uint64_t last, bool efi)
{
	unsigned char	 sector[IMAGE_SECTOR];
	uint32_t	 magic;
	off_t		 offset, partlen;

	offset = (off_t)first * IMAGE_SECTOR;
	partlen = (off_t)(last - first + 1) * IMAGE_SECTOR;
	if (efi)
		return (pread(fd, sector, sizeof(sector), offset) ==
		    sizeof(sector) && le16dec(sector + 11) == IMAGE_SECTOR &&
		    le16dec(sector + 510) == 0xaa55 &&
		    memcmp(sector + 54, "FAT16", 5) == 0);
	offset += SBLOCK_UFS2 + offsetof(struct fs, fs_magic);
	return (partlen >= SBLOCK_UFS2 + SBLOCKSIZE &&
	    pread(fd, &magic, sizeof(magic), offset) == sizeof(magic) &&
	    le32toh(magic) == FS_UFS2_MAGIC);
}

/*
 * Poudriere usb media contains an EFI system partition and a UFS
 * root. Verify GPT tables and filesystem signatures without tasting
 * a GEOM provider or mounting or executing the image.
 */
static bool
image_gpt(int fd, off_t bytes)
{
	static const gpt_uuid_t efi = GPT_ENT_TYPE_EFI;
	static const gpt_uuid_t ufs = GPT_ENT_TYPE_FREEBSD_UFS;
	struct gpt_ent	 entries[GPT_MIN_RESERVED / sizeof(struct gpt_ent)];
	struct gpt_ent	 backup[nitems(entries)];
	struct gpt_hdr	 hdr, alternate;
	uint64_t	 start, end, first, last, sectors, second;
	uint32_t	 n;
	size_t		 len, i;
	bool		 efipart, ufspart;

	sectors = (uint64_t)bytes / IMAGE_SECTOR;
	if (!gpt_header(fd, 1, sectors - 1, &hdr) ||
	    !gpt_header(fd, sectors - 1, 1, &alternate))
		return (false);
	n = le32toh(hdr.hdr_entries);
	start = le64toh(hdr.hdr_lba_start);
	end = le64toh(hdr.hdr_lba_end);
	second = le64toh(alternate.hdr_lba_table);
	if (n < 2 || n > nitems(entries) || le64toh(hdr.hdr_lba_table) != 2 ||
	    start > end || end >= second || second >= sectors - 1 ||
	    hdr.hdr_entries != alternate.hdr_entries ||
	    hdr.hdr_lba_start != alternate.hdr_lba_start ||
	    hdr.hdr_lba_end != alternate.hdr_lba_end ||
	    hdr.hdr_crc_table != alternate.hdr_crc_table)
		return (false);
	len = n * sizeof(*entries);
	if (2 + howmany(len, IMAGE_SECTOR) > start ||
	    second + howmany(len, IMAGE_SECTOR) != sectors - 1 ||
	    pread(fd, entries, len, 2 * IMAGE_SECTOR) != (ssize_t)len ||
	    pread(fd, backup, len, (off_t)second * IMAGE_SECTOR) !=
	    (ssize_t)len || memcmp(entries, backup, len) != 0 ||
	    crc32(0, (const Bytef *)entries, len) != le32toh(hdr.hdr_crc_table))
		return (false);
	efipart = ufspart = false;
	for (i = 0; i < n; i++) {
		first = le64toh(entries[i].ent_lba_start);
		last = le64toh(entries[i].ent_lba_end);
		if (first < start || last > end || last < first)
			continue;
		if (memcmp(&entries[i].ent_type, &efi, sizeof(efi)) == 0)
			efipart = gpt_filesystem(fd, first, last, true);
		if (memcmp(&entries[i].ent_type, &ufs, sizeof(ufs)) == 0)
			ufspart = gpt_filesystem(fd, first, last, false);
	}
	return (efipart && ufspart);
}

static bool
same_file(const struct stat *before, const struct stat *after)
{

	return (before->st_dev == after->st_dev &&
	    before->st_ino == after->st_ino &&
	    before->st_size == after->st_size &&
	    before->st_mode == after->st_mode &&
	    before->st_uid == after->st_uid &&
	    after->st_nlink == 1 &&
	    timespeccmp(&before->st_mtim, &after->st_mtim, ==) &&
	    timespeccmp(&before->st_ctim, &after->st_ctim, ==));
}

static bool
digest(struct work *w, int fd, const struct stat *before, char hex[65])
{
	unsigned char	 block[64 * 1024], md[32];
	struct stat	 after;
	EVP_MD_CTX	*ctx;
	off_t		 left;
	ssize_t		 n;
	size_t		 i, want;
	bool		 ok;

	if ((ctx = EVP_MD_CTX_new()) == NULL)
		return (false);
	ok = EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) == 1;
	for (left = before->st_size; ok && left > 0; left -= n) {
		want = MIN(sizeof(block), (uintmax_t)left);
		do {
			n = read(fd, block, want);
		} while (n == -1 && errno == EINTR);
		ok = !w->cancel && n > 0 && EVP_DigestUpdate(ctx, block, n) == 1;
	}
	ok = ok && EVP_DigestFinal_ex(ctx, md, NULL) == 1 &&
	    fstat(fd, &after) == 0 && same_file(before, &after) &&
	    lseek(fd, 0, SEEK_SET) == 0;
	EVP_MD_CTX_free(ctx);
	if (ok)
		for (i = 0; i < sizeof(md); i++)
			snprintf(hex + i * 2, 3, "%02x", md[i]);
	return (ok);
}

static const char *
field(const ucl_object_t *meta, const char *key)
{
	const char	*s;

	s = ucl_object_tostring(ucl_object_lookup(meta, key));
	return (s == NULL ? "" : s);
}

static int64_t
number(const ucl_object_t *meta, const char *key)
{
	const ucl_object_t	*value;

	value = ucl_object_lookup(meta, key);
	if (value == NULL || ucl_object_type(value) != UCL_INT)
		return (-1);
	return (ucl_object_toint(value));
}

static ucl_object_t *
metadata_read(int dir)
{
	struct ucl_parser	*parser;
	ucl_object_t		*meta;
	struct stat		 sb;
	char			 text[IMAGE_META_MAX];
	ssize_t			 n;
	int			 fd;

	fd = file_open(dir, IMAGE_META, &sb, true);
	if (fd == -1)
		return (NULL);
	n = -1;
	if ((uintmax_t)sb.st_size < sizeof(text))
		n = pread(fd, text, (size_t)sb.st_size, 0);
	close(fd);
	if (n != sb.st_size)
		return (NULL);
	parser = ucl_parser_new(UCL_PARSER_DISABLE_MACRO | UCL_PARSER_NO_TIME);
	if (parser == NULL)
		return (NULL);
	meta = NULL;
	if (ucl_parser_add_chunk_full(parser, (unsigned char *)text, n, 0,
	    UCL_DUPLICATE_ERROR, UCL_PARSE_UCL))
		meta = ucl_parser_get_object(parser);
	ucl_parser_free(parser);
	return (meta);
}

static bool
metadata_write(struct work *w, int dir, const char *name, const char *jail,
    const char *version, int gib, const struct stat *sb, const char *hex)
{
	const char	*text;
	int		 fd;
	bool		 ok;

	text = wfmt(w, "name = \"%s\";\njail = \"%s\";\nversion = \"%s\";\n"
	    "arch = amd64;\nscope = host;\nstate = ready;\nsize = %d;\n"
	    "bytes = %jd;\nsha256 = \"%s\";\ninode = %ju;\n"
	    "ctime = %jd;\nctime_nsec = %ld;\n", name, jail, version, gib,
	    (intmax_t)sb->st_size, hex, (uintmax_t)sb->st_ino,
	    (intmax_t)sb->st_ctim.tv_sec, sb->st_ctim.tv_nsec);
	if (text == NULL)
		return (false);
	fd = openat(dir, IMAGE_META, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW |
	    O_CLOEXEC, 0600);
	if (fd == -1)
		return (false);
	ok = write(fd, text, strlen(text)) == (ssize_t)strlen(text) &&
	    fchmod(fd, 0600) == 0 && fsync(fd) == 0;
	return (close(fd) == 0 && ok);
}

static int
image_find(int scope, const char *name, struct stat *sb, ucl_object_t **out)
{
	ucl_object_t	*meta;
	const char	*hex;
	int64_t		 gib;
	int		 dir, fd;

	dir = private_dir(scope, name, false);
	if (dir == -1)
		return (-1);
	fd = file_open(dir, IMAGE_RAW, sb, true);
	meta = metadata_read(dir);
	close(dir);
	if (fd == -1 || meta == NULL)
		goto invalid;
	hex = field(meta, "sha256");
	gib = number(meta, "size");
	if (strcmp(field(meta, "name"), name) != 0 ||
	    strcmp(field(meta, "state"), "ready") != 0 ||
	    strcmp(field(meta, "scope"), IMAGE_SCOPE) != 0 ||
	    strcmp(field(meta, "arch"), "amd64") != 0 ||
	    field(meta, "jail")[0] == '\0' || field(meta, "version")[0] == '\0' ||
	    strlen(hex) != 64 || hex[strspn(hex, "0123456789abcdef")] != '\0' ||
	    gib < 1 || gib > IMAGE_LIMIT || !image_bytes(sb->st_size, (int)gib) ||
	    number(meta, "bytes") != sb->st_size ||
	    number(meta, "inode") != (int64_t)sb->st_ino ||
	    number(meta, "ctime") != sb->st_ctim.tv_sec ||
	    number(meta, "ctime_nsec") != sb->st_ctim.tv_nsec)
		goto invalid;
	*out = meta;
	return (fd);

invalid:
	if (fd != -1)
		close(fd);
	if (meta != NULL)
		ucl_object_unref(meta);
	return (-1);
}

int
pd_image_open(struct work *w, const char *name, off_t *size, char hex[65],
    const char **error)
{
	ucl_object_t	*meta;
	struct stat	 sb;
	int		 scope, fd;

	*error = "no verified host image with that name";
	if (!pd_image_name(name) || (scope = state_scope(w, false)) == -1)
		return (-1);
	fd = image_find(scope, name, &sb, &meta);
	close(scope);
	if (fd == -1)
		return (-1);
	if (!digest(w, fd, &sb, hex) || strcmp(hex, field(meta, "sha256")) != 0) {
		*error = "the host image failed SHA-256 verification";
		close(fd);
		fd = -1;
	} else {
		*size = sb.st_size;
		*error = NULL;
	}
	ucl_object_unref(meta);
	return (fd);
}

ucl_object_t *
pd_images(struct work *w)
{
	ucl_object_t	*arr, *meta;
	struct dirent	*de;
	struct stat	 sb;
	DIR		*dir;
	int		 scope, fd, n;

	arr = ucl_object_typed_new(UCL_ARRAY);
	if ((scope = state_scope(w, false)) == -1)
		return (arr);
	if ((dir = fdopendir(scope)) == NULL) {
		close(scope);
		return (arr);
	}
	n = 0;
	while (n < IMAGE_COUNT && (de = readdir(dir)) != NULL) {
		if (!pd_image_name(de->d_name))
			continue;
		fd = image_find(scope, de->d_name, &sb, &meta);
		if (fd == -1)
			continue;
		close(fd);
		ucl_object_delete_key(meta, "inode");
		ucl_object_delete_key(meta, "ctime");
		ucl_object_delete_key(meta, "ctime_nsec");
		ucl_array_append(arr, meta);
		n++;
	}
	closedir(dir);
	return (arr);
}

int
pd_image_make(struct work *w, const char *jail, const char *name,
    const char *size, const char *data, const char **error)
{
	struct execres	 res;
	struct stat	 sb, named;
	char		 mnt[MAXPATHLEN], newmnt[MAXPATHLEN];
	char		 version[128], newversion[128], hex[65], tmp[32];
	const char	*argv[15], *root, *native;
	off_t		 requested;
	int		 gib, stage, scope, fd, rc;
	bool		 published;

	published = false;
	gib = image_size(size);
	requested = gib * IMAGE_GIB;
	if (!backend_ready(w, jail, error) ||
	    !build_jail(w, jail, mnt, version, error) ||
	    !image_preflight(w, name, data, requested, error))
		return (-1);
	/*
	 * Poudriere's usb media is a raw GPT image with UEFI boot files.
	 * -s takes decimal MB, then truncates it to MiB. Reserve 16 MiB
	 * from the requested capacity for the GPT, EFI and boot data.
	 */
	native = wfmt(w, "%s.img", name);
	root = state_path(w);
	argv[0] = opts.poudriere_bin;
	argv[1] = "-e";
	argv[2] = opts.poudriere_etc;
	argv[3] = "image";
	argv[4] = "-t";
	argv[5] = "usb";
	argv[6] = "-j";
	argv[7] = jail;
	argv[8] = "-n";
	argv[9] = name;
	argv[10] = "-s";
	argv[11] = wfmt(w, "%dm", howmany((gib * 1024 - 16) * 1024, 1000));
	argv[12] = "-o";
	argv[13] = wfmt(w, "%s/" IMAGE_SCOPE "/<staging>", root);
	argv[14] = NULL;
	if (w->dry) {
		*error = NULL;
		return (run_exec(w, __DECONST(char *const *, argv), &res));
	}

	*error = "cannot create private image staging directory";
	if ((scope = state_scope(w, true)) == -1)
		return (-1);
	snprintf(tmp, sizeof(tmp), ".image-%08x%08x", arc4random(),
	    arc4random());
	if (mkdirat(scope, tmp, 0700) == -1) {
		close(scope);
		return (-1);
	}
	stage = private_dir(scope, tmp, false);
	fd = -1;
	rc = -1;
	if (stage == -1)
		goto out;
	argv[13] = wfmt(w, "%s/" IMAGE_SCOPE "/%s", root, tmp);
	if (w->cancel)
		goto cancelled;
	/* Older image.sh versions check the kernel before reading mnt. */
	exec_set_env(w, "mnt", mnt);
	exec_set_limit(IMAGE_TIMEOUT);
	rc = run_exec(w, __DECONST(char *const *, argv), &res);
	exec_set_env(w, NULL, NULL);
	if (w->cancel)
		goto cancelled;
	if (rc != 0) {
		*error = exec_error(w, &res, "poudriere image");
		rc = -1;
		goto out;
	}
	rc = -1;
	if (!build_jail(w, jail, newmnt, newversion, error))
		goto out;
	if (strcmp(mnt, newmnt) != 0 || strcmp(version, newversion) != 0) {
		*error = "the Poudriere build jail changed during image creation";
		goto out;
	}
	*error = "Poudriere did not produce a complete raw GPT image";
	fd = file_open(stage, native, &sb, false);
	if (fd == -1 || sb.st_uid != geteuid() || sb.st_nlink != 1 ||
	    !image_bytes(sb.st_size, gib) || !image_gpt(fd, sb.st_size) ||
	    fchmod(fd, 0600) == -1 ||
	    renameat(stage, native, stage, IMAGE_RAW) == -1 ||
	    fsync(fd) == -1 || fstat(fd, &sb) == -1 ||
	    !digest(w, fd, &sb, hex) ||
	    fstatat(stage, IMAGE_RAW, &named, AT_SYMLINK_NOFOLLOW) == -1 ||
	    !same_file(&sb, &named)) {
		if (w->cancel)
			goto cancelled;
		goto out;
	}
	*error = "cannot write or publish the Poudriere image";
	if (!metadata_write(w, stage, name, jail, version, gib, &sb, hex) ||
	    fsync(stage) == -1)
		goto out;
	if (!jobs_image_publish(w))
		goto cancelled;
	if (renameat2(scope, tmp, scope, name, AT_RENAME_NOREPLACE) == -1) {
		if (errno == EEXIST)
			*error = "an image already has that name";
		goto out;
	}
	published = true;
	if (fsync(scope) == -1) {
		*error = wfmt(w, "image %s was published, but its directory "
		    "could not be synced: %s", name, strerror(errno));
		goto out;
	}
	*error = NULL;
	rc = 0;
	goto out;

cancelled:
	*error = "Poudriere image cancelled";
	rc = -1;
out:
	if (fd != -1)
		close(fd);
	if (stage != -1) {
		if (!published) {
			(void)unlinkat(stage, native, 0);
			(void)unlinkat(stage, native, AT_REMOVEDIR);
			(void)unlinkat(stage, IMAGE_RAW, 0);
			(void)unlinkat(stage, IMAGE_META, 0);
		}
		close(stage);
	}
	if (!published)
		(void)unlinkat(scope, tmp, AT_REMOVEDIR);
	close(scope);
	return (rc);
}
