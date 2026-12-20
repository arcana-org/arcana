/* SPDX-License-Identifier: BSD-2-Clause */

#include <sys/param.h>

#include <stdbool.h>
#include <string.h>

#include "ipfw_input.h"

/*
 * FreeBSD's print_ext6hdr() emits English labels, while fill_ext6hdr()
 * accepts only the short option names. Translate complete groups only.
 * The replacements are shorter, so a single forward pass suffices.
 * The caller discards the entire line on an unrecognized group.
 */
bool
ipfw_ext6_input(char *line)
{
	static const struct {
		const char	*label, *word;
	} names[] = {
		{ "fragmentation", "frag" },
		{ "hop options", "hopopt" },
		{ "routing options", "route" },
		{ "rthdr0", "rthdr0" },
		{ "rthdr2", "rthdr2" },
		{ "destination options", "dstopt" },
		{ "authentication header", "ah" },
		{ "encapsulating security payload", "esp" },
	};
	static const char prefix[] = "extension header: ";
	char		*src, *dst;
	size_t		 i, len;

	dst = src = line;
	while (*src != '\0') {
		if (*src == '#' || (src[0] == '/' && src[1] == '/'))
			break;
		if ((src != line && src[-1] != ' ' && src[-1] != '\t') ||
		    strncmp(src, prefix, sizeof(prefix) - 1) != 0) {
			*dst++ = *src++;
			continue;
		}
		src += sizeof(prefix) - 1;
		memcpy(dst, "ext6hdr ", 8);
		dst += 8;
		for (;;) {
			for (i = 0; i < nitems(names); i++) {
				len = strlen(names[i].label);
				if (strncmp(src, names[i].label, len) == 0 &&
				    strchr(", \t\r\n", src[len]) != NULL)
					break;
			}
			if (i == nitems(names))
				return (false);
			src += len;
			len = strlen(names[i].word);
			memcpy(dst, names[i].word, len);
			dst += len;
			if (*src != ',')
				break;
			*dst++ = *src++;
		}
	}
	if (src != dst)
		memmove(dst, src, strlen(src) + 1);
	return (true);
}
