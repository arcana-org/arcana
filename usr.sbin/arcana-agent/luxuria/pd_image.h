/*-
 * SPDX-License-Identifier: BSD-2-Clause
 */

#ifndef ARCANA_PD_IMAGE_H
#define ARCANA_PD_IMAGE_H

#include <sys/types.h>

#include <stdbool.h>
#include <ucl.h>

struct work;

bool		 pd_image_name(const char *);
const char	*pd_image_check(const char *, const char *, const char *);
int		 pd_image_make(struct work *, const char *, const char *,
		    const char *, const char *, const char **);
ucl_object_t	*pd_images(struct work *);

/* The caller owns the verified, rewound image descriptor. */
int		 pd_image_open(struct work *, const char *, off_t *,
		    char [65], const char **);

#endif
