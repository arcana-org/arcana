/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Pouria Mousavizadeh Tehrani <pouria@FreeBSD.org>
 */

#ifndef ARCANA_BHYVE_H
#define ARCANA_BHYVE_H

#include <ucl.h>

struct arc_job_spec;
struct work;

const char	*bhyve_check(const struct arc_job_spec *);
char		*bhyve_title(const struct arc_job_spec *);
int		 do_bhyve_job(struct work *, const struct arc_job_spec *,
		    const char **);
ucl_object_t	*bhyve_list(struct work *);
int		 bhyve_wait(int, char **);

#endif
