/* SPDX-License-Identifier: BSD-2-Clause */
#ifndef ARCANA_ENROL_DEVICE_H
#define ARCANA_ENROL_DEVICE_H

#include <stdbool.h>

#define DEVICE_ORIGIN_SIZE 272

bool device_init(void);
bool device_origin(const char *, char [DEVICE_ORIGIN_SIZE]);
char *device_pair(const char *, const char *, const char *, long);
char *device_enrol_request(const char *, const char *);

#endif
