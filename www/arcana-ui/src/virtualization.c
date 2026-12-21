/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Pouria Mousavizadeh Tehrani <pouria@FreeBSD.org>
 */

/* Host inventory and typed jobs for Arcana's bhyve guests and images. */

#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "app.h"

enum inventory_kind { INV_VMS, INV_IMAGES, INV_COUNT };
enum inventory_status { INV_LOADING, INV_READY, INV_ERROR, INV_UNSUPPORTED };
enum vm_state { VM_UNKNOWN, VM_STOPPED, VM_RUNNING };
enum vm_verb { VM_CREATE, VM_START, VM_STOP, VM_REMOVE, VM_BUILD };

static const struct {
	const char	*path, *list;
} inventory[] = {
	[INV_VMS] = { "arcana-builder:builder/bhyve", "vm" },
	[INV_IMAGES] = { "arcana-builder:builder/images", "image" },
};

static const struct {
	const char	*action, *verb, *label;
} changes[] = {
	[VM_CREATE] = { "vm-create", "create", "Create VM" },
	[VM_START] = { "vm-start", "start", "Start" },
	[VM_STOP] = { "vm-stop", "stop", "Power off" },
	[VM_REMOVE] = { "vm-remove", "remove", "Remove" },
	[VM_BUILD] = { "vm-build", "image", "Build image" },
};

struct vm_inventory {
	ucl_object_t		*rows;
	enum inventory_status	 status;
	char			 error[256];
};

struct vm_read {
	unsigned int		 generation;
	enum inventory_kind	 kind;
};

static struct {
	char			 sid[9], host[65], uri[256], peer[65];
	unsigned int		 generation;
	struct vm_inventory	 lists[INV_COUNT];
	unsigned int		 review;
	enum vm_verb		 verb;
	bool			 previewing, reviewed;
	char			 name[33], image[32], target[40], title[160];
	char			 settings[160];
	char			*json;
} vm;

static bool
vm_shown(const struct server *s)
{

	return (s != NULL && s == cur_server() && app.screen == SCREEN_CONSOLE &&
	    app.node == NODE_HOST && app.tab == TAB_VIRTUALIZATION);
}

static bool
vm_admin(const struct server *s)
{
	const char	*role;

	role = jstr(host_entry(s->id), "role");
	return (role != NULL && strcmp(role, "admin") == 0);
}

static bool
vm_host_matches(const struct server *s)
{

	return (vm_shown(s) && strcmp(s->id, vm.sid) == 0 &&
	    strcmp(s->name, vm.host) == 0 && strcmp(s->uri, vm.uri) == 0 &&
	    strcmp(s->peer, vm.peer) == 0);
}

bool
virtualization_queue_valid(const struct server *s, const struct queued *q)
{

	return (s != NULL && strcmp(s->id, q->sid) == 0 &&
	    strcmp(s->name, q->host) == 0 && strcmp(s->uri, q->uri) == 0 &&
	    strcmp(s->peer, q->peer) == 0 && vm_admin(s));
}

static void
review_clear(void)
{

	vm.review++;
	vm.previewing = vm.reviewed = false;
	free(vm.json);
	vm.json = NULL;
	if (app.modal == MODAL_CONFIRM && strcmp(app.confirm.act,
	    "vm-apply") == 0)
		app.modal = MODAL_NONE;
}

static void
inventory_cb(int status, const ucl_object_t *o, const char *err, void *arg)
{
	struct vm_read		 read = *(struct vm_read *)arg;
	struct vm_inventory	*list;
	const ucl_object_t	*rows;

	free(arg);
	if (read.generation != vm.generation || !vm_host_matches(cur_server()))
		return;
	list = &vm.lists[read.kind];
	rows = jget(o, inventory[read.kind].list);
	if (status == 204 || (status == 200 && rows != NULL &&
	    ucl_object_type(rows) == UCL_ARRAY)) {
		list->status = INV_READY;
		if (rows != NULL)
			list->rows = ucl_object_copy(rows);
		return;
	}
	list->status = status == 404 && err != NULL &&
	    (strstr(err, "needs a newer arcana-agent") != NULL ||
	    strstr(err, "modules have no ") != NULL) ? INV_UNSUPPORTED :
	    INV_ERROR;
	snprintf(list->error, sizeof(list->error), "%s", err != NULL ? err :
	    "The agent returned an invalid inventory response.");
}

void
refresh_virtualization(struct server *s)
{
	struct vm_read	*read;
	size_t		 i;

	if (!vm_shown(s))
		return;
	review_clear();
	vm.generation++;
	strlcpy(vm.sid, s->id, sizeof(vm.sid));
	strlcpy(vm.host, s->name, sizeof(vm.host));
	strlcpy(vm.uri, s->uri, sizeof(vm.uri));
	strlcpy(vm.peer, s->peer, sizeof(vm.peer));
	for (i = 0; i < nitems(vm.lists); i++) {
		if (vm.lists[i].rows != NULL)
			ucl_object_unref(vm.lists[i].rows);
		memset(&vm.lists[i], 0, sizeof(vm.lists[i]));
		if ((read = malloc(sizeof(*read))) == NULL)
			abort();
		read->generation = vm.generation;
		read->kind = i;
		host_yread(s, inventory[i].path, "{}", NULL, false,
		    inventory_cb, read);
	}
}

/* An inventory and a review belong to the selected host and visit. */
void
virtualization_sync(struct server *s)
{

	if (vm_shown(s)) {
		if (!vm_host_matches(s)) {
			if (strcmp(vm.sid, s->id) == 0 &&
			    (vm.previewing || vm.reviewed))
				toast(true, "Host details changed. Preview the "
				    "virtualization change again.");
			refresh_virtualization(s);
		} else if ((vm.previewing || vm.reviewed) && !vm_admin(s)) {
			toast(true, "Host administrator access changed. "
			    "The virtualization review was cancelled.");
			review_clear();
		} else if (vm.reviewed && (app.modal != MODAL_CONFIRM ||
		    strcmp(app.confirm.act, "vm-apply") != 0))
			review_clear();
	} else if (vm.sid[0] != '\0') {
		vm.sid[0] = '\0';
		vm.generation++;
		review_clear();
	}
}

static bool
vm_name(const char *s, size_t max)
{
	static const char	alnum[] =
	    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

	return (s != NULL && s[0] != '\0' && strchr(alnum, s[0]) != NULL &&
	    strlen(s) <= max && s[strspn(s,
	    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-")]
	    == '\0');
}

static bool
vm_number(const char *s, size_t len, unsigned int min, unsigned int max)
{
	unsigned long	n;

	if (s == NULL || s[0] == '\0' || strlen(s) > len ||
	    s[strspn(s, "0123456789")] != '\0')
		return (false);
	n = strtoul(s, NULL, 10);
	return (n >= min && n <= max);
}

static bool
published(const ucl_object_t *row)
{
	const char	*state;

	state = jstr(row, "state");
	return (state != NULL && strcmp(state, "ready") == 0 &&
	    vm_name(jstr(row, "name"), 31));
}

static const ucl_object_t *
inventory_find(enum inventory_kind kind, const char *name, bool unique)
{
	const ucl_object_t	*row, *found = NULL;
	ucl_object_iter_t	 it = NULL;
	const char		*n;

	if (vm.lists[kind].status != INV_READY)
		return (NULL);
	while ((row = ucl_object_iterate(vm.lists[kind].rows, &it, true)) !=
	    NULL) {
		n = jstr(row, "name");
		if (n != NULL && strcmp(n, name) == 0) {
			if (!unique)
				return (row);
			if (found != NULL)
				return (NULL);
			found = row;
		}
	}
	return (found);
}

static enum vm_state
vm_state(const ucl_object_t *row)
{
	const ucl_object_t	*booted;
	const char		*state;
	int64_t			 cpus, memory;

	state = jstr(row, "state");
	booted = jget(row, "booted");
	cpus = jint(row, "cpus", 0);
	memory = jint(row, "memory", 0);
	if (state == NULL || booted == NULL ||
	    ucl_object_type(booted) != UCL_BOOLEAN ||
	    !vm_name(jstr(row, "name"), 32) || !vm_name(jstr(row, "image"), 31) ||
	    cpus < 1 || cpus > 4 || memory < 256 || memory > 4096 ||
	    jint(row, "disk-bytes", 0) <= 0)
		return (VM_UNKNOWN);
	if (strcmp(state, "stopped") == 0)
		return (VM_STOPPED);
	if (strcmp(state, "running") == 0)
		return (VM_RUNNING);
	return (VM_UNKNOWN);
}

static bool
vm_pending(const struct server *s, const char *target)
{
	int	i;

	for (i = 0; i < app.nops; i++)
		if (app.ops[i].what == JOB_VIRTUALIZATION &&
		    app.ops[i].state == OP_RUNNING &&
		    strcmp(app.ops[i].sid, s->id) == 0 &&
		    strcmp(app.ops[i].target, target) == 0)
			return (true);
	for (i = 0; i < app.nbatch; i++)
		if (app.batch[i].what == JOB_VIRTUALIZATION &&
		    virtualization_queue_valid(s, &app.batch[i]) &&
		    strcmp(app.batch[i].target, target) == 0)
			return (true);
	return (false);
}

static bool
can_change(struct server *s)
{

	if (!vm_host_matches(s) || !vm_admin(s) || vm_pending(s, vm.target))
		return (false);
	switch (vm.verb) {
	case VM_CREATE:
		return (vm.lists[INV_VMS].status == INV_READY &&
		    inventory_find(INV_VMS, vm.name, false) == NULL &&
		    published(inventory_find(INV_IMAGES, vm.image, true)));
	case VM_BUILD:
		return (vm.lists[INV_IMAGES].status == INV_READY &&
		    inventory_find(INV_IMAGES, vm.name, false) == NULL);
	case VM_STOP:
		return (vm_state(inventory_find(INV_VMS, vm.name, true)) ==
		    VM_RUNNING);
	case VM_START:
	case VM_REMOVE:
		return (vm_state(inventory_find(INV_VMS, vm.name, true)) ==
		    VM_STOPPED);
	}
	return (false);
}

static void
preview_cb(int status, const ucl_object_t *o, const char *err, void *arg)
{
	unsigned int		 serial = *(unsigned int *)arg;
	struct server		*s;
	const ucl_object_t	*steps, *step;
	ucl_object_iter_t	 it = NULL;
	const char		*note, *st, *effect, *say;
	char			 msg[1024], seq[24];
	bool			 root = false, failed = false, danger;

	free(arg);
	if (serial != vm.review)
		return;
	vm.previewing = false;
	if ((s = cur_server()) == NULL || !can_change(s) ||
	    app.modal != MODAL_NONE) {
		review_clear();
		return;
	}
	steps = jget(o, "step");
	note = jstr(o, "note.0");
	if (steps != NULL && ucl_object_type(steps) == UCL_ARRAY)
		while ((step = ucl_object_iterate(steps, &it, true)) != NULL) {
			st = jstr(step, "status");
			failed |= st == NULL || strcmp(st, "ok") != 0;
			root |= jint(step, "parent", 0) == -1;
		}
	/* Ordinary jobs have no success notes. A refusal can use HTTP 200. */
	if (status != 200 || !root || failed || note != NULL) {
		toast(true, "Preview failed: %s", err != NULL ? err :
		    note != NULL ? note : "The agent did not approve this change");
		review_clear();
		return;
	}
	effect = vm.verb == VM_STOP ? "This immediately powers off the guest. "
	    "Unsaved data may be lost." :
	    vm.verb == VM_REMOVE ? "This permanently deletes the stopped "
	    "guest and its private disk." :
	    vm.verb == VM_CREATE ? "The new VM is stopped and has a private "
	    "disk copied from the published image." :
	    vm.verb == VM_BUILD ? "The image is published on this host when "
	    "the build finishes." : "This starts the guest from its private disk.";
	snprintf(msg, sizeof(msg), "Host %s%s%s\n\n%s\n\n"
	    "The agent's preview passed.", s->name,
	    vm.settings[0] != '\0' ? "\n" : "", vm.settings, effect);
	snprintf(seq, sizeof(seq), "%u", vm.review);
	danger = vm.verb == VM_STOP || vm.verb == VM_REMOVE;
	say = app.queue_on ? "Queue change" : changes[vm.verb].label;
	vm.reviewed = true;
	confirm(vm.title, msg, say, danger, vm.verb == VM_REMOVE ? vm.name :
	    NULL, "vm-apply", seq, "");
}

static void
job_word(struct html *b, const char *key, const char *value)
{
	char	*word, *quoted;

	if (asprintf(&word, "%s=%s", key, value) == -1)
		abort();
	quoted = json_quote(word);
	h_raw(b, quoted);
	free(quoted);
	free(word);
}

static void
vm_preview(struct server *s, enum vm_verb verb, const char *name,
    const char *image, const ucl_object_t *f)
{
	struct html	 b = { 0 };
	unsigned int	*serial;

	if (!vm_host_matches(s) || vm.previewing || app.modal != MODAL_NONE)
		return;
	if ((verb == VM_CREATE || verb == VM_BUILD) &&
	    inventory_find(verb == VM_CREATE ? INV_VMS : INV_IMAGES, name,
	    false) != NULL) {
		toast(true, "%s already has that name on this host",
		    verb == VM_CREATE ? "A VM" : "An image");
		return;
	}
	review_clear();
	vm.verb = verb;
	strlcpy(vm.name, name, sizeof(vm.name));
	strlcpy(vm.image, image != NULL ? image : "", sizeof(vm.image));
	snprintf(vm.target, sizeof(vm.target), "%s:%s", verb == VM_BUILD ?
	    "image" : "vm", name);
	if (!can_change(s)) {
		toast(true, "This change is unavailable. Refresh the inventory.");
		return;
	}
	snprintf(vm.title, sizeof(vm.title), "%s %s", changes[verb].label,
	    name);
	h_strf(&b, "{\"kind\":\"%s\",\"verb\":\"%s\",\"args\":[",
	    verb == VM_BUILD ? "poudriere" : "bhyve", changes[verb].verb);
	job_word(&b, "name", name);
	vm.settings[0] = '\0';
	if (verb == VM_CREATE) {
		snprintf(vm.settings, sizeof(vm.settings), "Image %s, %s vCPUs, "
		    "%s MiB of memory", image, jstr(f, "cpus"), jstr(f, "memory"));
		h_raw(&b, ",");
		job_word(&b, "image", image);
		h_raw(&b, ",");
		job_word(&b, "cpus", jstr(f, "cpus"));
		h_raw(&b, ",");
		job_word(&b, "memory", jstr(f, "memory"));
	} else if (verb == VM_BUILD) {
		snprintf(vm.settings, sizeof(vm.settings), "Build jail %s, %s GiB",
		    jstr(f, "jail"), jstr(f, "size"));
		h_raw(&b, ",");
		job_word(&b, "jail", jstr(f, "jail"));
		h_raw(&b, ",");
		job_word(&b, "size", jstr(f, "size"));
	}
	h_raw(&b, "]}");
	vm.json = h_take(&b);
	if ((serial = malloc(sizeof(*serial))) == NULL)
		abort();
	*serial = vm.review;
	vm.previewing = true;
	job_preview(s, vm.json, preview_cb, serial);
}

bool
virtualization_action(const char *act, const char *arg, const char *value)
{
	struct server	*s;
	enum vm_verb	 verb;
	char		*json, seq[24];

	(void)value;
	if (strcmp(act, "vm-apply") == 0) {
		s = cur_server();
		snprintf(seq, sizeof(seq), "%u", vm.review);
		if (!vm.reviewed || strcmp(arg, seq) != 0 || !can_change(s))
			return (true);
		json = vm.json;
		vm.json = NULL;
		review_clear();
		job_send_host(s, json, vm.title, JOB_VIRTUALIZATION, vm.target);
		return (true);
	}
	for (verb = VM_START; verb <= VM_REMOVE; verb++) {
		if (strcmp(act, changes[verb].action) != 0)
			continue;
		s = cur_server();
		if (vm_shown(s) && vm_admin(s) && vm_name(arg, 32))
			vm_preview(s, verb, arg, NULL, NULL);
		return (true);
	}
	return (false);
}

bool
virtualization_form(const char *form, const ucl_object_t *f)
{
	struct server	*s;
	const char	*name, *image, *jail, *size;

	if (strcmp(form, "vm-create") != 0 && strcmp(form, "vm-build") != 0)
		return (false);
	s = cur_server();
	if (!vm_host_matches(s) || !vm_admin(s))
		return (true);
	name = jstr(f, "name");
	if (strcmp(form, "vm-create") == 0) {
		image = jstr(f, "image");
		if (!vm_name(name, 32) || !vm_name(image, 31) ||
		    !vm_number(jstr(f, "cpus"), 4, 1, 4) ||
		    !vm_number(jstr(f, "memory"), 4, 256, 4096)) {
			toast(true, "Enter a valid VM name, a published image, "
			    "1–4 vCPUs and 256–4096 MiB of memory");
			return (true);
		}
		vm_preview(s, VM_CREATE, name, image, f);
	} else {
		jail = jstr(f, "jail");
		size = jstr(f, "size");
		if (!vm_name(name, 31) || jail == NULL || jail[0] == '\0' ||
		    jail[0] == '-' || strlen(jail) > 64 || jail[strspn(jail,
		    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_:+-")]
		    != '\0' || !vm_number(size, 2, 1, 16) || size[0] == '0') {
			toast(true, "Enter a host Poudriere build jail, a valid "
			    "image name and a size of 1–16 GiB");
			return (true);
		}
		vm_preview(s, VM_BUILD, name, NULL, f);
	}
	return (true);
}

static bool
inventory_view(struct html *h, enum inventory_kind kind, const char *empty)
{
	const struct vm_inventory	*list = &vm.lists[kind];

	switch (list->status) {
	case INV_LOADING:
		h_raw(h, "<p class=\"dim\" role=\"status\">Loading inventory…</p>");
		return (false);
	case INV_UNSUPPORTED:
		h_raw(h, "<p class=\"notice warn\">This host's agent does not "
		    "support this inventory. Update the agent to use it. ");
		h_txt(h, list->error);
		h_raw(h, "</p>");
		return (false);
	case INV_ERROR:
		h_raw(h, "<p class=\"notice bad\">Could not read inventory. ");
		h_txt(h, list->error);
		h_raw(h, "</p>");
		return (false);
	case INV_READY:
		if (ucl_array_size(list->rows) > 0)
			return (true);
		h_raw(h, "<p class=\"dim\">");
		h_txt(h, empty);
		h_raw(h, "</p>");
		return (false);
	}
	return (false);
}

static void
row_button(struct html *h, enum vm_verb verb, const char *name)
{

	h_fmt(h, "<button type=\"button\" class=\"%s small\" data-act=\"%s\"",
	    verb == VM_START ? "ghost" : "danger", changes[verb].action);
	h_attr(h, "data-arg", name);
	h_fmt(h, "%s>%s</button>", vm.previewing ? " disabled" : "",
	    changes[verb].label);
}

static void
vm_row(struct html *h, const struct server *s, const ucl_object_t *row,
    bool admin)
{
	enum vm_state		 state;
	const ucl_object_t	*booted;
	const char		*name, *boot;
	char			 disk[32], target[40];
	int64_t			 cpus, memory, bytes;

	name = jstr(row, "name");
	state = vm_state(row);
	booted = jget(row, "booted");
	boot = booted == NULL || ucl_object_type(booted) != UCL_BOOLEAN ?
	    "Unknown" : jbool(row, "booted") ? (state == VM_STOPPED ?
	    "Observed previously" : state == VM_RUNNING ? "Observed" :
	    "Unknown") : "Not observed";
	cpus = jint(row, "cpus", 0);
	memory = jint(row, "memory", 0);
	bytes = jint(row, "disk-bytes", 0);
	fmt_bytes(disk, sizeof(disk), bytes);
	h_raw(h, "<tr><td><b>");
	h_txt(h, name != NULL ? name : "Unknown VM");
	h_fmt(h, "</b></td><td><span class=\"chip%s\">%s</span></td><td>",
	    state == VM_RUNNING ? " st-up" : "", state == VM_RUNNING ?
	    "Running" : state == VM_STOPPED ? "Stopped" : "Unknown");
	h_txt(h, boot);
	h_raw(h, "</td><td>");
	h_txt(h, jstr(row, "image") != NULL ? jstr(row, "image") : "—");
	h_raw(h, "</td><td>");
	if (cpus > 0)
		h_fmt(h, "%lld", (long long)cpus);
	else
		h_raw(h, "—");
	h_raw(h, "</td><td>");
	if (memory > 0)
		h_fmt(h, "%lld MiB", (long long)memory);
	else
		h_raw(h, "—");
	h_raw(h, "</td><td>");
	h_txt(h, bytes > 0 ? disk : "—");
	h_raw(h, "</td>");
	if (admin) {
		snprintf(target, sizeof(target), "vm:%s", name != NULL ? name : "");
		h_raw(h, "<td class=\"acts\">");
		if (state == VM_UNKNOWN ||
		    inventory_find(INV_VMS, name, true) != row)
			h_raw(h, "<span class=\"dim\">Actions unavailable</span>");
		else if (vm_pending(s, target))
			h_raw(h, "<span class=\"dim\">Change pending</span>");
		else if (state == VM_RUNNING)
			row_button(h, VM_STOP, name);
		else {
			row_button(h, VM_START, name);
			row_button(h, VM_REMOVE, name);
		}
		h_raw(h, "</td>");
	}
	h_raw(h, "</tr>");
}

static void
image_rows(struct html *h)
{
	const ucl_object_t	*row;
	ucl_object_iter_t	 it = NULL;
	const char		*name, *jail, *version, *arch, *state;
	int64_t			 gi;

	if (!inventory_view(h, INV_IMAGES, "No published images on this host."))
		return;
	h_raw(h, "<table class=\"net cards\" aria-label=\"Published images\">"
	    "<thead><tr><th scope=\"col\">Image</th><th scope=\"col\">"
	    "Build jail</th><th scope=\"col\">FreeBSD</th><th scope=\"col\">"
	    "Architecture</th><th scope=\"col\">Size</th><th scope=\"col\">"
	    "State</th></tr></thead><tbody>");
	while ((row = ucl_object_iterate(vm.lists[INV_IMAGES].rows, &it, true))
	    != NULL) {
		name = jstr(row, "name");
		jail = jstr(row, "jail");
		version = jstr(row, "version");
		arch = jstr(row, "arch");
		state = jstr(row, "state");
		gi = jint(row, "size", 0);
		h_raw(h, "<tr><td><b>");
		h_txt(h, name != NULL ? name : "Unknown image");
		h_raw(h, "</b></td><td>");
		h_txt(h, jail != NULL ? jail : "—");
		h_raw(h, "</td><td>");
		h_txt(h, version != NULL ? version : "—");
		h_raw(h, "</td><td>");
		h_txt(h, arch != NULL ? arch : "—");
		h_raw(h, "</td><td>");
		if (gi > 0)
			h_fmt(h, "%lld GiB", (long long)gi);
		else
			h_raw(h, "—");
		h_raw(h, "</td><td>");
		h_txt(h, published(row) ? "Ready" : state != NULL ? state : "Unknown");
		h_raw(h, "</td></tr>");
	}
	h_raw(h, "</tbody></table>");
}

static void
create_vm(struct html *h)
{
	const ucl_object_t	*row;
	ucl_object_iter_t	 it = NULL;
	const char		*name;
	bool			 has_image = false;

	h_raw(h, "<form class=\"secform vm-form\" data-form=\"vm-create\">"
	    "<h4>Create VM</h4><label>Name <input id=\"vm-name\" name=\"name\" "
	    "maxlength=\"32\" pattern=\"[A-Za-z0-9][A-Za-z0-9_\\-]*\" "
	    "required spellcheck=\"false\"></label><label>Published image "
	    "<select id=\"vm-image\" name=\"image\" required>"
	    "<option value=\"\">Choose an image</option>");
	while ((row = ucl_object_iterate(vm.lists[INV_IMAGES].rows, &it, true))
	    != NULL) {
		name = jstr(row, "name");
		if (!published(row) ||
		    inventory_find(INV_IMAGES, name, true) != row)
			continue;
		has_image = true;
		h_raw(h, "<option");
		h_attr(h, "value", name);
		h_raw(h, ">");
		h_txt(h, name);
		h_raw(h, "</option>");
	}
	h_raw(h, "</select></label><label>vCPUs <input id=\"vm-cpus\" name=\"cpus\" "
	    "type=\"number\" min=\"1\" max=\"4\" value=\"1\" required></label>"
	    "<label>Memory (MiB) <input id=\"vm-memory\" name=\"memory\" "
	    "type=\"number\" min=\"256\" max=\"4096\" value=\"512\" required>"
	    "</label>");
	if (!has_image)
		h_raw(h, "<p class=\"help\">A ready image is required to create a VM.</p>");
	h_fmt(h, "<div class=\"actions\"><button type=\"submit\"%s>Create VM"
	    "</button></div></form>", !has_image || vm.previewing ?
	    " disabled" : "");
}

static void
build_image(struct html *h)
{

	h_fmt(h, "<form class=\"secform vm-form\" data-form=\"vm-build\">"
	    "<h4>Build Poudriere image</h4><label>Host Poudriere build jail "
	    "<input id=\"vm-build-jail\" name=\"jail\" maxlength=\"64\" required "
	    "spellcheck=\"false\"></label><label>Image name <input "
	    "id=\"vm-build-name\" name=\"name\" maxlength=\"31\" required "
	    "pattern=\"[A-Za-z0-9][A-Za-z0-9_\\-]*\" spellcheck=\"false\">"
	    "</label><label>Size (GiB) <input id=\"vm-build-size\" name=\"size\" "
	    "type=\"number\" min=\"1\" max=\"16\" value=\"4\" required></label>"
	    "<div class=\"actions\"><button type=\"submit\"%s>Build image"
	    "</button></div></form>", vm.previewing ? " disabled" : "");
}

static void
vm_activity(struct html *h, const struct server *s)
{
	const struct op	*op;
	int		 i;

	for (i = 0; i < app.nops; i++) {
		op = &app.ops[i];
		if (op->what != JOB_VIRTUALIZATION || strcmp(op->sid, s->id) != 0)
			continue;
		h_fmt(h, "<div class=\"notice%s\"><button class=\"ghost small\" "
		    "data-act=\"trace\" data-arg=\"%d\">", op->state == OP_FAILED ?
		    " bad" : "", op->id);
		h_txt(h, op->title);
		h_raw(h, "</button> <span role=\"status\">");
		h_txt(h, op->state == OP_RUNNING ? (op->stage[0] != '\0' ?
		    op->stage : "Submitting") : op->state == OP_OK ? "Done" :
		    "Failed");
		h_raw(h, "</span></div>");
		break;
	}
}

void
view_virtualization(struct html *h, struct server *s)
{
	const ucl_object_t	*row;
	ucl_object_iter_t	 it = NULL;
	bool			 admin;

	admin = vm_admin(s);
	h_raw(h, "<section class=\"virtualization\" aria-label=\"Virtualization\">"
	    "<h3>Virtual machines</h3>");
	if (admin)
		vm_activity(h, s);
	if (vm.previewing)
		h_raw(h, "<p class=\"dim\" role=\"status\">Checking the change with "
		    "the host…</p>");
	if (inventory_view(h, INV_VMS, "No managed virtual machines on this host.")) {
		h_raw(h, "<table class=\"net cards\" aria-label=\"Virtual machines\">"
		    "<thead><tr><th scope=\"col\">Name</th><th scope=\"col\">State"
		    "</th><th scope=\"col\">Boot evidence</th><th scope=\"col\">"
		    "Image</th><th scope=\"col\">vCPUs</th><th scope=\"col\">"
		    "Memory</th><th scope=\"col\">Private disk</th>");
		if (admin)
			h_raw(h, "<th scope=\"col\">Actions</th>");
		h_raw(h, "</tr></thead><tbody>");
		while ((row = ucl_object_iterate(vm.lists[INV_VMS].rows, &it,
		    true)) != NULL)
			vm_row(h, s, row, admin);
		h_raw(h, "</tbody></table>");
	}
	if (admin && vm.lists[INV_VMS].status == INV_READY &&
	    vm.lists[INV_IMAGES].status == INV_READY)
		create_vm(h);
	h_raw(h, "<h3>Published images</h3>");
	image_rows(h);
	if (admin && vm.lists[INV_IMAGES].status == INV_READY)
		build_image(h);
	h_raw(h, "</section>");
}
