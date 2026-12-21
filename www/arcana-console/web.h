/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Pouria Mousavizadeh Tehrani <pouria@FreeBSD.org>
 */

/*
 * The console's HTTP server, on libwebsockets(3): the requests and their
 * replies, the routes, a WebSocket, the tasks that run what takes time
 * on threads of their own, timers, and the small helpers the handlers
 * share (buffers, allocation, base64, the log).
 *
 * A handler runs on the server's loop, one at a time, and answers with
 * http_response(), returning WEB_OK; or it starts a task and returns
 * WEB_RETRY, and is run again once the task is done (or at once, when
 * it did not put the request to sleep), until it answers.  A request's
 * hdlr_extra is the handler's: the route's on_free is called before the
 * request goes, again while a task of it still runs, and hdlr_extra is
 * then freed with free(3).
 */

#ifndef WEB_H
#define WEB_H

#include <sys/types.h>
#include <sys/queue.h>

#include <pthread.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <syslog.h>

#define	WEB_ERROR	0
#define	WEB_OK		1
#define	WEB_RETRY	2

#define	HTTP_METHOD_GET		0x01
#define	HTTP_METHOD_POST	0x02
#define	HTTP_METHOD_PUT		0x04
#define	HTTP_METHOD_DELETE	0x08
#define	HTTP_METHOD_HEAD	0x10
#define	HTTP_METHOD_OPTIONS	0x20
#define	HTTP_METHOD_PATCH	0x40

#define	HTTP_STATUS_INTERNAL_ERROR	500

#define	WS_OP_TEXT	1
#define	WS_OP_BINARY	2

/* What a growing text is kept in. */
struct buf {
	char	*data;
	size_t	 offset;
	size_t	 length;
};

struct buf	*buf_alloc(size_t);
void		 buf_free(struct buf *);
void		 buf_append(struct buf *, const void *, size_t);
void		 buf_appendf(struct buf *, const char *, ...)
		    __printflike(2, 3);
void		 buf_appendv(struct buf *, const char *, va_list);
char		*buf_stringify(struct buf *, size_t *);
void		 buf_reset(struct buf *);

/* Allocation that does not come back without memory. */
void		*xmalloc(size_t);
void		*xcalloc(size_t, size_t);
void		*xrealloc(void *, size_t);
char		*xstrdup(const char *);

/* The log: syslog(3), or the standard error in the foreground; from
 * any thread. */
void		 log_msg(int, const char *, ...) __printflike(2, 3);
/* The console stops, its supervisor too: what is wrong is in the
 * configuration or the data, and starting again would not mend it. */
void		 fatalx(const char *, ...) __printflike(1, 2) __dead2;

/* Base64, the standard alphabet with padding; and the URL one, without
 * padding with B64_RAW.  WEB_OK, or WEB_ERROR. */
#define	B64_RAW		0x01
int		 b64_encode(const void *, size_t, char **);
int		 b64url_encode(const void *, size_t, char **, int);
int		 b64url_decode(const char *, uint8_t **, size_t *, int);

/* A WebSocket's end, for as long as the socket is open. */
struct conn;
typedef void	ws_connect_fn(struct conn *);
typedef void	ws_message_fn(struct conn *, uint8_t, void *, size_t);
typedef void	ws_disconnect_fn(struct conn *);

struct conn {
	void			*hdlr_extra;	/* the handler's */
	struct lws		*wsi;
	ws_connect_fn		*on_connect;
	ws_message_fn		*on_message;
	ws_disconnect_fn	*on_disconnect;
	STAILQ_HEAD(, wsmsg)	 out;		/* to be sent */
	struct buf		*in;		/* a message being received */
	bool			 closing;	/* closed once out is sent */
};

void		 ws_send(struct conn *, uint8_t, const void *, size_t);
/* What waits to be sent on it, in bytes. */
size_t		 ws_queued(const struct conn *);
/* The socket closed by the server, once what was sent is out. */
void		 ws_close(struct conn *);

/* The request's body, kept in memory whole. */
struct http_body {
	uint8_t	*data;
	size_t	 cap;		/* of data */
	size_t	 length;
	size_t	 offset;	/* how far http_body_read() has read */
};

struct http_header {
	TAILQ_ENTRY(http_header) list;
	char	*name;		/* in lower case */
	char	*value;
};
TAILQ_HEAD(http_header_list, http_header);

struct http_arg {
	TAILQ_ENTRY(http_arg) list;
	char	*name;
	char	*value;		/* decoded */
};

struct route;
struct task;
struct host_dns;
struct run_read;
struct workflow_read;
struct transfer_read;
struct feed_read;
struct store_snapshot;
struct ucl_object_s;
struct cplug_waiter;
struct cplug_state_read;
struct settings_waiter;

struct http_request {
	int			 method;
	char			*path;		/* decoded */
	char			*query_string;	/* escaped, as a URL has it */
	void			*hdlr_extra;	/* the handler's */
	struct host_dns		*host_dns;	/* host registry validation */
	struct workflow_read	*workflow_read;
	struct run_read		*run_read;	/* workflow run snapshot */
	struct transfer_read	*transfer_read;	/* transfer history */
	struct store_snapshot	*pfxlist_read;
	struct feed_read	*feeds_read;
	struct store_snapshot	*labels_read;
	struct store_snapshot	*templates_read;
	struct ucl_object_s	*template_input; /* while apply waits for disk */
	struct cplug_waiter	*cplug_waiter;	/* plugin catalogue check */
	struct cplug_state_read *cplug_state_read;
	struct settings_waiter	*settings_waiter; /* mounted GET preflight */
	struct conn		*owner;		/* of a WebSocket being made */
	struct http_body	*http_body;	/* NULL when it had none */

	/* The server's own. */
	struct lws		*wsi;		/* NULL once the client went */
	const struct route	*rt;
	struct http_header_list	 headers;
	TAILQ_HEAD(, http_arg)	 args;
	TAILQ_HEAD(, http_arg)	 cookies;
	LIST_HEAD(, task)	 tasks;		/* bound to it */
	struct http_header_list	 resp_headers;
	int			 status;	/* of the reply; 0: none yet */
	uint8_t			*resp;
	size_t			 resp_len, resp_off;
	bool			 headers_sent;
	bool			 pair_scanner;	/* owner code entry only */
	bool			 chunked;	/* a stream over HTTP/1.1: framed */
	struct buf		*stream;	/* a reply that does not end: what
						 * waits to be written */
	bool			 stream_end;
	int			 flags;
	TAILQ_ENTRY(http_request) list;
	uint64_t		 audit_ticket;
	size_t			 reply_pending;
	TAILQ_ENTRY(http_request) reply_link;
};

/* A route: an exact path, or a POSIX extended expression when it starts
 * with ^; its handler for the methods named, and what is called before
 * the request goes. */
typedef int	http_handler(struct http_request *);
typedef void	http_free_fn(struct http_request *);

struct route {
	const char	*path;
	http_handler	*handler;
	http_free_fn	*on_free;
	int		 methods;
};
extern const struct route	routes[];
extern const size_t		nroutes;

void		 http_response(struct http_request *, int, const void *,
		    size_t);
bool		 http_response_reset(struct http_request *);
const char	*web_peer(struct http_request *, char *, size_t);
void		 http_response_header(struct http_request *, const char *,
		    const char *);
/*
 * A reply whose length is not known first (Server-Sent Events, a file
 * read from a host): http_stream() sends the headers set, with no
 * length (over HTTP/1.1 chunked, so that a client kept open knows where
 * it ends; HTTP/2 frames its own); http_stream_put() each piece of its
 * body, in the worker; http_stream_end() ends it once what was put is
 * out.  The client going frees the request, its route's on_free first.
 */
void		 http_stream(struct http_request *, int);
void		 http_stream_put(struct http_request *, const void *, size_t);
void		 http_stream_end(struct http_request *);
int		 http_request_header(struct http_request *, const char *,
		    const char **);
int		 http_request_cookie(struct http_request *, const char *,
		    char **);
/* out: a char ** or a const char ** */
int		 http_argument_get_string(struct http_request *, const char *,
		    void *);
ssize_t		 http_body_read(struct http_request *, void *, size_t);
void		 http_request_sleep(struct http_request *);
void		 http_request_wakeup(struct http_request *);
/* The request becomes a WebSocket with these callbacks, on its own
 * connection (req->owner) whose hdlr_extra the handler may have set. */
void		 ws_handshake(struct http_request *, ws_connect_fn *,
		    ws_message_fn *, ws_disconnect_fn *);

/* Tasks: a function run on a thread of the pool, its struct task first
 * in the caller's.  Bound to a request, the request's handler runs again
 * once it is done; bound to a callback, the callback runs on the loop
 * whenever the task wrote on its channel and once it is done. */
#define	TASK_STATE_CREATED	1
#define	TASK_STATE_RUNNING	2
#define	TASK_STATE_FINISHED	3

struct task_msg;
typedef int	task_fn(struct task *);
typedef void	task_cb(struct task *);

/*
 * Who what a thread asks of the hosts is for: the program says (kind
 * and need are its own, hosts.c's); a kind of 0 is no one, for whom
 * nothing is asked.  A user's name is USER_NAME_MAX bytes at most, and
 * every copy of one refuses what would not fit (name_copy()), never
 * cuts it: a name cut is another user's.  uid, the user's stable id
 * where known: a user of the name with another id is not this one.
 */
#define	USER_NAME_MAX	64
#define	USER_NAME_LEN	(USER_NAME_MAX + 1)
#define	USER_ID_LEN	40		/* a user's stable id, with its NUL */

#define	P_F_NEWURI	0x01	/* may reach a URI no server has yet: the
				 * one a host is being added or moved to */

struct principal {
	int	kind;
	int	need;		/* the least role on each host reached */
	int	flags;		/* P_F_* */
	char	name[USER_NAME_LEN];
	char	uid[USER_ID_LEN];	/* "": not checked */
};

/* src into dst of len: false, and dst "", when it does not fit. */
bool		 name_copy(char *, size_t, const char *);

struct task {
	task_fn			*entry;
	task_cb			*cb;
	struct http_request	*req;
	struct http_request	*reply_to;
	int			 state;
	int			 result;
	bool			 queued;	/* on the loop's list of ready */
	bool			 destroyed;
	bool			 host;		/* uses a host slot in the pool */
	pthread_mutex_t		 lock;
	STAILQ_HEAD(, task_msg)	 chan;		/* from the task to the loop */
	TAILQ_ENTRY(task)	 list;
	LIST_ENTRY(task)	 rlist;		/* its request's */
	/* Whom it acts for, its request's or the one it was given: no
	 * one, unless one of the two. */
	struct principal	 who;
	/* Its request's, in words, and from where (web_describe()). */
	char			 words[256];
	char			 from[80];
};

/* The program's: whom a request acts for; this thread acting for one
 * (NULL: for no one). */
void		 web_principal(struct http_request *, struct principal *);
void		 web_act(const struct principal *);
/* The program's: who a request is, in words, and from where. */
void		 web_describe(struct http_request *, char *, size_t, char *,
		    size_t);
/* Who this thread acts for, in words, and from where: its request's
 * or its task's; "" for none (the console's own). */
void		 web_acting_words(char *, size_t, char *, size_t);
bool		 web_audit_defer(uint64_t);
void		 web_wake(void);
int		 audit_init(void);
void		 audit_quiesce(void);
bool		 audit_done(uint64_t);
/* The program's: said as the worker stops; its writes let finish. */
void		 hosts_tally_log(void);
void		 notif_quiesce(void);
void		 cplug_store_quiesce(void);
void		 feeds_signins_quiesce(void);
void		 auth_sessions_quiesce(void);
void		 credentials_quiesce(void);
void		 store_quiesce(void);

int		 task_worker_count(void);
void		 task_create(struct task *, task_fn *);
void		 task_bind_request(struct task *, struct http_request *);
void		 task_bind_callback(struct task *, task_cb *);
/* A completion callback whose task must finish before the current reply. */
void		 task_bind_reply(struct task *, task_cb *);
void		 task_bind_principal(struct task *, const struct principal *);
void		 task_run(struct task *);
/* Leave one worker available to local work when the pool has more than one. */
void		 task_run_host(struct task *);
int		 task_state(struct task *);
int		 task_finished(struct task *);
void		 task_destroy(struct task *);
void		 task_channel_write(struct task *, const void *, uint32_t);
/* The next message's length (what did not fit in len is dropped). */
uint32_t	 task_channel_read(struct task *, void *, uint32_t);
bool		 task_channel_pending(struct task *);

/* Timers on the loop: every ms, or once with TIMER_ONESHOT. */
#define	TIMER_ONESHOT	0x01
struct timer;
typedef void	timer_fn(void *, uint64_t);
struct timer	*timer_add(timer_fn *, uint64_t, void *, int);

/* The application's start, on the loop, once the server listens and
 * runs as its user. */
int		 arcw_init(void);
/* A warning every reply carries while the application says one (its
 * reads may be older than what it said it changed); NULL for none.  On
 * the loop, cheap. */
const char	*arcw_warning(void);
bool		 arcw_available(struct http_request *);
/* The web.conf the console reads. */
extern const char	*web_conf_path;
/* Its certificate and key, of server { }; NULL without TLS. */
extern const char	*web_certfile, *web_certkey;
/*
 * A client certificate asked for on the TLS listeners, verified by the
 * CA file (the console's), any accepted: web_peer_cert() gives a
 * request's where it verified (freed by the caller), else NULL.
 */
void		 web_client_ca(const char *);
/* Strict-Transport-Security's max-age over TLS, in seconds; 0 for none. */
void		 web_hsts(int);
struct x509_st;
struct x509_st	*web_peer_cert(struct http_request *);

#endif /* !WEB_H */
