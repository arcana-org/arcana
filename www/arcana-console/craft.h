/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Pouria Mousavizadeh Tehrani <pouria@FreeBSD.org>
 */

/*
 * The consoles' consensus (Raft), as a state machine without I/O: what
 * comes in (a message, the time, a write proposed) changes it, and what
 * it says (messages to send, writes now committed to apply, its term and
 * vote and log to be kept on disk first) is taken out by the caller,
 * which owns the network, the disk and the clock.  Each write is a whole
 * document: the log is the writes not yet in every node's documents, and
 * the documents on disk are the snapshot.
 */

#ifndef CRAFT_H
#define CRAFT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define	CRAFT_NODES_MAX		9
#define	CRAFT_NAME_MAX		64
#define	CRAFT_WITNESS_TAIL_BYTES	(64U * 1024 * 1024)
#define	CRAFT_WITNESS_TAIL_COUNT	4096
#define	CRAFT_BATCH_MAX		64	/* writes in one append */
#define	CRAFT_ELECTION_MIN_MS	1500	/* a follower's patience, at least */
#define	CRAFT_ELECTION_SPAN_MS	1500	/* and a random part above it */
#define	CRAFT_HEARTBEAT_MS	400
/* A leader's lease: a majority answered what it sent this recently, it
 * is the one (less than CRAFT_ELECTION_MIN_MS: none of them votes for
 * another before it stops saying so).  Longer silent, it steps down. */
#define	CRAFT_LEASE_MS		(2 * CRAFT_HEARTBEAT_MS)
/* What the clocks of two nodes may drift apart in a lease, taken off
 * it. */
#define	CRAFT_DRIFT_MS		50
#define	CRAFT_RING		1024	/* the applied writes' terms kept */

enum craft_role { CRAFT_FOLLOWER, CRAFT_CANDIDATE, CRAFT_LEADER };

/* A write: a document as it is to be, or taken away. */
struct craft_entry {
	uint64_t	 term;
	uint64_t	 seq;
	char		*name;
	uint8_t		*body;
	size_t		 len;
	bool		 gone;
};

enum craft_msg_type {
	CRAFT_VOTE, CRAFT_VOTE_REPLY,
	CRAFT_APPEND, CRAFT_APPEND_REPLY,
	CRAFT_SNAPSHOT_NEEDED,		/* to the caller: send this one the docs */
};

struct craft_msg {
	enum craft_msg_type	 type;
	char			 from[CRAFT_NAME_MAX];
	char			 to[CRAFT_NAME_MAX];
	uint64_t		 term;
	/* vote: the candidate's newest write; append reply: the
	 * follower's newest write that agrees with the leader. */
	uint64_t		 last_term;
	uint64_t		 last_seq;
	bool			 granted;	/* vote reply */
	bool			 ok;		/* append reply */
	bool			 want_snapshot;	/* witness append reply */
	/* vote and its reply: a pre-vote (Raft's thesis, section 9.6),
	 * asked for term without the asker's own term raised. */
	bool			 pre;
	/* append: when the leader sent it, by its clock; the reply says
	 * it back, and the leader's lease is reckoned from it. */
	uint64_t		 sent_ms;
	/* append */
	uint64_t		 prev_term;
	uint64_t		 prev_seq;
	uint64_t		 commit;
	struct craft_entry	*entries;	/* the node's own, not copied */
	size_t			 nentries;
};

struct craft_peer {
	char		 name[CRAFT_NAME_MAX];
	uint64_t	 next;		/* the next write to send it */
	uint64_t	 match;		/* the newest it holds that agrees */
	bool		 voted;		/* gave its vote this term */
	bool		 inflight;	/* an append is out, unanswered */
	uint64_t	 sent_ms;
	/* Its newest answer this term: when what it answered was sent. */
	uint64_t	 acked_ms;
};

struct craft {
	char			 self[CRAFT_NAME_MAX];
	char			 witness[CRAFT_NAME_MAX];
	struct craft_peer	 peers[CRAFT_NODES_MAX - 1];
	int			 npeers;
	enum craft_role		 role;
	bool			 pre;		/* a candidate asking pre-votes */
	bool			 apply_blocked;	/* local store needs repair */
	uint64_t		 term;
	char			 voted_for[CRAFT_NAME_MAX];
	char			 leader[CRAFT_NAME_MAX];
	/* The log: the writes after base_seq (of base_term), in order. */
	struct craft_entry	*log;
	size_t			 nlog;
	size_t			 cap;
	uint64_t		 base_term;
	uint64_t		 base_seq;
	uint64_t		 commit;	/* the newest a majority holds */
	uint64_t		 applied;	/* the newest applied successfully */
	uint64_t		 now_ms;
	uint64_t		 election_at;	/* a follower's deadline */
	uint64_t		 heartbeat_at;	/* a leader's next beat */
	uint64_t		 led_at;	/* when it became the leader */
	uint64_t		 term_seq;	/* the leader's first write of it */
	uint64_t		 heard_ms;	/* a leader's last word, here */
	/* The writes applied: which term each was of. */
	struct {
		uint64_t	 seq;
		uint64_t	 term;
	}			 ring[CRAFT_RING];
	uint32_t		 rnd;
	/* What the caller takes out. */
	struct craft_msg	*out;
	size_t			 nout;
	size_t			 outcap;
	bool			 state_dirty;	/* term or vote to be kept */
	uint64_t		 log_dirty_from; /* writes from here to keep; 0 none */
	bool			 log_truncated;	/* and the log cut before them */
};

void	 craft_init(struct craft *, const char *, const char *const *, int,
	    const char *, uint64_t, uint32_t);
void	 craft_restore(struct craft *, uint64_t, const char *, uint64_t,
	    uint64_t);
int	 craft_restore_entry(struct craft *, uint64_t, uint64_t, const char *,
	    const uint8_t *, size_t, bool);
void	 craft_free(struct craft *);
void	 craft_tick(struct craft *, uint64_t);
bool	 craft_quorum_heard(const struct craft *, uint64_t);
bool	 craft_lease(const struct craft *);
bool	 craft_ready(const struct craft *);
bool	 craft_witness_pressure(const struct craft *);
void	 craft_recv(struct craft *, const struct craft_msg *);
int	 craft_propose(struct craft *, const char *, const uint8_t *, size_t,
	    bool, uint64_t *, uint64_t *);
void	 craft_snapshot_done(struct craft *, const char *, uint64_t);
bool	 craft_snapshot_wanted(const struct craft *, uint64_t, uint64_t);
void	 craft_snapshot_contact(struct craft *, uint64_t, const char *);
void	 craft_apply_snapshot(struct craft *, uint64_t, uint64_t);
void	 craft_install_snapshot(struct craft *, uint64_t, uint64_t, uint64_t,
	    const char *);
const struct craft_entry *craft_next_apply(const struct craft *);
void	 craft_mark_applied(struct craft *, const struct craft_entry *);
void	 craft_apply_blocked(struct craft *, bool);
bool	 craft_applied_as(const struct craft *, uint64_t, uint64_t);
void	 craft_compact(struct craft *, size_t);
const struct craft_entry *craft_entry_at(const struct craft *, uint64_t);
uint64_t craft_last_seq(const struct craft *);
uint64_t craft_last_term(const struct craft *);
/* Build a replacement without changing the local election or store. */
int	 craft_recovery_prepare(struct craft *, const struct craft *,
	    const struct craft *);
void	 craft_out_clear(struct craft *);
int	 craft_quorum(const struct craft *);

#endif
