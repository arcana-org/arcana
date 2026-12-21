/* SPDX-License-Identifier: BSD-2-Clause */
#include <sys/param.h>

#include <netinet/in.h>
#include <arpa/inet.h>
#include <curl/curl.h>
#include <err.h>
#include <errno.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <ucl.h>

#include "device.h"

#define DEVICE_CODE_SIZE 65
#define PAIRING_LIMIT 4096
#define ENROL_LIMIT (256 * 1024)
#define HTTP_MS 6000
#define CONNECT_MS 3000
#define MAX_EXPIRES 300
#define MAX_INTERVAL 30

static const char start_path[] = "/api/auth/device/start";
static const char poll_path[] = "/api/auth/device/poll";
static const char cancel_path[] = "/api/auth/device/cancel";
static volatile sig_atomic_t interrupted;

struct response {
	char	*body;
	size_t	 length, limit;
};

static void
stop(int signum)
{
	(void)signum;
	interrupted = 1;
}

static uint64_t
now_ms(void)
{
	struct timespec now;

	if (clock_gettime(CLOCK_MONOTONIC, &now) != 0)
		err(1, "clock_gettime");
	return ((uint64_t)now.tv_sec * 1000 + (uint64_t)now.tv_nsec / 1000000);
}

bool
device_init(void)
{
	const curl_version_info_data *version;

	if (curl_global_init(CURL_GLOBAL_DEFAULT) != CURLE_OK)
		return (false);
	version = curl_version_info(CURLVERSION_NOW);
	return ((version->features & CURL_VERSION_SSL) != 0 &&
	    (version->features & CURL_VERSION_ASYNCHDNS) != 0);
}

bool
device_origin(const char *input, char out[DEVICE_ORIGIN_SIZE])
{
	const char *authority;
	char *host = NULL;
	CURLU *url;
	size_t n;
	bool ok;

	if (strncmp(input, "https://", 8) != 0)
		return (false);
	authority = input + 8;
	n = strspn(authority, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789.-:[]");
	if (n == 0 || (authority[n] != '\0' && strcmp(authority + n, "/") != 0) ||
	    n >= DEVICE_ORIGIN_SIZE - 8)
		return (false);
	memcpy(out, input, n + 8);
	out[n + 8] = '\0';
	url = curl_url();
	if (url == NULL)
		return (false);
	ok = curl_url_set(url, CURLUPART_URL, out, CURLU_DISALLOW_USER) == CURLUE_OK &&
	    curl_url_get(url, CURLUPART_HOST, &host, 0) == CURLUE_OK && *host != '\0';
	curl_free(host);
	curl_url_cleanup(url);
	return (ok);
}

static bool
host_valid(const char *host)
{
	struct in6_addr address;
	const char *p, *start;

	if (host == NULL || *host == '\0' || strlen(host) > 253)
		return (false);
	if (strchr(host, ':') != NULL)
		return (inet_pton(AF_INET6, host, &address) == 1);
	start = host;
	for (p = host;; p++) {
		if (*p == '.' || *p == '\0') {
			if (p == start || p - start > 63 || *start == '-' || p[-1] == '-')
				return (false);
			if (*p == '\0')
				return (true);
			start = p + 1;
		} else if (strchr("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-", *p) == NULL) {
			return (false);
		}
	}
}

static size_t
body_read(char *data, size_t size, size_t count, void *context)
{
	struct response *response = context;
	size_t bytes = size * count;

	if (bytes > response->limit - response->length)
		return (0);
	memcpy(response->body + response->length, data, bytes);
	response->length += bytes;
	return (bytes);
}

static int
progress(void *context, curl_off_t dl, curl_off_t have, curl_off_t ul, curl_off_t have_ul)
{
	(void)context;
	(void)dl;
	(void)have;
	(void)ul;
	(void)have_ul;
	return (interrupted != 0);
}

/* Closed routes over one verified HTTPS authority. Error bodies stay in memory. */
static char *
request(const char *origin, const char *path, const char *body, long timeout,
    bool cancelable, size_t limit, long *http)
{
	static const char json[] = "application/json";
	struct response response = {.limit = limit};
	struct curl_slist *headers = NULL;
	char url[DEVICE_ORIGIN_SIZE + sizeof(cancel_path)], *mime = NULL, *result = NULL;
	CURL *curl;

	*http = 0;
	if ((curl = curl_easy_init()) == NULL)
		return (NULL);
	if ((response.body = calloc(limit + 1, 1)) == NULL ||
	    (headers = curl_slist_append(NULL, "Content-Type: application/json")) == NULL)
		goto done;
	snprintf(url, sizeof(url), "%s%s", origin, path);
#define SET(name, value) do { \
	if (curl_easy_setopt(curl, name, value) != CURLE_OK) \
		goto done; \
} while (0)
	SET(CURLOPT_URL, url);
	if (body != NULL) {
		SET(CURLOPT_POST, 1L);
		SET(CURLOPT_POSTFIELDS, body);
		SET(CURLOPT_POSTFIELDSIZE, (long)strlen(body));
	}
	SET(CURLOPT_HTTPHEADER, headers);
	SET(CURLOPT_PROTOCOLS_STR, "https");
	SET(CURLOPT_REDIR_PROTOCOLS_STR, "https");
	SET(CURLOPT_PROXY, "");
	SET(CURLOPT_FOLLOWLOCATION, 0L);
	SET(CURLOPT_SSL_VERIFYPEER, 1L);
	SET(CURLOPT_SSL_VERIFYHOST, 2L);
	SET(CURLOPT_SSLVERSION, (long)CURL_SSLVERSION_TLSv1_2);
	SET(CURLOPT_NETRC, (long)CURL_NETRC_IGNORED);
	SET(CURLOPT_NOSIGNAL, 1L);
	SET(CURLOPT_CONNECTTIMEOUT_MS, (long)CONNECT_MS);
	SET(CURLOPT_TIMEOUT_MS, timeout);
	SET(CURLOPT_MAXFILESIZE_LARGE, (curl_off_t)limit);
	SET(CURLOPT_WRITEDATA, &response);
	SET(CURLOPT_WRITEFUNCTION, body_read);
#ifdef ARCANA_ENROL_TEST_TLS
	const char *test_ca = getenv("ARCANA_ENROL_TEST_CA");
	if (test_ca != NULL)
		SET(CURLOPT_CAINFO, test_ca);
#endif
	if (cancelable) {
		SET(CURLOPT_NOPROGRESS, 0L);
		SET(CURLOPT_XFERINFOFUNCTION, progress);
	}
#undef SET
	if (curl_easy_perform(curl) != CURLE_OK)
		goto done;
	curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, http);
	curl_easy_getinfo(curl, CURLINFO_CONTENT_TYPE, &mime);
	if ((*http != 200 && *http != 400) || mime == NULL ||
	    strncasecmp(mime, json, sizeof(json) - 1) != 0 ||
	    (mime[sizeof(json) - 1] != '\0' && mime[sizeof(json) - 1] != ';') ||
	    memchr(response.body, '\0', response.length) != NULL)
		goto done;
	result = response.body;
	response.body = NULL;
done:
	curl_slist_free_all(headers);
	curl_easy_cleanup(curl);
	if (response.body != NULL)
		explicit_bzero(response.body, response.length);
	free(response.body);
	return (result);
}

char *
device_enrol_request(const char *origin, const char *body)
{
	long http;
	char *reply = request(origin, "/api/enrol", body, HTTP_MS, false, ENROL_LIMIT, &http);

	if (reply != NULL && http != 200) {
		explicit_bzero(reply, strlen(reply));
		free(reply);
		return (NULL);
	}
	return (reply);
}

static ucl_object_t *
object(char *reply)
{
	struct ucl_parser *parser;
	ucl_object_t *root = NULL;
	size_t length;

	if (reply == NULL)
		return (NULL);
	length = strlen(reply);
	parser = ucl_parser_new(UCL_PARSER_NO_IMPLICIT_ARRAYS |
	    UCL_PARSER_DISABLE_MACRO | UCL_PARSER_NO_TIME);
	if (parser != NULL) {
		if (ucl_parser_add_chunk_full(parser, (const unsigned char *)reply,
		    length, 0, UCL_DUPLICATE_ERROR, UCL_PARSE_UCL))
			root = ucl_parser_get_object(parser);
		ucl_parser_free(parser);
	}
	explicit_bzero(reply, length);
	free(reply);
	if (root != NULL && ucl_object_type(root) != UCL_OBJECT) {
		ucl_object_unref(root);
		root = NULL;
	}
	return (root);
}

static const char *
string(const ucl_object_t *root, const char *key)
{
	const ucl_object_t *value = root != NULL ? ucl_object_lookup(root, key) : NULL;
	const char *text;
	size_t len;

	if (value == NULL || ucl_object_type(value) != UCL_STRING)
		return (NULL);
	text = ucl_object_tolstring(value, &len);
	return (text != NULL && strlen(text) == len ? text : NULL);
}

static bool
is(const ucl_object_t *root, const char *key, const char *expect)
{
	const char *text = string(root, key);

	return (text != NULL && strcmp(text, expect) == 0);
}

static int64_t
integer(const ucl_object_t *root, const char *key)
{
	const ucl_object_t *value = root != NULL ? ucl_object_lookup(root, key) : NULL;

	return (value != NULL && ucl_object_type(value) == UCL_INT ? ucl_object_toint(value) : -1);
}

static bool
user_valid(const char *code)
{
	static const char alphabet[] = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

	if (code == NULL || strlen(code) != 9 || code[4] != '-')
		return (false);
	for (size_t i = 0; i < 9; i++)
		if (i != 4 && strchr(alphabet, code[i]) == NULL)
			return (false);
	return (true);
}

static void
wait_until(uint64_t deadline)
{
	int error;
	struct timespec target = { .tv_sec = (time_t)(deadline / 1000),
	    .tv_nsec = (long)(deadline % 1000) * 1000000 };

	while (!interrupted && (error = clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME,
	    &target, NULL)) == EINTR)
		continue;
}

char *
device_pair(const char *origin, const char *name, const char *host, long port)
{
	struct sigaction act = {.sa_handler = stop}, old_int, old_term;
	ucl_object_t *input, *root = NULL;
	unsigned char *start;
	const char *secret, *code, *complete, *reason = "invalid device authorization response";
	char expected[sizeof("/pair?code=ABCD-EFGH")];
	char payload[sizeof("{\"client\":\"agent\",\"device_code\":\"\"}") + DEVICE_CODE_SIZE] = "";
	char *token = NULL, *reply;
	int64_t expires, interval;
	long http;
	uint64_t begin, deadline, next, now;
	bool pending;

	if (name == NULL || name[0] == '\0' || strlen(name) > 64 ||
	    strcspn(name, "\r\n\t\033") != strlen(name) || !host_valid(host) || port < 1 || port > 65535)
		errx(1, "device authorization requires a name and advertised DNS name or IP address");
	if ((input = ucl_object_typed_new(UCL_OBJECT)) == NULL)
		errx(1, "cannot build device authorization request");
	ucl_object_insert_key(input, ucl_object_fromstring("agent"), "client", 0, false);
	ucl_object_insert_key(input, ucl_object_fromstring(name), "name", 0, false);
	ucl_object_insert_key(input, ucl_object_fromstring(host), "host", 0, false);
	ucl_object_insert_key(input, ucl_object_fromint(port), "port", 0, false);
	start = ucl_object_emit(input, UCL_EMIT_JSON_COMPACT);
	ucl_object_unref(input);
	if (start == NULL)
		errx(1, "cannot build device authorization request");
	sigemptyset(&act.sa_mask);
	if (sigaction(SIGINT, &act, &old_int) == -1 || sigaction(SIGTERM, &act, &old_term) == -1)
		err(1, "sigaction");
	interrupted = 0;
	begin = now_ms();
	reply = request(origin, start_path, (const char *)start, HTTP_MS, true, PAIRING_LIMIT, &http);
	free(start);
	if (http == 404 || http == 405)
		reason = "this console does not support device authorization";
	else if (reply == NULL)
		reason = "could not reach or verify the console for device authorization";
	root = object(reply);
	if (root == NULL || http != 200)
		goto out;
	secret = string(root, "device_code");
	code = string(root, "user_code");
	complete = string(root, "verification_uri_complete");
	expires = integer(root, "expires_in");
	interval = integer(root, "interval");
	if (secret == NULL || strlen(secret) != DEVICE_CODE_SIZE - 1 ||
	    strspn(secret, "0123456789abcdef") != DEVICE_CODE_SIZE - 1 ||
	    !user_valid(code) || !is(root, "verification_uri", "/pair") ||
	    expires < 1 || expires > MAX_EXPIRES || interval < 1 || interval > MAX_INTERVAL)
		goto out;
	snprintf(expected, sizeof(expected), "/pair?code=%s", code);
	if (ucl_object_lookup(root, "verification_uri_complete") != NULL &&
	    (complete == NULL || strcmp(complete, expected) != 0))
		goto out;
	snprintf(payload, sizeof(payload), "{\"client\":\"agent\",\"device_code\":\"%s\"}", secret);
	printf("Review and authorize %s at %s port %ld\nOpen %s/pair and enter %s\n",
	    name, host, port, origin, code);
	fflush(stdout);
	ucl_object_unref(root);
	root = NULL;
	deadline = begin + (uint64_t)expires * 1000;
	do {
		next = now_ms() + (uint64_t)interval * 1000;
		wait_until(next < deadline ? next : deadline);
		if (interrupted)
			goto out;
		now = now_ms();
		if (now >= deadline) {
			reason = "device authorization expired";
			goto out;
		}
		reply = request(origin, poll_path, payload, (long)MIN(deadline - now, HTTP_MS),
		    true, PAIRING_LIMIT, &http);
		root = object(reply);
		if (now_ms() >= deadline) {
			reason = "device authorization expired";
			goto out;
		}
		if (root == NULL) {
			reason = "device authorization outcome could not be verified";
			goto out;
		}
		if (http == 400 && is(root, "error", "access_denied")) {
			reason = "device authorization was denied";
			goto out;
		}
		if (http == 400 && is(root, "error", "expired_token")) {
			reason = "device authorization expired";
			goto out;
		}
		pending = http == 400 && (is(root, "error", "authorization_pending") || is(root, "error", "slow_down"));
		if (pending) {
			if (is(root, "error", "slow_down"))
				interval = MIN(interval + 5, MAX_INTERVAL);
			ucl_object_unref(root);
			root = NULL;
		}
	} while (pending);
	secret = string(root, "enrol_token");
	if (http == 200 && is(root, "client", "agent") && secret != NULL &&
	    strlen(secret) <= 220 && strncmp(secret, "arce1_", 6) == 0)
		token = strdup(secret);
out:
	if (root != NULL)
		ucl_object_unref(root);
	if (interrupted && payload[0] != '\0' && token == NULL) {
		ucl_object_t *canceled = object(request(origin, cancel_path, payload, 1200, false,
		    PAIRING_LIMIT, &http));
		if (canceled != NULL)
			ucl_object_unref(canceled);
	}
	explicit_bzero(payload, sizeof(payload));
	(void)sigaction(SIGINT, &old_int, NULL);
	(void)sigaction(SIGTERM, &old_term, NULL);
	if (interrupted) {
		if (token != NULL)
			explicit_bzero(token, strlen(token));
		free(token);
		errx(1, "device authorization canceled");
	}
	if (token == NULL)
		errx(1, "%s", reason);
	return (token);
}
