/*
 * MARS Long Distance Replication Software
 *
 * This file is part of MARS project: http://schoebel.github.io/mars/
 *
 * Copyright (C) 2010-2014 Thomas Schoebel-Theuer
 * Copyright (C) 2011-2014 1&1 Internet AG
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License along
 * with this program; if not, write to the Free Software Foundation, Inc.,
 * 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301 USA.
 */


// Server brick (just for demonstration)

//#define BRICK_DEBUGGING
//#define MARS_DEBUGGING
//#define IO_DEBUGGING

#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/string.h>

#include "brick_wait.h"

#define _STRATEGY
#include "mars.h"
#include "mars_bio.h"
#include "mars_aio.h"
#include "mars_sio.h"

///////////////////////// own type definitions ////////////////////////

#include "mars_server.h"

struct server_cookie {
	struct mars_socket *server_socket;
	struct mars_tcp_params *server_params;
	struct mars_socket _server_socket;
	int port_nr;
	int thread_nr;
	__u32 instance_nr;
	bool port_should_stop;
	bool port_stopping;
};

static struct server_cookie server_cookie[MARS_TRAFFIC_MAX] = {
	[MARS_TRAFFIC_META] = {
		.server_socket = &server_cookie[MARS_TRAFFIC_META]._server_socket,
		.server_params = &mars_tcp_params[MARS_TRAFFIC_META],
		.thread_nr = 0,
	},
	[MARS_TRAFFIC_REPLICATION] = {
		.server_socket = &server_cookie[MARS_TRAFFIC_REPLICATION]._server_socket,
		.server_params = &mars_tcp_params[MARS_TRAFFIC_REPLICATION],
		.thread_nr = 1,
	},
	[MARS_TRAFFIC_SYNC] = {
		.server_socket = &server_cookie[MARS_TRAFFIC_SYNC]._server_socket,
		.server_params = &mars_tcp_params[MARS_TRAFFIC_SYNC],
		.thread_nr = 2,
	},
};

static struct task_struct *server_thread[MARS_TRAFFIC_MAX] = {};

atomic_t server_handler_count = ATOMIC_INIT(0);
EXPORT_SYMBOL_GPL(server_handler_count);

///////////////////////// own helper functions ////////////////////////

#define HANDLER_LIMIT 1024

int handler_limit = HANDLER_LIMIT;

#define DENT_LIMIT 2
#define DENT_RETRY 5

int dent_limit = DENT_LIMIT;
int dent_retry = DENT_RETRY;
atomic_t running_dent = ATOMIC_INIT(0);

int server_start_delay_ms = 1000;

static
void server_shutdown_socket(struct mars_socket *sock)
{
	int max_wait = 10;

	mars_shutdown_socket(sock);
	/* Safeguard against races with shutdown
	 */
	while (max_wait-- >= 0) {
		brick_msleep(100);
		if (!mars_socket_is_alive(sock))
			break;
		/* may need another shutdown */
		mars_shutdown_socket(sock);
	}
}

static
int cb_thread(void *data)
{
	struct server_brick *brick = data;
	struct mars_socket *sock = &brick->handler_socket;
	int backoff_ms = -1;
	bool aborted = false;
	bool ok = mars_get_socket(sock);
	int status = -EINVAL;

	MARS_DBG("--------------- cb_thread starting on socket #%d, ok = %d\n", sock->s_debug_nr, ok);
	if (!ok)
		goto done;

	WRITE_ONCE(brick->cb_running, true);
	brick_wake_smp(&brick->startup_event);

        while (!brick_thread_should_stop() ||
	       atomic_read(&brick->in_flight) > 0) {
		struct server_mref_aspect *mref_a;
		struct mref_object *mref;
		struct list_head *tmp;
		unsigned long wait_jiffies =
			brick_thread_should_stop() ? 1 * HZ : 2;
		bool cork;


		brick_wait_smp(
			brick->cb_event,
			atomic_read(&brick->in_flight) > 0,
			wait_jiffies);

		/* Try to get the next request for callback over
		 * the network.
		 * Writes are preferred.
		 * This is important for long-distance transports
		 * of IO (e.g. using MARS for iSCSI-like use cases).
		 * Use the cork iff there are some more requests
		 * to be completed, whether reads or writes.
		 */
		tmp = NULL;
		cork = false;
		mutex_lock(&brick->cb_mutex);
		if (!list_empty(&brick->cb_list)) {
			tmp = brick->cb_list.next;
			list_del_init(tmp);
			cork = !list_empty(&brick->cb_list);
		}
		mutex_unlock(&brick->cb_mutex);

		if (!tmp) {
			/* nothing to do for now */
			brick_yield();
			msleep_backoff(&backoff_ms);
			if (unlikely(READ_ONCE(brick->should_stop) &&
				     atomic_read(&brick->in_flight) <= 0 &&
				     backoff_ms >= 100)) {
				break;
			}
			continue;
		}
		backoff_ms = -1;
		brick->shutdown_jiffies = jiffies;

		mref_a = container_of(tmp, struct server_mref_aspect, cb_head);
		mref = mref_a->object;
		status = -EINVAL;
		CHECK_PTR(mref, err);

		status = 0;
		/* Report a remote error when consistency cannot be guaranteed,
		 * e.g. emergency mode during sync.
		 */
		if (brick->bio_error < 0) {
			mref->object_cb->cb_error = brick->bio_error;
		}
		if (!aborted) {
			mref->ref_flags |= enabled_net_compressions;
			down(&brick->socket_sem);
			status = mars_send_cb(sock, mref, cork);
			up(&brick->socket_sem);
			brick->shutdown_jiffies = jiffies;
		}

	err:
		if (unlikely(status < 0) && !aborted) {
			aborted = true;
			MARS_WRN("cannot send response, status = %d\n", status);
			/* Just shutdown the socket and forget all pending
			 * requests.
			 * The _client_ is responsible for resending
			 * any lost operations.
			 */
			server_shutdown_socket(sock);
		}

		if (mref_a->do_put) {
			mref_a->do_put = false;
			GENERIC_INPUT_CALL_VOID(brick->inputs[0], mref_put, mref);
			atomic_dec(&brick->in_flight);
		} else {
			mars_free_mref(mref);
		}
	}

	server_shutdown_socket(sock);
	mars_put_socket(sock);

done:
	MARS_DBG("---------- cb_thread terminating, status = %d\n", status);
	brick_wake_smp(&brick->startup_event);
	WRITE_ONCE(brick->cb_running, false);
	return status;
}

static
void server_endio(struct generic_callback *cb)
{
	struct server_mref_aspect *mref_a;
	struct server_brick *brick;

	mref_a = cb->cb_private;
	CHECK_PTR(mref_a, err);
	LAST_CALLBACK(cb);

	brick = mref_a->brick;
	if (unlikely(!brick)) {
		MARS_WRN("late IO callback -- cannot do anything\n");
		return;
	}

	mutex_lock(&brick->cb_mutex);
	mb();
	if (unlikely(!mref_a->cb_head.next ||
		     !mref_a->cb_head.prev ||
		     !brick->cb_list.next ||
		     !brick->cb_list.prev)) {
		mutex_unlock(&brick->cb_mutex);
		goto err;
	}
	list_add_tail(&mref_a->cb_head, &brick->cb_list);
	mutex_unlock(&brick->cb_mutex);

	brick_wake_smp(&brick->cb_event);
	return;
err:
	MARS_FAT("cannot handle callback - giving up\n");
}

static noinline
int server_io(struct server_brick *brick, struct mars_socket *sock, struct mars_cmd *cmd)
{
	struct mref_object *mref;
	struct server_mref_aspect *mref_a;
	struct server_input *prev = brick->inputs[0];
	int status = -ENOTRECOVERABLE;

	if (!READ_ONCE(brick->cb_running) ||
	    !READ_ONCE(brick->handler_running) ||
	    !prev ||
	    !mars_socket_is_alive(sock))
		goto done;

	mref = server_alloc_mref(brick);
	status = -ENOMEM;
	if (!mref)
		goto done;

	mref_a = server_mref_get_aspect(brick, mref);
	if (unlikely(!mref_a)) {
		mars_free_mref(mref);
		goto done;
	}
	mref_a->brick = brick;
	mref_a->first_data = mref->ref_data;

	status = mars_recv_mref(sock, mref, cmd);
	if (status < 0) {
		mars_free_mref(mref);
		goto done;
	}

	/* MARS uses a pull model: a server only serves read requests
	 * from remote peers.  Remote writes could corrupt the connected
	 * brick's data or logfile.
	 */
	if (unlikely(mref->ref_flags & (MREF_WRITE | MREF_MAY_WRITE))) {
		MARS_ERR("#%d rejected remote write MREF\n",
			 sock->s_debug_nr);
		status = -EPERM;
		mars_free_mref(mref);
		goto done;
	}
	if (unlikely(mref->ref_pos < 0)) {
		MARS_ERR("#%d rejected negative MREF position %lld\n",
			 sock->s_debug_nr, (long long)mref->ref_pos);
		status = -EINVAL;
		mars_free_mref(mref);
		goto done;
	}

	if (!mref_a->first_data) {
		mref_a->first_data = mref->ref_data;
		mref_a->first_len = mref->ref_len;
	}
	SETUP_CALLBACK(mref, server_endio, mref_a);

	status = GENERIC_INPUT_CALL(prev, mref_get, mref);
	if (unlikely(status < 0)) {
		MARS_WRN("mref_get execution error = %d\n", status);
		SIMPLE_CALLBACK(mref, status);
		status = 0; // continue serving requests
		goto done;
	}
	if (!mref_a->first_data) {
		mref_a->first_data = mref->ref_data;
		mref_a->first_len = mref->ref_len;
	}
	mref_a->do_put = true;
	atomic_inc(&brick->in_flight);

	GENERIC_INPUT_CALL_VOID(prev, mref_io, mref);

done:
	return status;
}

static
void _clean_list(struct server_brick *brick, struct list_head *start)
{
	for (;;) {
		struct server_mref_aspect *mref_a;
		struct mref_object *mref;
		struct list_head *tmp = start->next;
		if (tmp == start)
			break;

		list_del_init(tmp);

		mref_a = container_of(tmp, struct server_mref_aspect, cb_head);
		mref_a->brick = NULL;
		mref = mref_a->object;
		if (!mref)
			continue;

		if (mref_a->do_put) {
			mref_a->do_put = false;
			GENERIC_INPUT_CALL_VOID(brick->inputs[0], mref_put, mref);
			atomic_dec(&brick->in_flight);
		} else {
			mars_free_mref(mref);
		}
	}
}

static
int _set_server_sio_params(struct mars_brick *_brick, void *private)
{
	struct sio_brick *sio_brick = (void*)_brick;
	if (_brick->type != (void*)_sio_brick_type) {
		MARS_ERR("bad brick type\n");
		return -EINVAL;
	}
	sio_brick->o_direct = false;
	sio_brick->o_fdsync = false;
	MARS_INF("name = '%s' path = '%s'\n", _brick->brick_name, _brick->brick_path);
	return 1;
}

static
int _set_server_aio_params(struct mars_brick *_brick, void *private)
{
	struct aio_brick *aio_brick = (void*)_brick;
	if (_brick->type == (void*)_sio_brick_type) {
		return _set_server_sio_params(_brick, private);
	}
	if (_brick->type != (void*)_aio_brick_type) {
		MARS_ERR("bad brick type\n");
		return -EINVAL;
	}
	aio_brick->o_creat = false;
	aio_brick->o_direct = false;
	aio_brick->o_fdsync = false;
	MARS_INF("name = '%s' path = '%s'\n", _brick->brick_name, _brick->brick_path);
	return 1;
}

static
int _set_server_bio_params(struct mars_brick *_brick, void *private)
{
	struct bio_brick *bio_brick;
	if (_brick->type == (void*)_aio_brick_type) {
		return _set_server_aio_params(_brick, private);
	}
	if (_brick->type == (void*)_sio_brick_type) {
		return _set_server_sio_params(_brick, private);
	}
	if (_brick->type != (void*)_bio_brick_type) {
		MARS_ERR("bad brick type\n");
		return -EINVAL;
	}
	bio_brick = (void*)_brick;
	bio_brick->ra_pages = 0;
	bio_brick->do_sync = true;
	bio_brick->do_unplug = true;
	MARS_INF("name = '%s' path = '%s'\n", _brick->brick_name, _brick->brick_path);
	return 1;
}

static
void _stop_bio(struct server_brick *brick, struct mars_brick *bio_brick)
{
	int retry = 10;

	while (bio_brick &&
	       brick->conn_brick &&
	       atomic_read(&brick->in_flight) <= 0) {
		(void)mars_disconnect((void *)brick->inputs[0]);
		mars_power_button(brick->conn_brick, false, false);
		if (bio_brick->power.led_off) {
			bio_brick = NULL;
			brick->conn_brick = NULL;
			break;
		}
		if (retry-- <= 0) {
			MARS_ERR("Brick '%s' does not stop\n",
				 bio_brick->brick_path);
			break;
		}
		brick_msleep(200);
	}
}

#define MARS_SERVER_PATH_MAX 512

/* Lexical validation of a remote-supplied path.
 * Only canonical absolute paths with a restricted character set and
 * without ".", ".." or empty components are accepted.  This prevents
 * remote peers from escaping the /mars tree via path traversal.
 */
static
bool _server_path_segment_ok(const char *path, int len,
			     const char *prefix, bool allow_trailing_slash)
{
	int prefix_len;
	int i;
	int comp_start;

	if (!path || len <= 0 || len >= MARS_SERVER_PATH_MAX)
		return false;
	if (path[0] != '/')
		return false;
	if (prefix) {
		prefix_len = strlen(prefix);
		if (len < prefix_len || memcmp(path, prefix, prefix_len))
			return false;
		if (len > prefix_len && path[prefix_len] != '/')
			return false;
	}
	if (!allow_trailing_slash && path[len - 1] == '/')
		return false;
	i = 1;
	while (i < len) {
		if (path[i] == '/' || path[i] == '.')
			return false;
		comp_start = i;
		while (i < len && path[i] != '/') {
			unsigned char c = path[i];

			/* No '%' either: CMD_CONNECT passes the path as
			 * a printf-style format string to make_brick_all().
			 */
			if (!((c >= 'a' && c <= 'z') ||
			      (c >= 'A' && c <= 'Z') ||
			      (c >= '0' && c <= '9') ||
			      c == '-' || c == '_' || c == '.' ||
			      c == ':' || c == '+' || c == '@' || c == ','))
				return false;
			i++;
			if (i - comp_start > 127)
				return false;
		}
		if (i < len)
			i++; /* skip '/' */
	}
	return true;
}

static
bool _server_path_ok(const char *path, const char *prefix,
		     bool allow_trailing_slash)
{
	size_t len;

	if (!path)
		return false;
	len = strlen(path);
	if (len <= 0 || len >= MARS_SERVER_PATH_MAX)
		return false;
	return _server_path_segment_ok(path, (int)len, prefix,
				       allow_trailing_slash);
}

static
bool _server_path_under_mars(const char *path, bool allow_root)
{
	if (!_server_path_ok(path, "/mars", false))
		return false;
	if (!allow_root && !strcmp(path, "/mars"))
		return false;
	return true;
}

static
bool _server_peer_id_ok(const char *id)
{
	int len;
	int i;

	if (!id)
		return false;
	len = strlen(id);
	if (len <= 0 || len > 63)
		return false;
	for (i = 0; i < len; i++) {
		unsigned char c = id[i];

		if ((c >= 'a' && c <= 'z') ||
		    (c >= 'A' && c <= 'Z') ||
		    (c >= '0' && c <= '9') ||
		    c == '_' ||
		    (i > 0 && c == '-'))
			continue;
		return false;
	}
	return true;
}

/* CMD_CONNECT may only address a data or log brick of a resource. */
static
bool _server_connect_path_ok(const char *path)
{
	const char *res;
	const char *slash;
	const char *name;
	int name_len;

	if (!_server_path_under_mars(path, false))
		return false;
	if (strncmp(path, "/mars/resource-", 15))
		return false;
	res = path + 15;
	slash = strchr(res, '/');
	if (!slash || slash == res)
		return false;
	if (strchr(slash + 1, '/'))
		return false;
	name = slash + 1;
	name_len = strlen(name);
	if (name_len > 5 && !strncmp(name, "data-", 5))
		return true;
	if (name_len > 4 && !strncmp(name, "log-", 4))
		return true;
	return false;
}

/* CMD_GETENTS accepts a '|'-separated list of directories below /mars. */
static
bool _server_dent_path_list_ok(const char *list)
{
	const char *start;
	size_t total = 0;

	if (!list)
		return true;
	start = list;
	for (;;) {
		const char *end = strchr(start, '|');
		size_t len = end ? (size_t)(end - start) : strlen(start);

		if (len == 0 || len >= MARS_SERVER_PATH_MAX)
			return false;
		if (!_server_path_segment_ok(start, (int)len, "/mars", true))
			return false;
		total += len + 1;
		if (total > 65536)
			return false;
		if (!end)
			break;
		start = end + 1;
		if (!*start)
			return false;
	}
	return true;
}

static
bool _server_push_source_ok(const char *src)
{
	const char *p;
	int len;
	int i;

	if (!src || !*src)
		return false;
	len = strlen(src);
	if (len >= MARS_SERVER_PATH_MAX)
		return false;
	for (i = 0; i < len; i++) {
		unsigned char c = src[i];

		if (c < 0x21 || c >= 0x7f || c == '%')
			return false;
	}
	if (src[0] == '/') {
		if (_server_path_under_mars(src, false))
			return true;
		if (_server_path_ok(src, "/dev", false))
			return strcmp(src, "/dev") != 0;
		return false;
	}
	/* Relative symlink payloads (IPs, ".deleted", aliases) must not
	 * contain traversal components.
	 */
	p = src;
	for (;;) {
		const char *slash = strchr(p, '/');
		size_t comp_len = slash ? (size_t)(slash - p) : strlen(p);

		if ((comp_len == 1 && p[0] == '.') ||
		    (comp_len == 2 && p[0] == '.' && p[1] == '.'))
			return false;
		if (!slash)
			break;
		p = slash + 1;
	}
	return true;
}

static
bool server_check_switch(struct server_brick *brick, const char *path)
{
	char *res_path;
	char *slash;
	bool res = false;

	if (brick->need_detach)
		goto done;
	if (!brick->switch_path) {
		if (!_server_connect_path_ok(path))
			goto done;
		res_path = brick_strdup(path);
		if (!res_path)
			goto done;
		slash = strchr(res_path + 6, '/');
		if (!slash) {
			brick_string_free(res_path);
			goto done;
		}
		*slash = '\0';
		brick->switch_path = path_make("%s/todo-%s/attach",
					       res_path, my_id());
		brick_string_free(res_path);
		if (!brick->switch_path)
			goto done;
	}
	res = _check_switch(brick->switch_path) != 0;
	brick->need_detach = !res;
 done:
	return res;
}

static
int handler_thread(void *data)
{
	struct mars_global *handler_global = alloc_mars_global();
	struct task_struct *thread = NULL;
	struct server_brick *brick = data;
	char *cb_name;
	struct mars_socket *sock = &brick->handler_socket;
	bool ok = mars_get_socket(sock);
	bool ok_attach = true;
#ifdef CONFIG_MARS_DEBUG_DEVEL_VIA_SAY
	unsigned long statist_jiffies = jiffies;
#endif
	int debug_nr;
	int delay = 0;
	int old_proto_level = 0;
	int status = -EINVAL;

	MARS_DBG("#%d --------------- handler_thread starting on socket %px\n", sock->s_debug_nr, sock);
	if (!ok)
		goto done;

	cb_name = brick_strdup(brick->brick_path);
	/* naming convention: mars_c instead of mars_h */
	cb_name[5] = 'c';
	thread = brick_thread_create(cb_thread,
				     brick,
				     cb_name);
	brick_string_free(cb_name);
	if (unlikely(!thread)) {
		MARS_ERR("cannot create cb thread\n");
		status = -ENOENT;
		goto done;
	}
	brick->delegate_free = &brick->delegated_brick;
	brick->cb_thread = thread;

	/* wait until the callback thread has really started */
	while (!READ_ONCE(brick->cb_running)) {
		msleep(100);
	}

	WRITE_ONCE(brick->handler_running, true);
	WRITE_ONCE(brick->handler_started, true);
	brick_wake_smp(&brick->startup_event);

        while (!list_empty(&handler_global->brick_anchor) ||
	       atomic_read(&brick->in_flight) > 0 ||
	       mars_socket_is_alive(sock)) {
		struct mars_cmd cmd = {};

		handler_global->global_version++;
		mb();

		status = -EINTR;
		if (unlikely(!mars_global || !mars_global->global_power.button)) {
			MARS_DBG("system is not alive\n");
			goto clean;
		}
		if (unlikely(READ_ONCE(brick->should_stop) ||
			     brick_thread_should_stop())) {
			goto clean;
		}
		if (unlikely(!mars_socket_is_alive(sock))) {
			/* Dont read any data anymore, the protocol
			 * may be screwed up completely.
			 */
			MARS_DBG("#%d is dead\n", sock->s_debug_nr);
			goto clean;
		}

		status = mars_recv_cmd(sock, &cmd);
		if (unlikely(status < 0)) {
			MARS_WRN("#%d recv cmd status = %d\n", sock->s_debug_nr, status);
			goto clean;
		}
		/* abort in case of detach */
		if (brick->conn_brick &&
		    brick->conn_brick->brick_path &&
		    brick->port_nr != MARS_TRAFFIC_META &&
		    jiffies > brick->check_jiffies + 10 * HZ) {
			ok_attach = server_check_switch(brick, brick->conn_brick->brick_path);
			brick->check_jiffies = jiffies;
			if (!ok_attach) {
				status = -EACCES;
				goto clean;
			}
		}

		MARS_IO("#%d cmd = %d\n", sock->s_debug_nr, cmd.cmd_code);

		if (unlikely(!brick->global || !mars_global || !mars_global->global_power.button)) {
			MARS_WRN("#%d system is not alive\n", sock->s_debug_nr);
			status = -EINTR;
			goto clean;
		}
		brick->shutdown_jiffies = jiffies;

		status = -EPROTO;
		switch (cmd.cmd_code & CMD_FLAG_MASK) {
		case CMD_NOP:
			status = 0;
			MARS_DBG("#%d got NOP operation\n", sock->s_debug_nr);
			break;
		case CMD_NOTIFY:
			status = 0;
			mars_remote_trigger(MARS_TRIGGER_LOCAL | MARS_TRIGGER_FROM_REMOTE);
			break;
		case CMD_GETINFO:
		{
			struct mars_info info = {};

			if (!brick->conn_brick) {
				/* we cannot work when unconnected */
				break;
			}
			status = GENERIC_INPUT_CALL(brick->inputs[0], mars_get_info, &info);
			if (status < 0) {
				break;
			}
			down(&brick->socket_sem);
			status = mars_send_cmd(sock, &cmd, true);
			old_proto_level = sock->s_common_proto_level;
			if (status >= 0) {
				status = mars_send_struct(sock, &info, mars_info_meta, false);
				delay = 0;
			}
			up(&brick->socket_sem);
			break;
		}
		case CMD_GETENTS:
		{
			const char *path = cmd.cmd_str1 ? cmd.cmd_str1 : "/mars";
			int max_retry = dent_retry;

			if (unlikely(!_server_dent_path_list_ok(path))) {
				MARS_ERR("#%d rejected invalid GETENTS path '%s'\n",
					 sock->s_debug_nr, path);
				status = -EPERM;
				goto clean;
			}
			while (atomic_read(&running_dent) >= dent_limit) {
				if (max_retry-- <= 0) {
					MARS_DBG("#%d dent limit reached\n", sock->s_debug_nr);
					status = -EUSERS;
					goto clean;
				}
				brick_msleep(200);
				if (!mars_socket_is_alive(sock)) {
					status = -ECONNABORTED;
					goto clean;
				}
				brick->shutdown_jiffies = jiffies;
			}
			atomic_inc(&running_dent);

			/* New protocol.
			 * We cannot send/recv intermediate cmds at the
			 * old protocol.
			 * For compatibility, the old protocol must be
			 * used until the fist cmd response has been sent.
			 */
			if (sock->s_common_proto_level > 0 &&
			    old_proto_level > 0) {
				/* send Lamport stamp of local /mars status */
				get_lamport(NULL, &cmd.cmd_stamp);
				down(&brick->socket_sem);
				status = mars_send_cmd(sock, &cmd, true);
				old_proto_level = sock->s_common_proto_level;
				up(&brick->socket_sem);
				if (unlikely(status < 0)) {
					MARS_WRN("#%d could not send inter_cmd, status = %d\n",
						 sock->s_debug_nr, status);
					goto clean;
				}
			}

			mars_free_dent_all(handler_global);

			status = mars_get_dent_list(
				handler_global,
				path,
				sizeof(struct mars_dent),
				main_checker,
				3);

			atomic_dec(&running_dent);

			/* Looks strange, but is needed for not triggering
			 * a masked bug in old MARS versions during mixed
			 * updates.
			 */
			if (sock->s_common_proto_level >= 2)
				old_proto_level = sock->s_common_proto_level;

			down(&brick->socket_sem);
			status = mars_send_dent_list(handler_global, sock);
			up(&brick->socket_sem);

			if (status < 0) {
				MARS_WRN("#%d could not send dentry information, status = %d\n", sock->s_debug_nr, status);
				goto clean;
			}
			delay = 0;
			break;
		}
		case CMD_CONNECT:
		{
			struct mars_brick *prev = NULL;
			const char *path = cmd.cmd_str1;

			status = -EINVAL;
			CHECK_PTR(path, err);
			CHECK_PTR_NULL(_bio_brick_type, err);

			if (unlikely(!_server_connect_path_ok(path))) {
				MARS_ERR("#%d rejected invalid connect path '%s'\n",
					 sock->s_debug_nr, path);
				status = -EPERM;
				goto err;
			}
			/* prevent any double connects */
			if (brick->conn_brick) {
				status = -EEXIST;
				goto err;
			}
			/* now we know the resource path, check for detach */
			ok_attach = server_check_switch(brick, path);
			if (!ok_attach) {
				status = -EACCES;
				goto err;
			}
			brick->check_jiffies = jiffies;

			prev = make_brick_all(
				handler_global,
				NULL,
				_set_server_bio_params,
				NULL,
				path,
				(const struct generic_brick_type*)_bio_brick_type,
				(const struct generic_brick_type*[]){},
				2, // start always
				path,
				(const char *[]){},
				0);
			if (likely(prev)) {
				int max_loop = 10;
				int nr_loop = 0;

				/* First check whether the new brick is actually working */
				while (!prev->power.led_on) {
					status = mars_power_button(prev, true, false);
					if (status >= 0)
						break;
					brick_msleep((nr_loop / 2) * (1000 / HZ));
					nr_loop++;
					if (nr_loop > max_loop) {
						MARS_ERR("#%d cannot start '%s', err=%d\n",
							 sock->s_debug_nr,
							 path, status);
						goto err;
					}
					if (!mars_socket_is_alive(sock))
						goto err;
					cond_resched();
				}
				/* All right: we can connect to the new brick */
				status = mars_connect((void *)brick->inputs[0], prev->outputs[0]);
				if (unlikely(status < 0)) {
					MARS_ERR("#%d cannot connect to '%s'\n", sock->s_debug_nr, path);
					goto err;
				}
				prev->killme = true;
				brick->conn_brick = prev;
				prev = NULL;
				brick->shutdown_jiffies = jiffies;
			} else {
				MARS_ERR("#%d cannot find brick '%s'\n", sock->s_debug_nr, path);
			}
			
		err:
			/* An unconnected bio may exist due to a multitude of possible races,
			 * between network / IO / switching / detach / etc.
			 */
			if (prev) {
				_stop_bio(brick, prev);
			}
			if (!mars_socket_is_alive(sock))
				break;
			cmd.cmd_int1 = status;
			down(&brick->socket_sem);
			status = mars_send_cmd(sock, &cmd, false);
			old_proto_level = sock->s_common_proto_level;
			up(&brick->socket_sem);
			delay = 0;
			break;
		}
		case CMD_MREF:
		{
			if (!brick->conn_brick) {
				/* we cannot work when unconnected */
				break;
			}

			status = server_io(brick, sock, &cmd);
			brick->shutdown_jiffies = jiffies;
			delay = 0;
			break;
		}
		case CMD_CB:
			MARS_ERR("#%d oops, as a server I should never get CMD_CB; something is wrong here - attack attempt??\n", sock->s_debug_nr);
			break;
		case CMD_PUSH_LINK:
		{
			status = 0;
			if (unlikely(!cmd.cmd_str1 || !cmd.cmd_str2))
				break;
			/* Confine to canonical paths below /mars, and /dev
			 * for absolute symlink targets.
			 */
			if (unlikely(!_server_path_under_mars(cmd.cmd_str2, false) ||
				     !_server_push_source_ok(cmd.cmd_str1) ||
				     (!strncmp(cmd.cmd_str2, "/mars/ips/ip-", 13) &&
				      !_server_peer_id_ok(cmd.cmd_str2 + 13)))) {
				MARS_ERR("Invalid push attempt '%s' -> '%s'\n",
					 cmd.cmd_str2,
					 cmd.cmd_str1);
				printk(KERN_ALERT "Invalid MARS push attempt '%s' -> '%s'\n",
					 cmd.cmd_str2,
					 cmd.cmd_str1);
				status = -EPERM;
				break;
			}
			invalidate_user_cache();

			status =
				ordered_symlink(cmd.cmd_str1,
						cmd.cmd_str2,
						&cmd.cmd_stamp);
			if (status >= 0) {
				if (!strncmp(cmd.cmd_str2,
					     "/mars/ips/ip-", 13))
					launch_peer(cmd.cmd_str2 + 13,
						    NULL,
						    NULL,
						    false);
			}
			delay = 0;
			break;
		}
		case CMD_PUSH_CHECK:
		{
			struct kstat probe;

			if (unlikely(!cmd.cmd_str1 || !cmd.cmd_str2 ||
				     !_server_peer_id_ok(cmd.cmd_str1) ||
				     !_server_path_under_mars(cmd.cmd_str2, false))) {
				MARS_ERR("#%d rejected invalid PUSH_CHECK attempt '%s' -> '%s'\n",
					 sock->s_debug_nr,
					 SAFE_STR(cmd.cmd_str1),
					 SAFE_STR(cmd.cmd_str2));
				status = -EPERM;
				break;
			}
			status = mars_stat(cmd.cmd_str2, &probe, true);
			if (status < 0) {
				invalidate_user_cache();
				launch_peer(cmd.cmd_str1, NULL, NULL, true);
			}
			status = 0;
			delay = 0;
			break;
		}
		default:
			MARS_ERR("#%d unknown command %d\n", sock->s_debug_nr, cmd.cmd_code);
		}
	clean:
		brick_string_free(cmd.cmd_str1);
		brick_string_free(cmd.cmd_str2);
		if (unlikely(status < 0)) {
			server_shutdown_socket(sock);
			brick_msleep(200);
			if (atomic_read(&brick->in_flight) > 0) {
				continue;
			}
			if (!ok_attach) {
				break;
			}
			if (brick->conn_brick &&
			    (brick->conn_brick->power.button ||
			     brick->conn_brick->power.led_on ||
			     !brick->conn_brick->power.led_off)) {
				brick_msleep(200);
				break;
			}
		} else if (atomic_read(&brick->in_flight) > 0) {
			brick_msleep(delay++);
			if (delay > 100) {
				delay = 100;
			}
		} else {
			delay = 0;
		}

		if (unlikely(!mars_global || !mars_global->global_power.button)) {
			server_shutdown_socket(sock);
			brick_msleep(1000);
			if (atomic_read(&brick->in_flight) > 0) {
				continue;
			}
			break;
		}
		if (unlikely(!mars_global || !mars_global->global_power.button)) {
			brick_msleep(1000);
			break;
		}
	}

	server_shutdown_socket(sock);
	mars_put_socket(sock);

 done:
	MARS_DBG("#%d handler_thread terminating, status = %d\n", sock->s_debug_nr, status);

	smp_mb();
	if (brick->conn_brick) {
		_stop_bio(brick, brick->conn_brick);
	}

	smp_mb();
	mars_kill_brick_all(handler_global, &handler_global->brick_anchor, false);

	thread = brick->cb_thread;
	if (thread) {
		brick->cb_thread = NULL;
		MARS_DBG("#%d stopping callback thread....\n", sock->s_debug_nr);
		brick_thread_stop(thread);
	}

	smp_mb();
	mars_free_dent_all(handler_global);

	debug_nr = sock->s_debug_nr;
	
	MARS_DBG("#%d done.\n", debug_nr);
	atomic_dec(&server_handler_count);
	brick->killme = true;
	free_mars_global(handler_global);
	WRITE_ONCE(brick->handler_running, false);
	return status;
}

////////////////// own brick / input / output operations //////////////////

static int server_get_info(struct server_output *output, struct mars_info *info)
{
	struct server_input *input = output->brick->inputs[0];

	return GENERIC_INPUT_CALL(input, mars_get_info, info);
}

static int server_ref_get(struct server_output *output, struct mref_object *mref)
{
	struct server_input *input = output->brick->inputs[0];

	return GENERIC_INPUT_CALL(input, mref_get, mref);
}

static void server_ref_put(struct server_output *output, struct mref_object *mref)
{
	struct server_input *input = output->brick->inputs[0];

	GENERIC_INPUT_CALL_VOID(input, mref_put, mref);
}

static void server_ref_io(struct server_output *output, struct mref_object *mref)
{
	struct server_input *input = output->brick->inputs[0];

	GENERIC_INPUT_CALL_VOID(input, mref_io, mref);
}

static int server_switch(struct server_brick *brick)
{
	struct mars_socket *sock = &brick->handler_socket;
	int status = 0;

	if (brick->power.button) {
		bool ok;

		if (brick->power.led_on ||
		    brick->cb_thread ||
		    brick->handler_thread) {
			goto done;
		}

		ok = mars_get_socket(sock);
		if (unlikely(!ok)) {
			status = -ENOENT;
			goto err;
		}

		mars_power_led_off((void*)brick, false);

		WRITE_ONCE(brick->should_stop, false);
		brick->handler_thread =
			brick_thread_create(handler_thread,
					    brick,
					    brick->brick_path);
		if (unlikely(!brick->handler_thread)) {
			MARS_ERR("cannot create handler thread\n");
			status = -ENOENT;
			goto err;
		}
		mars_power_led_off((void*)brick, false);
		brick->delegate_free = &brick->delegated_brick;

		mars_power_led_on((void*)brick, true);
		goto done;
	} else if (!brick->power.led_off) {
		struct task_struct *thread;
		int nr_retry;
		int success;

		mars_power_led_on((void*)brick, false);
		WRITE_ONCE(brick->should_stop, true);

		server_shutdown_socket(sock);

		nr_retry = 0;
		while (READ_ONCE(brick->handler_running) ||
		       READ_ONCE(brick->cb_running)) {
			brick_msleep(100);
			if (nr_retry++ > 1000) {
				status = -EAGAIN;
				goto done;
			}
		}

		thread = brick->handler_thread;
		if (thread) {
			brick->handler_thread = NULL;
			MARS_DBG("#%d stopping handler thread....\n", sock->s_debug_nr);
			brick_thread_stop(thread);
		}

		mars_put_socket(sock);
		MARS_DBG("#%d socket s_count = %d\n", sock->s_debug_nr, atomic_read(&sock->s_count));

		/* Safeguard against hanging threads.
		 */
		nr_retry = 0;
	retry:
		success = mutex_trylock(&brick->cb_mutex);
		if (!success) {
			brick_msleep(100);
			if (nr_retry++ < 100)
				goto retry;
			MARS_ERR("thread '%s' seems to hang\n",
				 current->comm);
			goto done;
		}
		_clean_list(brick, &brick->cb_list);
		mutex_unlock(&brick->cb_mutex);

		mars_power_led_off((void*)brick, true);
	}
 err:
	if (unlikely(status < 0)) {
		server_shutdown_socket(sock);
		mars_put_socket(sock);
		mars_power_led_off((void*)brick, true);
	}
done:
	return status;
}

//////////////// informational / statistics ///////////////

static
char *server_statistics(struct server_brick *brick, int verbose)
{
	char *res = brick_string_alloc(1024);
        if (!res)
                return NULL;
	
	snprintf(res, 1024,
		 "cb_running = %d "
		 "handler_running = %d "
		 "in_flight = %d\n",
		 brick->cb_running,
		 brick->handler_running,
		 atomic_read(&brick->in_flight));

        return res;
}

static
void server_reset_statistics(struct server_brick *brick)
{
}

//////////////// object / aspect constructors / destructors ///////////////

static int server_mref_aspect_init_fn(struct generic_aspect *_ini)
{
	struct server_mref_aspect *mref_a = (void *)_ini;

	INIT_LIST_HEAD(&mref_a->cb_head);
	return 0;
}

/* This is responsible for _safe_ transition to deallocate state.
 */
static void server_mref_aspect_exit_fn(struct generic_aspect *_ini)
{
	struct server_mref_aspect *mref_a = (void *)_ini;
	void *first_data;
	int first_len;

	/* For safety, do not leave dangling pointers.
	 * We don't want to win any micro-benchmarks here.
	 * We need to ensure geo-redundancy over long distances.
	 * When unsure, test via poisoning, independently at page
	 * granularity and at brick / object / aspect level.
	 */
	first_data = mref_a->first_data;
	first_len = mref_a->first_len;
	if (first_data && first_len) {
		struct mref_object *mref = mref_a->object;

		mref_a->first_data = NULL;
		/* Prevent double free.
		 * Some callee might have allocated, and already freed
		 * via mref_data. This might have happened upon another
		 * thread / interrupt / callback / etc.
		 * Network transports / compression / etc may introduce
		 * further parallelism, independently from all of this.
		 * Be sure to deallocate the original address, since
		 * some address arithmetic might have happened
		 * somewhere else (e.g. sector-wise / packet fragments / etc).
		 * All of this might have happened below your ass,
		 * where you cannot see it, because we cannot know which
		 * which other (future) brick instances we are / were
		 * (re)connected during our unknown brick lifetime
		 * (which might range from milliseconds to months).
		 */
		if (mref && mref->ref_data) {
			mref->ref_data = NULL;
			brick_block_free(first_data, first_len);
		}
	}

	CHECK_HEAD_EMPTY(&mref_a->cb_head);
}

MARS_MAKE_STATICS(server);

////////////////////// brick constructors / destructors ////////////////////

static int server_brick_construct(struct server_brick *brick)
{
	INIT_LIST_HEAD(&brick->server_head);
	init_waitqueue_head(&brick->startup_event);
	init_waitqueue_head(&brick->cb_event);
	sema_init(&brick->socket_sem, 1);
	mutex_init(&brick->cb_mutex);
	INIT_LIST_HEAD(&brick->cb_list);
	atomic_set(&brick->in_flight, 0);
	return 0;
}

static int server_brick_destruct(struct server_brick *brick)
{
	CHECK_HEAD_EMPTY(&brick->server_head);
	CHECK_HEAD_EMPTY(&brick->cb_list);
	mutex_destroy(&brick->cb_mutex);
	brick_string_free(brick->switch_path);
	return 0;
}

static int server_output_construct(struct server_output *output)
{
	return 0;
}

///////////////////////// static structs ////////////////////////

static struct server_brick_ops server_brick_ops = {
	.brick_switch = server_switch,
        .brick_statistics = server_statistics,
        .reset_statistics = server_reset_statistics,
};

static struct server_output_ops server_output_ops = {
	.mars_get_info = server_get_info,
	.mref_get = server_ref_get,
	.mref_put = server_ref_put,
	.mref_io = server_ref_io,
};

const struct server_input_type server_input_type = {
	.type_name = "server_input",
	.input_size = sizeof(struct server_input),
};

static const struct server_input_type *server_input_types[] = {
	&server_input_type,
};

const struct server_output_type server_output_type = {
	.type_name = "server_output",
	.output_size = sizeof(struct server_output),
	.master_ops = &server_output_ops,
	.output_construct = &server_output_construct,
};

static const struct server_output_type *server_output_types[] = {
	&server_output_type,
};

const struct server_brick_type server_brick_type = {
	.type_name = "server_brick",
	.brick_size = sizeof(struct server_brick),
	.max_inputs = 1,
	.max_outputs = 0,
	.master_ops = &server_brick_ops,
	.aspect_types = server_aspect_types,
	.default_input_types = server_input_types,
	.default_output_types = server_output_types,
	.brick_construct = &server_brick_construct,
	.brick_destruct = &server_brick_destruct,
};
EXPORT_SYMBOL_GPL(server_brick_type);

///////////////////////////////////////////////////////////////////////

// strategy layer

#ifdef CONFIG_MARS_DEBUG_DEVEL_VIA_SAY
int server_show_statist = 0;
EXPORT_SYMBOL_GPL(server_show_statist);
#endif

static noinline
void check_bricks(struct list_head *port_anchor, bool final)
{
	struct list_head *tmp;

 restart:
	for (tmp = port_anchor->next; tmp && tmp != port_anchor; tmp = tmp->next) {
		struct server_brick *running_brick = container_of(tmp, struct server_brick, server_head);

		brick_yield();
		if (final) {
			struct mars_socket *handler_socket = &running_brick->handler_socket;

			WRITE_ONCE(running_brick->should_stop, true);
			brick_msleep(50);
			if (handler_socket) {
				server_shutdown_socket(handler_socket);
			}
		}

		if (!running_brick->handler_thread && !running_brick->cb_thread) {
			list_del_init(&running_brick->server_head);
			brick_mem_free(running_brick);
			if (final)
				goto restart;
			/* only once per round */
			break;
		}
	}
}

static
void _limit_handler_rate(struct server_cookie *cookie)
{
	int below =
		nr_affected_resources * max_client_channels * 2;
	int rate =
		atomic_read(&server_handler_count) - below;

	if (rate <= 0)
		return;
	rate *= server_start_delay_ms;
	brick_msleep(rate);
}

static int port_thread(void *data)
{
	struct list_head port_anchor;
	struct mars_global *server_global = alloc_mars_global();
	struct server_cookie *cookie = data;
	struct mars_socket *my_socket = cookie->server_socket;
	struct mars_tcp_params *my_params = cookie->server_params;
#ifdef CONFIG_MARS_DEBUG_DEVEL_VIA_SAY
	char *id = my_id();
#endif
	int shutdown_count = 0;
	int status = 0;

	INIT_LIST_HEAD(&port_anchor);

	MARS_INF("-------- port %d thread starting on host '%s' ----------\n",
		 cookie->port_nr, id);

        while (!brick_thread_should_stop() &&
	      (!mars_global || !mars_global->global_power.button)) {
		MARS_DBG("system did not start up\n");
		brick_msleep(1000);
	}

	MARS_INF("-------- port %d thread now working on host '%s' ----------\n",
		 cookie->port_nr, id);

        while (!cookie->port_should_stop ||
	       !list_empty(&server_global->brick_anchor)) {
		struct server_brick *brick = NULL;
		const char *ini_path;
		struct mars_socket handler_socket = {};
		int this_handler_limit;
		bool limit_reached;

		smp_mb();
		check_bricks(&port_anchor,
			     !mars_global || !mars_global->global_power.button);

		server_global->global_version++;

#ifdef CONFIG_MARS_DEBUG_DEVEL_VIA_SAY
		if (server_show_statist)
			show_statistics(server_global, "server");
#endif

		status = mars_kill_brick_when_possible(server_global,
						       NULL, true);
		MARS_DBG("kill server bricks (when possible) = %d\n", status);

		if (!mars_global || !mars_global->global_power.button ||
		    cookie->port_should_stop) {
			if (mars_socket_is_alive(&handler_socket)) {
				server_shutdown_socket(&handler_socket);
				mars_put_socket(&handler_socket);
			}
			brick_msleep(200);
			if (cookie->port_should_stop &&
			    !list_empty(&server_global->brick_anchor)) {
				brick_msleep(800);
				if (shutdown_count++ <= 10)
					continue;
				mars_kill_brick_all(server_global,
						    &server_global->brick_anchor,
						    false);
			}
			continue;
		}

		status = mars_accept_socket(&handler_socket,
					    my_socket,
					    my_params);
		if (unlikely(status < 0 ||
			     !mars_socket_is_alive(&handler_socket))) {
			brick_msleep(200);
			if (status == -EAGAIN)
				continue; // without error message
			MARS_WRN("accept status = %d\n", status);
			continue;
		}
		handler_socket.s_shutdown_on_err = true;

		MARS_DBG("got new connection #%d\n", handler_socket.s_debug_nr);

		if (cookie->port_nr > MARS_TRAFFIC_META)
			_limit_handler_rate(cookie);

		this_handler_limit = handler_limit;
		if (cookie->port_nr <= MARS_TRAFFIC_META)
			this_handler_limit *= 2;
		limit_reached =
			atomic_inc_return(&server_handler_count) > this_handler_limit;
		if (unlikely(limit_reached)) {
			atomic_dec(&server_handler_count);
			MARS_ERR("max server processes %d reached\n",
				 handler_limit);
			server_shutdown_socket(&handler_socket);
			mars_put_socket(&handler_socket);
			brick_msleep(100);
			continue;
		}

		ini_path = path_make("mars_h:%d.%u",
				     cookie->port_nr,
				     ++cookie->instance_nr);
		smp_mb();
		brick = (void*)mars_make_brick(server_global, NULL,
					       &server_brick_type,
					       ini_path,
					       ini_path);
		brick_string_free(ini_path);
		smp_mb();
		if (!brick) {
			atomic_dec(&server_handler_count);
			MARS_ERR("cannot create server instance\n");
			server_shutdown_socket(&handler_socket);
			mars_put_socket(&handler_socket);
			brick_msleep(200);
			continue;
		}
		brick->port_nr = cookie->port_nr;
		memcpy(&brick->handler_socket, &handler_socket, sizeof(struct mars_socket));

		/* Command-level authorization is enforced in
		 * handler_thread() and server_io(): remote paths are
		 * confined to canonical /mars paths, CMD_CONNECT is
		 * limited to resource data/log bricks and gated by the
		 * local attach switch, and remote MREF requests can only
		 * read.  Peer authentication is outside the current
		 * protocol and tracked separately.
		 */

		brick->power.button = true;
		status = server_switch(brick);
		smp_mb();
		if (unlikely(status < 0)) {
			MARS_ERR("cannot switch on server brick, status = %d\n", status);
			goto err;
		}
		/* wait until the new handler_thread is really running */
		while (!READ_ONCE(brick->handler_started)) {
			brick_msleep(100);
		}

		if (mars_socket_is_alive(&brick->handler_socket)) {
			list_del_init(&brick->server_head);
			list_add_tail(&brick->server_head, &port_anchor);
		}

		// further references are usually held by the threads
		mars_put_socket(&brick->handler_socket);

		/* fire and forget....
		 * the new instance is now responsible for itself.
		 */
		brick = NULL;
		brick_msleep(100);
		continue;

	err:
		atomic_dec(&server_handler_count);
		if (brick) {
			server_shutdown_socket(&brick->handler_socket);
			mars_put_socket(&brick->handler_socket);
			status = mars_kill_brick((void*)brick);
			if (status < 0) {
				BRICK_ERR("kill status = %d, giving up\n", status);
			}
			brick = NULL;
		}
		brick_msleep(200);
	}
	cookie->port_stopping = true;

	MARS_INF("-------- cleaning up ----------\n");

	check_bricks(&port_anchor, true);

	server_thread[cookie->thread_nr] = NULL;
	brick_msleep(200);

	mars_kill_brick_all(server_global, &server_global->brick_anchor, false);

	//cleanup_mm();

	MARS_INF("-------- port %d thread done status = %d ----------\n",
		 cookie->port_nr, status);
	free_mars_global(server_global);
	CHECK_HEAD_EMPTY(&port_anchor);
	return status;
}

////////////////// module init stuff /////////////////////////

void exit_mars_server(void)
{
	int abort_count = 0;
	int i;

	MARS_INF("exit_server()\n");
	server_unregister_brick_type();

 restart:
	for (i = 0; i < MARS_TRAFFIC_MAX; i++) {
		struct mars_socket *server_socket = server_cookie[i].server_socket;

		server_shutdown_socket(server_socket);
		server_cookie[i].port_should_stop = true;
	}
	for (i = 0; i < MARS_TRAFFIC_MAX; i++) {
		if (server_cookie[i].port_stopping)
			continue;
		brick_msleep(1000);
		smp_mb();
		if (abort_count++ <= 50)
			goto restart;
		server_thread[i] = NULL;
	}
	for (i = 0; i < MARS_TRAFFIC_MAX; i++) {
		if (server_thread[i]) {
			MARS_INF("stopping server thread %d...\n", i);
			brick_thread_stop(server_thread[i]);
		}
		MARS_INF("closing server socket %d...\n", i);
		mars_put_socket(server_cookie[i].server_socket);
	}
}

int __init init_mars_server(void)
{
	int i;

	MARS_INF("init_server()\n");

	for (i = 0; i < MARS_TRAFFIC_MAX; i++) {
		struct sockaddr_storage sockaddr = {};
		char tmp[16];
		int port_nr = mars_net_default_port + i;
		int status;

		server_cookie[i].port_nr = port_nr;
		sprintf(tmp, ":%d", port_nr);
		status = mars_create_sockaddr(&sockaddr, tmp);
		if (unlikely(status < 0)) {
			exit_mars_server();
			return status;
		}

		status = mars_create_socket(server_cookie[i].server_socket,
					    &sockaddr,
					    server_cookie[i].server_params,
					    true);
		if (unlikely(status < 0)) {
			MARS_ERR("could not create server socket port=%d, status = %d\n",
				 port_nr, status);
			exit_mars_server();
			return status;
		}

		server_thread[i] = brick_thread_create(port_thread,
						       &server_cookie[i],
						       "mars_port:%d",
						       port_nr);
		if (unlikely(!server_thread[i] || IS_ERR(server_thread[i]))) {
			MARS_ERR("could not create server thread %d\n", i);
			exit_mars_server();
			return -ENOENT;
		}
	}

	return server_register_brick_type();
}
