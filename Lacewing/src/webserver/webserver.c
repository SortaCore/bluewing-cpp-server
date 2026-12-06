/* vim: set noet ts=4 sw=4 sts=4 ft=c:
 *
 * Copyright (C) 2011, 2012 James McLaughlin et al.
 * Copyright (C) 2012-2026 Darkwire Software.
 * All rights reserved.
 *
 * liblacewing and Lacewing Relay/Blue source code are available under MIT license.
 * https://opensource.org/license/mit
*/

#include "common.h"

void lw_server_client_set_websocket (lw_server_client, lw_bool);

static void on_connect (lw_server server, lw_server_client client_socket)
{
	lw_ws ws = (lw_ws) lw_server_tag (server);
	lw_bool secure = (server == ws->socket_secure);
	lwp_retain(ws, "webserver client");

	lwp_ws_client client = lwp_ws_httpclient_new (ws, client_socket, secure);
	if (!client)
	{
	  lw_stream_close ((lw_stream) client_socket, lw_true);
	  lwp_release(ws, "webserver client");
	  return;
	}

	lw_stream_set_tag ((lw_stream) client_socket, client);

	/* Linking the response stream can start TLS reads, which can close the socket.
	   The server's on_connect lwp_retain should keep client_socket alive
	   after write_stream call links. */
	lw_stream_write_stream ((lw_stream) client_socket,
		(lw_stream) ((lwp_ws_httpclient) client)->request, SIZE_MAX, lw_false);

	// If now set, the underlying connect handler ran from write_stream,
	// and the connect handler told the client to disconnect and deleted this HTTP client.
	if (((lw_stream) client_socket)->flags & lwp_stream_flag_dead)
		return;

	lw_stream_write_stream
	  ((lw_stream) client, (lw_stream) client_socket, SIZE_MAX, lw_false);
}

static void on_disconnect (lw_server server, lw_server_client client_socket)
{
	lwp_ws_client client = (lwp_ws_client) lw_stream_tag ((lw_stream) client_socket);

	// If client is kicked more than once, somehow
	// TODO: Seems to happen for websocket connections under some circumstances
	if (client == NULL)
	{
		long fd = lw_fdstream_get_fd_debug((lw_fdstream)client_socket);
		always_log("client tag is unexpected null for stream %p, fd %ld.", (void *)client_socket, fd);
		return; // no op
	}
	assert (client);
	assert (client->is_websocket == lw_server_client_is_websocket (client_socket));

	lw_ws ws = client->ws;
	client->cleanup (client);
	lw_stream_delete ((lw_stream) client);

	lw_stream_set_tag ((lw_stream) client_socket, 0);
	lwp_release(ws, "webserver client");
}

static void on_error (lw_server server, lw_error error)
{
	lw_error_addf (error, "Socket error");

	lw_ws ws = (lw_ws) lw_server_tag (server);

	if (ws->on_error)
		ws->on_error (ws, error);
}

static size_t websocket_sink_data (lw_stream stream, const char * buffer, size_t size);

static const lw_streamdef def_websocketclient =
{
	websocket_sink_data,
	0, /* sink_stream */
	0, /* retry */
	0, /* is_transparent */
	0, /* close */
	0, /* bytes_left */
	0, /* read */
	0  /* cleanup */
};

static void websocket_tick (lwp_ws_client client)
{
	/* WebSocket connections deliberately have no HTTP idle timeout. */
}

static void websocket_cleanup (lwp_ws_client client)
{
	lw_ws_websocket websocket = (lw_ws_websocket) client;

	if (client->ws->on_websocket_disconnect)
		client->ws->on_websocket_disconnect (websocket->server, websocket->client.socket);
}

lw_ws_websocket lwp_ws_websocket_new (lw_ws ws, lw_server_client socket,
	lw_bool secure)
{
	lw_ws_websocket ctx = (lw_ws_websocket) calloc (sizeof (*ctx), 1);
	if (!ctx)
		return 0;

	ctx->client.ws = ws;
	ctx->client.socket = socket;
	ctx->client.secure = secure;
	ctx->client.is_websocket = lw_true;
	ctx->client.tick = websocket_tick;
	ctx->client.cleanup = websocket_cleanup;
	ctx->server = secure ? ws->socket_secure : ws->socket;
	ctx->local_close_code = ctx->remote_close_code = -1;

	lwp_stream_init ((lw_stream) ctx, &def_websocketclient, ws->pump);
	// Retry websocket input so pending partial frames stay in queue
	lw_stream_retry ((lw_stream) ctx, lw_stream_retry_more_data);
	return ctx;
}

static void * websocket_close_after_read (void * param)
{
	lw_stream socket = (lw_stream) param;
	lw_stream_close (socket, lw_true);
	lwp_release (socket, "websocket close post");
	return 0;
}

void lwp_ws_websocket_disconnect (lw_ws_websocket ctx,
	unsigned int websocket_exit_reason)
{
	if (ctx->local_close_code == -1)
	{
		if (websocket_exit_reason == 0)
			websocket_exit_reason = 1000;

		ctx->local_close_code = (lw_i16) websocket_exit_reason;

		lw_ui16 exit_reason = htons ((lw_ui16) websocket_exit_reason);
		char close_msg [] = { (char) 0b10001000, (char) sizeof (exit_reason),
			((char *) &exit_reason) [0], ((char *) &exit_reason) [1] };
		lwp_stream_write ((lw_stream) ctx->client.socket, close_msg,
			sizeof (close_msg), 0);
	}

	if (ctx->remote_close_code != -1)
	{
		/* This can be called by websocket_sink_data while the stream graph is
		 * in lwp_stream_write_direct(). Closing the socket here clears the
		 * graph's expanded links before that direct write has finished using
		 * them. Keep the socket alive and close it on the next pump turn. */
		lw_stream socket = (lw_stream) ctx->client.socket;
		lwp_retain (socket, "websocket close post");
		lw_pump_post (lw_stream_pump (socket),
			(void *) websocket_close_after_read, socket);
	}
}

lw_addr lw_ws_websocket_addr (lw_ws_websocket ctx)
{
	return lw_server_client_remote_addr (ctx->client.socket);
}

lw_bool lw_ws_websocket_secure (lw_ws_websocket ctx)
{
	return ctx->client.secure;
}

void lw_ws_websocket_disconnect (lw_ws_websocket ctx,
	unsigned int websocket_reason_code)
{
	lwp_ws_websocket_disconnect (ctx, websocket_reason_code);
}

static lw_bool websocket_key_valid (const char * key)
{
	if (strnlen (key, 25) != 24 || key [22] != '=' || key [23] != '=')
		return lw_false;

	for (size_t i = 0; i < 22; ++ i)
		if (!isalnum ((unsigned char) key [i]) && key [i] != '+' && key [i] != '/')
			return lw_false;

	return lw_true;
}

lw_bool lwp_ws_accept_websocket_upgrade (lwp_ws_httpclient ctx)
{
	const lw_ws ws = ctx->client.ws;
	const lw_ws_req req = ctx->request;

	// Caller should have checked this
	assert(!strcmp(req->method, "GET"));
	assert(!strcasecmp(lw_ws_req_header(req, "upgrade"), "websocket"));

	// No handler, this webserver doesn't support websocket
	if (!ws->on_websocket_message)
	{
		lw_ws_req_status(req, 400, "Bad WebSocket Request");
		always_log("WebSocket upgrade request ignored: no WebSocket message handler.");
		return lw_false;
	}

	const char * const key = lw_ws_req_header (req, "sec-websocket-key");
	if (strcmp (lw_ws_req_header (req, "sec-websocket-version"), "13") ||
		!websocket_key_valid (key))
	{
		always_log("Rejecting incoming WebSocket connect due to invalid version or websocket key");
		lw_ws_req_status (req, 400, "Bad WebSocket Request");
		lwp_ws_req_respond (req);
		return lw_false;
	}

	// User handler: optional, if not present, accept by default
	if (ws->on_websocket_accept && !ws->on_websocket_accept(ws, req))
	{
		lwp_trace("Rejecting incoming WebSocket connect to accept handler refusal");
		lw_ws_req_status(req, 400, "Bad WebSocket Request");
		lwp_ws_req_respond(req);
		return lw_false;
	}

	// Create the WebSocket protocol stream before composing the upgrade response.
	lw_ws_req_accept_websocket(req);
	if (!ctx->websocket_upgrade_requested)
		return lw_true; // Allocation failed; the request helper already closed the socket.

	static const char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
	char reqKey[61], replyKey[29];
	lw_ui8 sha1[20];

	memcpy(reqKey, key, 24);
	memcpy(reqKey + 24, "258EAFA5-E914-47DA-95CA-C5AB0DC85B11", 36);
	lw_sha1((char*)sha1, reqKey, 24 + 36);

	for (size_t i = 0, j = 0, n; i < sizeof(sha1); i += 3)
	{
		n = (size_t)sha1[i] << 16u;
		if (i + 1 < sizeof(sha1))
			n |= (size_t)sha1[i + 1] << 8u;
		if (i + 2 < sizeof(sha1))
			n |= sha1[i + 2];
		replyKey[j++] = alphabet[n >> 18];
		replyKey[j++] = alphabet[(n >> 12) & 63];
		replyKey[j++] = i + 1 < sizeof(sha1) ? alphabet[(n >> 6) & 63] : '=';
		replyKey[j++] = i + 2 < sizeof(sha1) ? alphabet[n & 63] : '=';
	}
	replyKey[28] = 0;

	lw_server_client_set_websocket (ctx->client.socket, lw_true);
	lw_ws_req_set_header (req, "Upgrade", "websocket");
	lw_ws_req_set_header (req, "Connection", "Upgrade");
	lw_ws_req_set_header (req, "Sec-WebSocket-Accept", replyKey);
	lw_ws_req_status (req, 101, "Switching Protocols");
	lwp_ws_req_respond (req);
	return lw_true;
}

_Bool lw_u8str_validate(const char* toValidate, size_t size);

static size_t websocket_sink_data (lw_stream stream, const char * data, size_t size)
{
	lw_ws_websocket client = (lw_ws_websocket) stream;
	lw_ws webserver = client->client.ws;
	const size_t originalSize = size;
	const char * error = NULL;
	static char error2[256];
	lw_ui32 errorCode = 0;
	size_t frames = 0;
	char * unmaskedData = NULL;

	/* The sink may be called again with the unconsumed suffix plus more data.
	 * Keep the stream alive across application callbacks that can close it. */
	lwp_retain (stream, "websocket sink");
	// use a do loop so we can break out for errors
	do {
		// Minimum packet size - fin/opcode byte, mask + content len byte, 4-byte mask key
		// This is not valid WebSocket, but split may be caused by TCP
		if (size < 1 + 1 + 4)
			break;

		// The three reserved bits must be 0
		if (data[0] & 0b01110000)
		{
			error = "reserved bits are set";
			errorCode = 1002;
			break;
		}
		// We expect all data in one packet, no continuation
		if (!(data[0] & 0b10000000))
		{
			error = "fin flag is not set; continuation not allowed";
			errorCode = 1009;
			break;
		}

		lw_ui8 opcode = data[0] & 0b00001111;
		// opcode 0 = continuation of previous packet
		// opcode 1 = text, 2 = binary, 3-7 reserved, 8 connection close, 9 ping, 10 pong, 11-15 reserved
		// We only use 2 and 8, and allow 9-10
		if ((opcode >= 3 && opcode <= 7) || (opcode >= 11 && opcode <= 15))
		{
			error = "reserved opcodes used";
			errorCode = 1002;
			break;
		}
		// Continuation or text are not expected. Continuation is possible, but it'll necessitate adding a cache,
		// so until I see it being used (perhaps under high load), I will stick to small packets.
		// Text isn't used by Bluewing JS, as text messages could only be for "sent TCP to server" messages...
		// so might as well put them in the regular Blue binary format like all the other text message types.
		if (opcode == 0 || opcode == 1)
		{
			sprintf(error2, "opcode %hhu is valid, but not expected by Bluewing", opcode);
			error = error2;
			errorCode = 1003; // 1003 = opcode is OK but not meant to process it
			break;
		}

		// WebSocket spec demands XOR masking from client->server, and requires no mask server -> client
		if ((data[1] & 0b10000000) == 0)
		{
			error = "masking is required";
			errorCode = 1002;
			break;
		}

		// Packet length is three forms in WebSocket; 8-bit (<126), 16-bit (126), and 64-bit (127).
		// We don't expect user to send >65kb message via Bluewing, WebSocket or not.
		// It's possible we could read it anyway if it's less than 4GB, but the
		// Bluewing level ping timeout will make sending big packets dangerous anyway.
		size_t packetLen = ((lw_ui8)data[1]) & 0b01111111, headerLen = 2;
		if (packetLen == 127)
		{
			error = "message too big for Bluewing";
			errorCode = 1009; // 1009 = message too big
			break;
		}
		if (packetLen == 126)
		{
			// Control opcodes like close, ping etc, must be <= 125
			// Only non-control opcode after all those ifs above is 2, binary message
			if (opcode != 2)
			{
				error = "control codes can only be 1 byte long";
				errorCode = 1002;
				break;
			}

			// Partial packet received, don't have the size yet
			if (size < 4)
				break;

			packetLen = (size_t)(((lw_ui8)data[2]) << 8) | ((lw_ui8)data[3]);
			headerLen += 2;

			// Packet is too small to necessitate a 2-byte size
			if (packetLen < 126)
			{
				error = "message too small to be valid";
				errorCode = 1002;
				break;
			}
		}

		// Partial packet received, don't have the data yet
		if (size < headerLen + 4 + packetLen)
			break;

		if (++frames > 300)
		{
			error = "too many WebSocket frames in one receive";
			errorCode = 1008;
			break;
		}

		// Read mask; RFC says it is random, but doesn't prevent this being zero
		const char * mask = data + headerLen;
		const char * payload = mask + 4;
		unmaskedData = (char *)malloc(packetLen ? packetLen : 1);
		if (!unmaskedData)
		{
			error = "out of memory";
			errorCode = 1002;
			break;
		}
		// Unmask the packet
		for (size_t i = 0; i < packetLen; ++i)
			unmaskedData[i] = payload[i] ^ mask[i % 4];

		data += headerLen + 4 + packetLen;
		size -= headerLen + 4 + packetLen;

		// If we've started a disconnect (!= -1), we'll ignore everything except an acknowledging close response.
		// (if the client is dodgy and won't acknowledge, they'll get timed out anyway)
		if (client->local_close_code == -1)
		{
			// Binary message - make sure there's content
			if (opcode == 2 && packetLen)
				webserver->on_websocket_message(client->server, client->client.socket, unmaskedData, packetLen);
			// WebSocket layer ping
			// Bluewing doesn't actually use the WebSocket ping, because if the Fusion app crashes, the browser will keep the socket alive,
			// responding to WebSocket pings, but the app will be unresponsive.
			// So it's better to send the ping on the Blue level and make sure the Fusion app is alive on the other end.
			// However, the browser could send its own pings, so we'll respond as expected.
			else if (opcode == 9)
			{
				error2[0] = (char)0b10001010; // fin + pong
				error2[1] = (char)packetLen; // msg size (no mask); note control frames like ping are hard-capped to < 125 bytes
				memcpy(error2 + 2, unmaskedData, packetLen);
				lwp_stream_write((lw_stream)client->client.socket, error2, 2 + packetLen, 0);
			}
			// WebSocket layer pong
			else if (opcode == 10) {
				lwp_trace("Got WebSocket ping response!");
			}
		}

		// If message handler deleted
		if (stream->flags & (lwp_stream_flag_dead | lwp_stream_flag_closing | lwp_stream_flag_closeASAP))
		{
			size = 0;
			break;
		}

		// Close connection opcode - usually a 6-byte minimum message, but WebSocket spec allows
		// an optional two-byte reason code, and optionally UTF-8 text, up to 123 bytes long.
		// WebSocket expects the other end to reply with a close packet for a "clean" disconnect.
		if (opcode == 8)
		{
			lw_ui16 remote_code_reason = 1000;
			const char * reason = "(none given)";

			// Close reason was specified, read it
			if (packetLen >= 2)
			{
				remote_code_reason = ntohs(*(lw_ui16*)unmaskedData);

				// More data? Should be a UTF-8 close reason.
				// (if it's not UTF-8, they're already closing the connection with this close packet)
				if (packetLen > 2 && lw_u8str_validate(&unmaskedData[2], packetLen - 2))
					reason = &unmaskedData[2];
			}

			// Not a normal disconnect code, report as error
			if (remote_code_reason != 1000)
			{
				lw_error error = lw_error_new();
				lw_error_addf(error, "Client disconnected; error code %hu, reason \"%s\".", remote_code_reason, reason);
				webserver->on_error(webserver, error);
				lw_error_delete(error);
			}

			// Log close reason; req_disconnect will send our WebSocket close packet, then close connection immediately
			client->remote_close_code = (lw_i16)remote_code_reason;
			lwp_ws_websocket_disconnect(client, 1000);
			size = 0;
			break;
		}
		free(unmaskedData);
		unmaskedData = NULL;
	} while (size);

	free(unmaskedData);

	// Protocol error - client is suspect, starts a WebSocket disconnect, and disconnect timeout
	if (error != NULL)
	{
		lw_error err = lw_error_new();
		lw_error_addf(err, "Disconnecting client %s due to %s.",
			lw_addr_tostring(lw_server_client_remote_addr(client->client.socket), lw_addr_tostring_flags_default),
			error);
		if (webserver->on_error)
			webserver->on_error(webserver, err);
		lw_error_delete(err);
		lwp_ws_websocket_disconnect(client, errorCode);
		size = 0;
	}
	lwp_release (stream, "websocket sink");
	return originalSize - size;
}

static void start_timer (lw_ws ctx)
{
	  if (lw_timer_started (ctx->timer))
		 return;

	  lw_timer_start (ctx->timer, ctx->timeout * 1000);
}

static void on_timer_tick (lw_timer timer)
{
	lw_server_client client_socket, next = 0;
	lwp_ws_client client;
	lw_ws ws = (lw_ws) lw_timer_tag (timer);

	for (client_socket = lw_server_client_first (ws->socket);
		 client_socket;
		client_socket = next)
	{
		client = (lwp_ws_client) lw_stream_tag ((lw_stream) client_socket);

		// Load next before tick, in case tick() causes client free(), so client->next is invalid
		next = lw_server_client_next(client_socket);
		client->tick(client);
	}

	for (client_socket = lw_server_client_first (ws->socket_secure);
		 client_socket;
		client_socket = next)
	{
	  client = (lwp_ws_client) lw_stream_tag ((lw_stream) client_socket);

	  // Load next before tick, in case tick() causes client free(), so client->next is invalid
	  next = lw_server_client_next(client_socket);
	  client->tick(client);
	}
}

lw_ws lw_ws_new (lw_pump pump)
{
	lw_ws ctx = (lw_ws) calloc (sizeof (*ctx), 1);

	if (!ctx)
	  return 0;

	lwp_init ();
	lwp_set_dealloc_proc(ctx, free);
	lwp_retain(ctx, "webserver_new");

	ctx->pump = pump;
	ctx->auto_finish = lw_true;
	ctx->timeout = 5; // time to respond to first request

	ctx->timer = lw_timer_new (ctx->pump, "webserver timer");
	lw_timer_set_tag (ctx->timer, ctx);
	lw_timer_on_tick (ctx->timer, on_timer_tick);

	ctx->socket = lw_server_new (pump);
	lw_server_set_tag (ctx->socket, ctx);

	lw_server_on_connect (ctx->socket, on_connect);
	lw_server_on_disconnect (ctx->socket, on_disconnect);
	lw_server_on_error (ctx->socket, on_error);

	ctx->socket_secure = lw_server_new (pump);
	lw_server_set_tag (ctx->socket_secure, ctx);

	lw_server_on_connect (ctx->socket_secure, on_connect);
	lw_server_on_disconnect (ctx->socket_secure, on_disconnect);
	lw_server_on_error (ctx->socket_secure, on_error);

	lw_server_add_npn (ctx->socket_secure, "http/1.1");
	lw_server_add_npn (ctx->socket_secure, "http/1.0");

	start_timer (ctx);

	return ctx;
}

void lw_ws_delete (lw_ws ctx)
{
	if (!ctx)
	  return;

	lw_server_on_connect(ctx->socket, NULL);
	lw_server_on_connect(ctx->socket_secure, NULL);
	lw_server_on_error(ctx->socket, NULL);
	lw_server_on_error(ctx->socket_secure, NULL);
	lw_ws_unhost (ctx);
	lw_ws_unhost_secure (ctx);

	lw_server_delete (ctx->socket);
	lw_server_delete (ctx->socket_secure);

	lw_timer_delete (ctx->timer);

	// Canceled socket operations may still need the webserver during client cleanup.
	lwp_release(ctx, "webserver_new");
}

void lw_ws_host (lw_ws ctx, long port)
{
	lw_filter filter = lw_filter_new ();
	lw_filter_set_local_port (filter, port);

	lw_ws_host_filter (ctx, filter);

	lw_filter_delete (filter);
}

void lw_ws_host_filter (lw_ws ctx, lw_filter filter)
{
	if (!lw_filter_local_port (filter))
	  lw_filter_set_local_port (filter, 80);

	lw_server_host_filter (ctx->socket, filter);
}

void lw_ws_host_secure (lw_ws ctx, long port)
{
	lw_filter filter = lw_filter_new ();
	lw_filter_set_local_port (filter, port);

	lw_ws_host_secure_filter (ctx, filter);

	lw_filter_delete (filter);
}

void lw_ws_host_secure_filter (lw_ws ctx, lw_filter filter)
{
	if(!lw_ws_cert_loaded (ctx))
	  return;

	if (!lw_filter_local_port (filter))
	  lw_filter_set_local_port (filter, 443);

	lw_server_host_filter (ctx->socket_secure, filter);
}

void lw_ws_unhost (lw_ws ctx)
{
	lw_server_unhost (ctx->socket);
}

void lw_ws_unhost_secure (lw_ws ctx)
{
	lw_server_unhost (ctx->socket_secure);
}

lw_bool lw_ws_hosting (lw_ws ctx)
{
	return lw_server_hosting (ctx->socket);
}

lw_bool lw_ws_hosting_secure (lw_ws ctx)
{
	return lw_server_hosting (ctx->socket_secure);
}

int lw_ws_port (lw_ws ctx)
{
	return lw_server_port (ctx->socket);
}

int lw_ws_port_secure (lw_ws ctx)
{
	return lw_server_port (ctx->socket_secure);
}

lw_bool lw_ws_load_cert_file (lw_ws ctx, const char * filename_certchain, const char* filename_privkey,
							  const char * passphrase)
{
	return lw_server_load_cert_file (ctx->socket_secure, filename_certchain, filename_privkey, passphrase);
}

lw_bool lw_ws_load_sys_cert (lw_ws ctx, const char * common_name,
										const char * location,
										const char * store_name)
{
	return lw_server_load_sys_cert (ctx->socket_secure,
									common_name, location, store_name);
}

lw_bool lw_ws_cert_loaded (lw_ws ctx)
{
	return lw_server_cert_loaded (ctx->socket_secure);
}

time_t lw_ws_cert_expiry_time (lw_ws ctx)
{
	return lw_server_cert_expiry_time (ctx->socket_secure);
}

void lw_ws_enable_manual_finish (lw_ws ctx)
{
	ctx->auto_finish = lw_false;
}

void lw_ws_set_idle_timeout (lw_ws ctx, long seconds)
{
	ctx->timeout = seconds;

	if (lw_timer_started (ctx->timer))
	{
	  lw_timer_stop (ctx->timer);
	  start_timer (ctx);
	}
}

long lw_ws_idle_timeout (lw_ws ctx)
{
	return ctx->timeout;
}

void * lw_ws_tag (lw_ws ctx)
{
	return ctx->tag;
}

void lw_ws_set_tag (lw_ws ctx, void * tag)
{
	ctx->tag = tag;
}
void lw_ws_set_server_relay_tags (lw_ws ctx, void * tag)
{
	lw_server_set_relay_tag(ctx->socket, tag);
	lw_server_set_relay_tag(ctx->socket_secure, tag);
}

lwp_def_hook (ws, get)
lwp_def_hook (ws, post)
lwp_def_hook (ws, head)
lwp_def_hook (ws, error)
lwp_def_hook (ws, upload_start)
lwp_def_hook (ws, upload_chunk)
lwp_def_hook (ws, upload_done)
lwp_def_hook (ws, upload_post)
lwp_def_hook (ws, disconnect)
lwp_def_hook (ws, websocket_message)
lwp_def_hook (ws, websocket_accept)
lwp_def_hook (ws, websocket_connect)
lwp_def_hook (ws, websocket_disconnect)
