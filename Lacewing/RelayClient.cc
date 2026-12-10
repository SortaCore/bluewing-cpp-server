/* vim: set noet ts=4 sw=4 sts=4 ft=cpp:
 *
 * liblacewing and Lacewing Relay/Blue source code are available under MIT license.
 * Copyright (C) 2012-2026 Darkwire Software.
 * All rights reserved.
 *
 * https://opensource.org/license/mit
*/

#include "Lacewing.h"
#include "FrameBuilder.h"
#include "FrameReader.h"
#include "MessageReader.h"
#include "src/common.h" // lwp_trace
#include <vector>
#include <algorithm>
#include <iterator>

namespace lacewing
{
	struct relayclientinternal
	{
		lacewing::relayclient &		client;
		struct tcp_session
		{
			lacewing::client socket;
			bool in_use = false;
			tcp_session(lacewing::pump pump) : socket(lacewing::client_new(pump)) { }
		};
		tcp_session tcp[2];
		// User-thread connect selects the TCP slot; pump callbacks may read it.
		lacewing::client socket = nullptr;
		// Clear Relay state after disconnect, or before reconnect while the old socket drains.
		bool disconnect_cleanup_pending = false;

		lacewing::udp 				udp;
		lacewing::timer				udphellotimer;

		relayclient::handler_connect				handler_connect;
		relayclient::handler_connectiondenied		handler_connectiondenied;
		relayclient::handler_disconnect				handler_disconnect;
		relayclient::handler_message_server			handler_message_server;
		relayclient::handler_message_channel		handler_message_channel;
		relayclient::handler_message_peer			handler_message_peer;
		relayclient::handler_message_serverchannel	handler_message_serverchannel;
		relayclient::handler_error					handler_error;
		relayclient::handler_channel_join			handler_channel_join;
		relayclient::handler_channel_joindenied		handler_channel_joindenied;
		relayclient::handler_channel_leave			handler_channel_leave;
		relayclient::handler_channel_leavedenied	handler_channel_leavedenied;
		relayclient::handler_name_set				handler_name_set;
		relayclient::handler_name_changed			handler_name_changed;
		relayclient::handler_name_denied			handler_name_denied;
		relayclient::handler_peer_connect			handler_peer_connect;
		relayclient::handler_peer_disconnect		handler_peer_disconnect;
		relayclient::handler_peer_changename		handler_peer_changename;
		relayclient::handler_channellistreceived	handler_channellistreceived;
		relayclient::handler_networkscanreply		handler_networkscanreply;
		relayclient::handler_networkscancomplete	handler_networkscancomplete;

		relayclientinternal(relayclient &_client, pump _eventpump);
		framereader reader;

		static bool messagehandler(void * tag, lw_ui8 type, const char * message, size_t size);
		bool		messagehandler(lw_ui8 type, const char * message, size_t size, bool blasted);

		static void udphellotick(lacewing::timer timer);
		void		udphellotick();

		// LAN search for servers broadcast reply timeout
		static void netscantimeout(lacewing::timer timer);
		void		netscantimeout();

		// Searches for the first channel by id number, null if no match
		std::shared_ptr<relayclient::channel> findchannelbyid(lw_ui16 id);

		// message: used by lacewing internal - used by event pump thread,
		// for automatic ping replies, TCP raw connect -> Lacewing connect request
		// messageMF: used by user code, for sending user messages
		framebuilder message, messageMF;

		// If set, udp local address that we will use to send from.
		// This should stay consistent across reconnect attempts.
		// @remarks If unset, OS pick is used, which may be subject to
		// IPv6 RFC4941 Privacy Extensions (particularly on Windows),
		// which means the outgoing UDP IP address:
		// > may not match TCP outgoing, if both TCP and UDP use different temp IPs.
		// > may be a temporary IPv6 and its lease may expire, changing its used IP.
		// Both mean the server may ignore our UDP messages as they don't match
		// our expected address. Server will assume we are someone pretending
		// to be our client ID and drop the message.
		// For IPv4, this should not vary (for us) even when CG-NAT is in play,
		// as while TCP will not match UDP in CG-NAT, the change is seen only
		// on receiver (server) end and imperceivable to the sending client.
		// Even if server told us our perceived address, it will vary the next
		// connection anyway.
		lacewing::address udplocaladdress = nullptr;
		lw_ui32 ifidx = -1;

		// If set, the address we received UDPWelcome from.
		// If we are operating under IPv4 CG-NAT, this may not match the TCP address?
		lacewing::address udpremoteaddress = nullptr;

		// LAN search for servers + reply
		bool netscanning = false;
		std::chrono::time_point<std::chrono::steady_clock> netscanstart;

		std::vector<std::shared_ptr<relayclient::channellisting>> channellist;

		// Empties the channel list.
		void clearchannellist()
		{
			lacewing::writelock wl = client.lock.createWriteLock();
			channellist.clear();
		}

		void clear();
		void connect_on_pump(lacewing::client socket, lacewing::address address);
		void disconnect_on_pump(lacewing::client socket);
		void cleanup_socket_on_pump(lacewing::client socket);

		std::string name;
		lw_ui16 id = 0xFFFF, local_port = 0;
		std::string welcomemessage;
		// Indicates connected on a Lacewing level; full Lacewing TCP/UDP handshake finished
		bool connected = false;
		// If connected is false, when the UDP Hello times out and disconnects the client
		std::chrono::system_clock::time_point udpexpire;

		std::vector<std::shared_ptr<relayclient::channel>> channels;

		void disconnect_mark_all_as_readonly();

		void scanforservers(lw_ui16 port, lw_ui16 timeoutMS);

		~relayclientinternal() noexcept(false)
		{
			lacewing::writelock wl = client.lock.createWriteLock();
			clear();

			udphellotimer->on_tick(nullptr);
			lacewing::timer_delete(udphellotimer);

			// Lacewing client delete
			for (auto &session : tcp)
				lacewing::client_delete(session.socket);

			// UDP has no "close" as it's a connectionless protocol, so Lacewing doesn't clean it up automatically
			udp->on_data(nullptr);
			udp->on_error(nullptr);
			lacewing::udp_delete(udp);
		}
	};

	struct relayclient_post
	{
		relayclientinternal * internal;
		lacewing::client socket;
		lacewing::address address;
	};
	static void * relayclient_connect_on_pump(void *);
	static void * relayclient_disconnect_on_pump(void *);
	static void * relayclient_cleanup_on_pump(void *);

	void relayclientinternal::clear()
	{
		lacewing::writelock cliWriteLock = client.lock.createWriteLock();
		channels.clear();
		clearchannellist();

		id = 0xffff;
		connected = false;
		name.clear();

		udp->unhost();
		lacewing::address_delete(udplocaladdress);
		lacewing::address_delete(udpremoteaddress);
		ifidx = -1;
	}

	void relayclientinternal::disconnect_mark_all_as_readonly()
	{
		// Private members
		auto cliWriteLock = client.lock.createWriteLock();
		for (auto& ch : channels)
		{
			ch->_readonly = true;
			for (auto& p : ch->peers)
				p->_readonly = true;
		}
	}

	void relayclientinternal::scanforservers(lw_ui16 port, lw_ui16 timeoutMS)
	{
		lacewing::client socket = this->socket;
		if ((socket && (socket->connected() || socket->connecting())) || netscanning)
		{
			lacewing::error err = lacewing::error_new();
			err->add("Can't scan for servers when connected, connecting or already scanning");
			handler_error(client, err);
			lacewing::error_delete(err);
			return;
		}

		if (timeoutMS == 0)
		{
			lacewing::error err = lacewing::error_new();
			err->add("Net scan timeout %hu MS was too small", timeoutMS);
			handler_error(client, err);
			lacewing::error_delete(err);
			return;
		}

		if (!port)
			port = 6121;

		writelock clientWriteLock = client.lock.createWriteLock();
		netscanning = true;
		netscanstart = decltype(netscanstart)::clock::now();
		assert(!udpremoteaddress);
		udpremoteaddress = lacewing::address_new("255.255.255.255", port); // INADDR_BROADCAST

		// Fake UDP ping: ping type message with client ID -1. Older servers will not reply to UDP ping,
		// much less to one from -1 ID, but newer server will check for broadcast source address, and reply.
		// This is IPv4 broadcast, so it requires an IPv4 machine/LAN.
		// But it's rare that a machine or LAN is IPv4 disabled entirely, even if ISP is IPv6 only.
		// It's more likely, but still uncommon, that a firewall or router is set to not allow broadcasts,
		// or to not allow unicast response to a broadcast message.
		// An IPv6 broadcast (multicast, rather) requires a net interface loop, and multiple sockets.
		char broadcast[128] = { (lw_i8)(9 << 4), (lw_i8)0xFF, (lw_i8)0xFF };
		memcpy(broadcast, "\xa0\xFF\xFF", 3);
		const int len = 3 + lw_sprintf_s(broadcast + 3, sizeof(broadcast) - 3, "Bluewing Client b%d running %s", relayclient::buildnum, lw_version());
		assert(len > 3);
		lacewing::filter filt = lacewing::filter_new();
		filt->remote(udpremoteaddress);
		filt->remote_mask(true);
		filt->ipv6(false);
		udphellotimer->on_tick(netscantimeout);
		udphellotimer->start(timeoutMS);
		udp->host(filt);
		udp->send(nullptr, 0, udpremoteaddress, broadcast, len);
		lacewing::filter_delete(filt);
	}

	std::shared_ptr<relayclient::channel> relayclientinternal::findchannelbyid(lw_ui16 id)
	{
		lacewing::readlock rl = this->client.lock.createReadLock();
		auto i = std::find_if(channels.cbegin(), channels.cend(),
			[id](const std::shared_ptr<const relayclient::channel> &c) { return c->id() == id; });
		return i == channels.cend() ? nullptr : *i;
	}

	void handlerconnect(client socket)
	{
		relayclientinternal &internal = *(relayclientinternal *)socket->tag();
		lacewing::writelock cliWriteLock = internal.client.lock.createWriteLock();
		if (socket != internal.socket)
			return;

		/* opening 0 byte */
		socket->write("", 1);

		lacewing::address address = socket->server_address();

		assert(address);

		// We don't lock UDP remote address now in case of CG-NAT, where incoming address differs
		// per connection; TCP + UDP are different addresses

		internal.udpremoteaddress = lacewing::address_new(address);
		internal.udplocaladdress = lacewing::address_new(socket->local_address());
		internal.ifidx = socket->ifidx();
		framebuilder& message = internal.message;

		// Update thread to whatever thread the event pump is using,
		// rather than the main thread that created it
		message.updatethreadowner();

		lw_pump_thread_check((lw_pump)socket->pump());

		message.addheader(0, 0);	 /* request */
		message.add<lw_ui8>(0);		 /* connect */
		message.add("revision 3"sv); /* version, not null terminated */

		message.send(socket);
	}

	void handlerdisconnect(client socket)
	{
		relayclientinternal &internal = *(relayclientinternal *)socket->tag();
		auto cliWriteLock = internal.client.lock.createWriteLock();

		if (internal.socket == socket)
		{
			internal.disconnect_cleanup_pending = true;
			internal.udphellotimer->stop();
			internal.udp->unhost();
			internal.connected = false;
			internal.disconnect_mark_all_as_readonly();
		}

		cliWriteLock.lw_unlock();
		if (internal.socket == socket && internal.handler_disconnect)
			internal.handler_disconnect(internal.client);

		if (internal.disconnect_cleanup_pending && internal.socket == socket)
		{
			cliWriteLock.lw_relock();
			internal.clear();
			internal.disconnect_cleanup_pending = false;
			cliWriteLock.lw_unlock();
		}

		auto cleanup = new relayclient_post{ &internal, socket, nullptr };
		lw_pump_post((lw_pump)socket->pump(), relayclient_cleanup_on_pump, cleanup);
	}

	void handlerreceive(client socket, const char * data, size_t size)
	{
		relayclientinternal &internal = *(relayclientinternal *)socket->tag();
		if (socket != internal.socket)
			return;

		// To prevent stack overflow from a big TCP packet with multiple Lacewing messages, I've reworked
		// this function to prevent it recursively calling process() after shaving a message off.
		const char * dataPtr = data;
		size_t sizePtr = size;

		constexpr size_t maxMessagesInOneProcess = 300;
		for (size_t i = 0; i < maxMessagesInOneProcess; ++i)
		{
			// Ran out of messages, or error occurred and rest should be ignored; exit quietly
			if (!internal.reader.process(&dataPtr, &sizePtr))
				return;
		}

		if (internal.handler_error)
		{
			lacewing::error error = lacewing::error_new();
			error->add("Overload of message stack; got more than %zu messages in one packet (sized %zu) from server.",
				maxMessagesInOneProcess, size);

			internal.handler_error(internal.client, error);
			lacewing::error_delete(error);
		}
	}

	void handlererror(client socket, error error)
	{
		relayclientinternal &internal = *(relayclientinternal *)socket->tag();
		if (socket != internal.socket)
			return;

		error->add("socket error");
		lwp_trace("Error event: \"%s\".", error->tostring());

		if (internal.handler_error)
			internal.handler_error(internal.client, error);
	}

	void handlerclientudpreceive(udp udp, address local_addr, lw_ui32 ifidx, address remote_addr, char * data, size_t size)
	{
		relayclientinternal &internal = *(relayclientinternal *)udp->tag();

		if (!size)
			return;

		constexpr lw_addr_tostring_flags withport = (lw_addr_tostring_flags)(lw_addr_tostring_flag_box_ipv6 | lw_addr_tostring_flag_unmap_ipv6);

		if (internal.netscanning)
		{
			// Data 0 should be server ping request, 11
			if ((lw_ui8)data[0] != 11 << 4 || size < 20)
				return always_log("Got IP broadcast response, but not a Bluewing server. Ignoring.\n");

			// Message format is a faux server ping request.
			// byte 0: Ping 11
			// byte 1: server build number
			// byte 2: min client build number server supports
			// byte 3: current client build number server expects
			// bytes 4+: server version string, null terminator, welcome message.
			std::string_view strSplit(data + 4, size - 4);
			const std::size_t verSplit = strSplit.find('\0');
			if (verSplit == std::string_view::npos)
			{
				lacewing::error err = lacewing::error_new();
				err->add("Couldn't interpret netscan response from \"%s\".", remote_addr->tostring(withport));
				internal.handler_error(internal.client, err);
				lacewing::error_delete(err);
				return;
			}

			relayclient::netscanreply rply;
			rply.ifidx = ifidx;
			rply.responseTime = (decltype(internal.netscanstart)::clock::now() - internal.netscanstart);
			rply.serverBuildNum = ((lw_ui8 *)data)[1];
			rply.minClientBuild = ((lw_ui8 *)data)[2];
			rply.clientBuildNum = ((lw_ui8 *)data)[3];
			rply.serverVersion = strSplit.substr(0, verSplit);
			rply.welcomeMessage = strSplit.substr(verSplit + 1);
			if (!lw_u8str_validate(rply.serverVersion) || !lw_u8str_validate(rply.welcomeMessage))
			{
				lacewing::error err = lacewing::error_new();
				err->add("Couldn't interpret netscan response from \"%s\", bad UTF-8.", remote_addr->tostring(withport));
				internal.handler_error(internal.client, err);
				lacewing::error_delete(err);
				return;
			}

			rply.localAddr = lacewing::address_new(local_addr);
			rply.remoteAddr = lacewing::address_new(remote_addr);
			internal.handler_networkscanreply(internal.client, rply);
			return;
		}

		// Not Relay connected yet; the first UDPWelcome selects the UDP path.
		// TCP address is used for UDP addresses until we get a UDPWelcome.
		//
		// TODO: This is not properly tied to IP; TCP should arrange a basic key,
		// but that is a breaking change to protocol.
		if (!internal.connected && size == 1 && (lw_ui8)data[0] == (10 << 4))
		{
			lacewing::client tcpSocket = internal.socket;
			if (!tcpSocket || !tcpSocket->connected())
				return; // TCP socket closed down while this UDP was going

			if (*internal.udpremoteaddress != remote_addr)
			{
				const in6_addr tcpIP = internal.udpremoteaddress->toin6_addr(),
					udpIP = remote_addr->toin6_addr();
				// IPv4-mapped addresses under CG-NAT may differ after the first two IPv4 bytes.
				// The IPv4 is at index 12-13, after 10 zero bytes, 2 FF bytes.
				// Regular IPv4 and IPv6 is expected to exactly match server.
				if (!IN6_IS_ADDR_V4MAPPED(&udpIP) ||
					lw_memcmp_diff_index(tcpIP.s6_addr, udpIP.s6_addr, sizeof(udpIP.s6_addr)) < 14)
				{
					lacewing::error err = lacewing::error_new();
					err->add("Dropping incoming UDP message from \"%s\", does not match expected \"%s\".",
						remote_addr->tostring(withport), internal.udpremoteaddress->tostring(withport));
					internal.handler_error(internal.client, err);
					lacewing::error_delete(err);
					return;
				}
			}

			lw_log_if_debug("Setting UDP address from welcome: local \"%s\", remote \"%s\".\n",
				local_addr->tostring(withport), remote_addr->tostring(withport));

			// We always copy address even when it matches, as it'll copy port,
			// which isn't part of address compare
			lacewing::writelock wl = internal.client.lock.createWriteLock();
			lacewing::address_delete(internal.udplocaladdress);
			lacewing::address_delete(internal.udpremoteaddress);
			internal.udplocaladdress = lacewing::address_new(local_addr);
			internal.udpremoteaddress = lacewing::address_new(remote_addr);
			internal.ifidx = ifidx;
		}
		else // We're Relay connected; incoming data should exactly match IP
		{
			if (*internal.udpremoteaddress != remote_addr)
			{
				lacewing::error err = lacewing::error_new();
				err->add("Dropping incoming UDP message from \"%s\", does not match expected \"%s\".",
					remote_addr->tostring(withport), internal.udpremoteaddress->tostring(withport));
				internal.handler_error(internal.client, err);
				lacewing::error_delete(err);
				return;
			}
			if (*internal.udplocaladdress != local_addr)
			{
				lacewing::error err = lacewing::error_new();
				err->add("Dropping incoming UDP message from \"%s\", local address changed; \"%s\" does not match expected \"%s\".",
					remote_addr->tostring(withport), local_addr->tostring(withport), internal.udplocaladdress->tostring(withport));
				internal.handler_error(internal.client, err);
				lacewing::error_delete(err);
				return;
			}
		}
		internal.messagehandler(*data, data + 1, size - 1, true);
	}

	void handlerclientudperror(udp udp, error error)
	{
		relayclientinternal &internal = *(relayclientinternal *)udp->tag();

		error->add("UDP error; disconnecting");

		if (internal.handler_error)
			internal.handler_error(internal.client, error);

		// The only UDP errors reported are ICMP
		internal.client.disconnect();
	}

	relayclient::relayclient(pump eventpump)
	{
		lacewing::writelock wl = this->lock.createWriteLock();
		// relayclient is just an idiot-proof layer hiding relayclientinternal
		lacewing::relayclientinternal * r = new lacewing::relayclientinternal(*this, eventpump);
		tag = nullptr;
		internaltag = r;
	}

	relayclient::~relayclient()
	{
		lacewing::writelock wl = this->lock.createWriteLock();
		delete ((relayclientinternal *)internaltag);
		internaltag = nullptr;
		wl.lw_unlock();
	}

	void relayclient::connect(const char * host, lw_ui16 remote_port)
	{
		lacewing::address addr = lacewing::address_new(host, remote_port);
		this->connect(addr);
		lacewing::address_delete(addr);
	}

	void relayclient::connect(address address)
	{
		relayclientinternal& internal = *((relayclientinternal*)internaltag);

		// Validate the domain first, as cloning the address fails if unresolvable
		lacewing::error err = address->resolve();
		if (err)
		{
			err->add("Error resolving address to connect to");
			if (internal.handler_error)
				internal.handler_error(internal.client, err);
			lacewing::error_delete(err);
			return;
		}

		lacewing::address addressCopy = lacewing::address_new(address);
		if (!addressCopy->port())
			addressCopy->port(6121);

		// Pump have started ticking and updated its thread; update ours
		internal.messageMF.updatethreadowner();

		// To connect, the current socket can be in use, but must be disconnecting;
		// the new socket must not be in use
		// Note the internal.socket is not touched by the pump thread, but pump does modify in_use
		if (internal.connected && !internal.disconnect_cleanup_pending)
		{
			err = lacewing::error_new();
			err->add("Cannot connect: already connected/connecting");
			if (internal.handler_error)
				internal.handler_error(internal.client, err);
			lacewing::error_delete(err);
			lacewing::address_delete(addressCopy);
			return;
		}
		const size_t curSocketID = internal.socket == internal.tcp[0].socket ? 0 : 1;
		if (internal.tcp[1 - curSocketID].in_use)
		{
			err = lacewing::error_new();
			err->add("Cannot connect: Both TCP slots in use");
			if (internal.handler_error)
				internal.handler_error(internal.client, err);
			lacewing::error_delete(err);
			lacewing::address_delete(addressCopy);
			return;
		}
		lacewing::client newSocket = internal.tcp[1 - curSocketID].socket;
		internal.socket = newSocket;
		lw_ui16 local_port;
		{
			lacewing::writelock writeLock = lock.createWriteLock();
			local_port = internal.local_port;
			internal.local_port = 0;
		}
		// lw_client_set_local_port is a caller-thread setting. The queued relay
		// connect will consume it when the pump starts this socket's connect.
		newSocket->setlocalport(local_port);
		lw_pump pump = (lw_pump)newSocket->pump();
		if (lw_pump_is_thread(pump))
		{
			internal.connect_on_pump(newSocket, addressCopy);
			lacewing::address_delete(addressCopy);
			return;
		}

		auto post = new relayclient_post{ &internal, newSocket, addressCopy };
		lw_pump_post(pump, relayclient_connect_on_pump, post);
	}

	void relayclient::setlocalport(lw_ui16 port)
	{
		relayclientinternal& internal = *((relayclientinternal*)internaltag);
		lacewing::writelock wl = lock.createWriteLock();
		internal.local_port = port;
	}

	void relayclient::scanforservers(lw_ui16 port, lw_ui16 timeoutMS)
	{
		relayclientinternal& internal = *((relayclientinternal*)internaltag);
		internal.scanforservers(port, timeoutMS);
	}

	void relayclient::disconnect()
	{
		relayclientinternal &internal = *((relayclientinternal *)internaltag);
		lacewing::client socket = internal.socket;
		// Queue a disconnect even if the queued connect has not started the socket yet.
		lw_pump pump = (lw_pump)socket->pump();
		if (lw_pump_is_thread(pump))
		{
			internal.disconnect_on_pump(socket);
			return;
		}
		auto post = new relayclient_post{ &internal, socket, nullptr };
		lw_pump_post(pump, relayclient_disconnect_on_pump, post);
	}

	bool relayclient::connected()
	{
		lacewing::readlock rl = this->lock.createReadLock();
		return ((relayclientinternal *)internaltag)->connected;
	}

	bool relayclient::connecting()
	{
		lacewing::readlock rl = this->lock.createReadLock();
		relayclientinternal &internal = *((relayclientinternal *)internaltag);
		// RelayClient takes a bit longer than raw socket to make a connection, so we check both.
		lacewing::client socket = internal.socket;
		return (!connected()) && socket && (socket->connected() || socket->connecting());
	}

	std::string relayclient::name() const
	{
		lacewing::readlock rl = this->lock.createReadLock();
		return ((relayclientinternal *)internaltag)->name;
	}

	void relayclient::listchannels()
	{
		lacewing::writelock wl = this->lock.createWriteLock();
		relayclientinternal &internal = *((relayclientinternal *)internaltag);
		framebuilder &message = internal.messageMF;

		message.addheader(0, 0);  /* request */
		message.add <lw_ui8>(4);  /* channellist */

		message.send(internal.socket);
	}

	void relayclient::name(std::string_view name)
	{
		lacewing::writelock wl = lock.createWriteLock();
		relayclientinternal & internal = *((relayclientinternal *)internaltag);
		framebuilder & message = internal.messageMF;

		if (name.empty())
		{
			error error = error_new();
			error->add("can't set a blank name");

			if (internal.handler_error)
				internal.handler_error(*this, error);

			return;
		}

		message.addheader(0, 0);  /* request */
		message.add <lw_ui8>(1);  /* setname */
		message.add (name);

		message.send(internal.socket);
	}

	void relayclient::join(std::string_view channelName, bool hidden, bool autoclose)
	{
		relayclientinternal &internal = *((relayclientinternal *)internaltag);

		if (name().empty())
		{
			error error = lacewing::error_new();
			error->add("set a name before joining a channel");

			if (internal.handler_error)
				internal.handler_error(*this, error);
			lacewing::error_delete(error);

			return;
		}

		if (channelName.empty())
		{
			error error = lacewing::error_new();
			error->add("can't join a channel with a blank name");

			if (internal.handler_error)
				internal.handler_error(*this, error);

			lacewing::error_delete(error);
			return;
		}

		lacewing::writelock wl = lock.createWriteLock();

		framebuilder & message = internal.messageMF;
		message.addheader (0, 0);  /* request */
		message.add <lw_ui8>(2);  /* joinchannel */
		message.add <lw_ui8>((hidden ? 1 : 0) | (autoclose ? 2 : 0));
		message.add (channelName);

		message.send(internal.socket);
	}

	void relayclient::sendserver(lw_ui8 subchannel, std::string_view data, lw_ui8 variant) const
	{
		relayclientinternal &internal = *((relayclientinternal *)internaltag);
		framebuilder &message = internal.messageMF;

		lacewing::writelock wl = lock.createWriteLock();

		message.addheader (1, variant); /* binaryservermessage */
		message.add (subchannel);
		message.add (data);

		message.send(internal.socket);
	}

	void relayclient::blastserver(lw_ui8 subchannel, std::string_view data, lw_ui8 variant) const
	{
		relayclientinternal &internal = *((relayclientinternal *)internaltag);
		framebuilder &message = internal.messageMF;

		if (data.size() > relay_max_udp_payload)
		{
			lwp_trace("UDP message too large, discarded");
			return;
		}

		lacewing::writelock wl = lock.createWriteLock();

		message.addheader (1, variant, true, internal.id); /* binaryservermessage */
		message.add (subchannel);
		message.add (data);

		message.send(internal.udp, internal.udplocaladdress,  internal.ifidx, internal.udpremoteaddress);
	}

	const std::vector<std::shared_ptr<relayclient::channel>> & relayclient::getchannels() const
	{
		lock.checkHoldsRead();
		return ((relayclientinternal *)internaltag)->channels;
	}

	void relayclient::channel::send(lw_ui8 subchannel, std::string_view data, lw_ui8 variant) const
	{
		if (peers.empty() || _readonly)
			return;

		relayclientinternal &clientinternal = client;
		framebuilder &message = clientinternal.messageMF;

		lacewing::writelock wl = lock.createWriteLock();

		message.addheader (2, variant); /* binarychannelmessage */
		message.add <lw_ui8>(subchannel);
		message.add <lw_ui16>(this->_id);
		message.add (data);

		message.send(clientinternal.socket);
	}

	void relayclient::channel::blast(lw_ui8 subchannel, std::string_view data, lw_ui8 variant) const
	{
		if (peers.empty() || _readonly)
			return;

		if (data.size() > relay_max_udp_payload)
		{
			lwp_trace("UDP message too large, discarded");
			return;
		}

		relayclientinternal &clientinternal = client;
		framebuilder &message = clientinternal.messageMF;
		lacewing::writelock wl = lock.createWriteLock();

		message.addheader(2, variant, true, clientinternal.id); /* binarychannelmessage */
		message.add <lw_ui8>(subchannel);
		message.add <lw_ui16>(this->_id);
		message.add (data);

		message.send(clientinternal.udp, clientinternal.udplocaladdress, clientinternal.ifidx,
			clientinternal.udpremoteaddress);
	}

	void relayclient::channel::peer::send(lw_ui8 subchannel, std::string_view data, lw_ui8 variant) const
	{
		if (_readonly)
			return;

		relayclientinternal &clientinternal = channel.client;
		framebuilder &message = clientinternal.messageMF;

		lacewing::writelock wl = lock.createWriteLock();
		message.addheader (3, variant); /* binarypeermessage */
		message.add <lw_ui8>(subchannel);
		message.add <lw_ui16>(channel._id);
		message.add <lw_ui16>(_id);
		message.add (data);

		message.send(clientinternal.socket);
	}

	void relayclient::channel::peer::blast(lw_ui8 subchannel, std::string_view data, lw_ui8 variant) const
	{
		if (_readonly)
			return;

		if (data.size() > relay_max_udp_payload)
		{
			lwp_trace("UDP message too large, discarded");
			return;
		}

		relayclientinternal &internal = channel.client;
		framebuilder &message = internal.messageMF;

		lacewing::writelock wl = lock.createWriteLock();

		message.addheader(3, variant, true, internal.id); /* binarypeermessage */
		message.add <lw_ui8>(subchannel);
		message.add <lw_ui16>(channel._id);
		message.add <lw_ui16>(_id);
		message.add (data);

		message.send(internal.udp, internal.udplocaladdress, internal.ifidx,
			internal.udpremoteaddress);
	}

	void relayclient::channel::leave() const
	{
		// Leaving channel aborted: already in readonly mode, which means we've already left
		if (_readonly)
			return;

		relayclientinternal &clientinternal = client;
		framebuilder &message = clientinternal.messageMF;

		lacewing::writelock wl = lock.createWriteLock();

		message.addheader(0, 0); /* request */
		message.add <lw_ui8>(3);  /* leavechannel */
		message.add <lw_ui16>(_id);

		message.send(clientinternal.socket);
	}

	std::string relayclient::channel::name() const
	{
		lacewing::readlock rl = lock.createReadLock();
		return _name;
	}
	std::string relayclient::channel::namesimplified() const
	{
		lacewing::readlock rl = lock.createReadLock();
		return _namesimplified;
	}

	int relayclient::channel::peercount() const
	{
		lacewing::readlock rl = lock.createReadLock();
		return (int)peers.size();
	}

	lw_ui16 relayclient::channel::id() const
	{
		lacewing::readlock rl = lock.createReadLock();
		return _id;
	}

	std::string relayclient::channel::peer::name() const
	{
		lacewing::readlock rl = lock.createReadLock();
		return _name;
	}

	std::string relayclient::channel::peer::namesimplified() const
	{
		lacewing::readlock rl = lock.createReadLock();
		return _namesimplified;
	}

	std::string relayclient::channel::peer::prevname() const
	{
		lacewing::readlock rl = lock.createReadLock();
		return _prevname;
	}

	bool relayclient::channel::peer::readonly() const
	{
		// Atomic, no point changing it
		return _readonly;
	}

	size_t relayclient::channelcount() const
	{
		lacewing::readlock rl = lock.createReadLock();
		return ((relayclientinternal *)internaltag)->channels.size();
	}

	lw_ui16 relayclient::id() const
	{
		lacewing::readlock rl = lock.createReadLock();
		return ((relayclientinternal *)internaltag)->id;
	}

	address relayclient::serveraddress()
	{
		lacewing::readlock rl = lock.createReadLock();
		relayclientinternal &internal = *((relayclientinternal *)internaltag);
		lacewing::client socket = internal.socket;
		return socket ? socket->server_address() : nullptr;
	}

	std::string relayclient::welcomemessage() const
	{
		lacewing::readlock rl = lock.createReadLock();
		return ((relayclientinternal *)internaltag)->welcomemessage;
	}

	bool relayclientinternal::messagehandler(lw_ui8 type, const char * message, size_t size, bool blasted)
	{
		lw_ui8 messagetypeid = (type >> 4);
		lw_ui8 variant = (type << 4);

		variant >>= 4;

		messagereader reader(message, size);

		switch (messagetypeid)
		{
		case 0: /* response */
		{
			// Client received the initial null byte from a client side, probably from
			// a bad hole punch doing client -> client instead of server -> client
			if (size == 0 && !connected)
			{
				lacewing::error errorholepunch = error_new();
				errorholepunch->add("Got the start of a connection from a client side (bad hole punch?)");
				this->handler_error(client, errorholepunch);
				error_delete(errorholepunch);
				return false;
			}

			lw_ui8  responsetype = reader.get <lw_ui8>();
			bool	succeeded	= reader.get <lw_ui8>() != 0;

			if (reader.failed)
				break;

			switch (responsetype)
			{
			case 0: /* connect */
			{
				if (succeeded)
				{
					id = reader.get <lw_ui16>();

					// Don't expect welcome message to be null terminated
					const std::string_view welcomemessage = reader.getremaining();

					if (reader.failed)
						break;

					// Lacewing Relay connect approval

					this->welcomemessage = welcomemessage;
					lacewing::error error = nullptr;
					// If midway during connection when Disconnect is called, returned address can be null.
					lacewing::address srvAddress = socket->server_address();
					if (!srvAddress)
					{
						error = error_new();
						error->add("Server address not valid during connect response");
						this->handler_error(client, error);
						error_delete(error);
						break;
					}
					error = srvAddress->resolve();
					if (error)
					{
						error->add("Server address not resolved during connect response");
						this->handler_error(client, error);
						error_delete(error);
						break;
					}
					lw_log_if_debug("Got a Relay connect. IPs are set, so starting the UDP hello loop.");

					// Set up UDPHello timeout
					udpexpire = std::chrono::system_clock::now() + std::chrono::seconds(5);

					// Hole punch setup: use port and specify we want a certain IPvX level
					// Using dual-stack IPv6 default when remote address is IPv4 causes "pointer is invalid" errors
					// Use the local TCP port for UDP hole punching. Remote address stays unlocked
					// because CG-NAT can present a different UDP address from TCP.
					lacewing::client activeTcp = socket;
					assert(activeTcp && activeTcp->connected());
					const lw_ui16 udpLocalPort = lw_client_get_local_port((lw_client)activeTcp);
					lacewing::filter filt = lacewing::filter_new();
					if (udpLocalPort)
					{
						// Hole punching with an explicitly selected TCP source port needs UDP on that port too.
						filt->local_port(udpLocalPort);
					}
					// The UDP server address may differ from its TCP address.
					filt->ipv6(udpremoteaddress->ipv6());
					udp->host(filt);
					lacewing::filter_delete(filt);

					// Do tick immediately instead of after 500ms
					udphellotimer->force_tick();

					udphellotimer->start(500); // see udphellotick

					/* the connect handler will be called on udp acknowledged */
				}
				else
				{
					if (handler_connectiondenied)
					{
						// Not null terminated, can't use getremaining()
						const std::string_view denyReason = reader.get(reader.bytesleft());

						if (reader.failed)
							break;

						handler_connectiondenied(client, denyReason);
					}
				}

				break;
			}

			case 1: /* setname */
			{
				const lw_ui8 namelength = reader.get <lw_ui8>();
				const std::string_view name = reader.get(namelength);

				if (reader.failed)
					break;

				if (succeeded)
				{
					if (this->name.empty())
					{
						this->name = name;

						if (handler_name_set)
							handler_name_set(client);
					}
					else
					{
						const std::string oldname = this->name;
						this->name = name;

						if (handler_name_changed)
							handler_name_changed(client, oldname);
					}
				}
				else
				{
					if (handler_name_denied)
					{
						// Not null terminated, can't use getremaining()
						const std::string_view denyReason = reader.get(reader.bytesleft());

						if (reader.failed)
							break;

						handler_name_denied(client, name, denyReason);
					}
				}

				break;
			}

			case 2: /* joinchannel */
			{
				const lw_ui8 flags = succeeded ? reader.get <lw_ui8>() : 0;
				const lw_ui8 namelength = reader.get <lw_ui8>();
				const std::string_view name = reader.get(namelength);

				if (reader.failed)
				{
					lwp_trace("Reader failed getting channel name.");
					break;
				}

				if (succeeded)
				{
					const lw_ui16 channelid = reader.get <lw_ui16>();

					if (reader.failed)
					{
						lwp_trace("Reader failed getting channel ID.");
						break;
					}

					auto channel = std::make_shared<relayclient::channel>(*this);
					auto channelWriteLock = channel->lock.createWriteLock();

					channel->_id = channelid;
					channel->_name = name;
					channel->_namesimplified = lw_u8str_simplify(name);
					channel->_ischannelmaster = (flags & 1) != 0;

					for (; reader.bytesleft() > 0;)
					{
						lw_ui16 peerid	 = reader.get <lw_ui16>();
						lw_ui8 flags2	  = reader.get <lw_ui8>();
						lw_ui8 namelength2 = reader.get <lw_ui8>();
						std::string_view name2 = reader.get(namelength2);

						if (reader.failed)
							break;

						channel->addnewpeer(peerid, flags2, name2);
					}

					channelWriteLock.lw_unlock();

					{
						lacewing::writelock serverWriteLock = this->client.lock.createWriteLock();
						channels.push_back(channel);
					}

					if (handler_channel_join)
						handler_channel_join(client, channel);
				}
				else
				{

					if (handler_channel_joindenied)
					{
						const std::string_view denyReason = reader.getremaining();

						if (reader.failed)
							break;

						handler_channel_joindenied(client, name, denyReason);
					}
				}

				break;
			}

			case 3: /* leavechannel */
			{
				const lw_ui16 id = reader.get<lw_ui16>();
				if (reader.failed)
					break;
				const std::shared_ptr<relayclient::channel> channel = findchannelbyid(id);

				if (!channel)
				{
					reader.failed = true;
					break;
				}

				if (succeeded)
				{
					auto channelWriteLock = channel->lock.createWriteLock();
					channel->_readonly = true;
					for (auto& p : channel->peers)
						p->_readonly = true;
					channelWriteLock.lw_unlock();

					if (handler_channel_leave)
						handler_channel_leave(client, channel);

					// Handler BEFORE finding it in channel list, in case leave handler calls disconnect.
					if (!connected)
						break;

					// LW_ESCALATION_NOTE
					// auto relayCliReadLock = this->client.lock.createReadLock();
					auto relayCliWriteLock = client.lock.createWriteLock();
					const auto i = std::find(channels.cbegin(), channels.cend(), channel);
					if (i == channels.cend())
						break; // Not found...
					// LW_ESCALATION_NOTE
					// auto relayCliWriteLock = rl.lw_upgrade();
					channels.erase(i);
				}
				else
				{
					if (handler_channel_leavedenied)
					{
						// Not null terminated, can't use getremaining()
						const std::string_view denyReason = reader.get(reader.bytesleft());

						if (reader.failed)
							break;

						handler_channel_leavedenied(client, channel, denyReason);
					}
				}

				break;
			}

			case 4: /* channellist */
			{
				auto relayCliWriteLock = this->client.lock.createWriteLock();
				clearchannellist();

				if (!succeeded)
				{
					lacewing::error error = error_new();
					error->add("Channel listing request failed, got error %s from server.", std::string(reader.getremaining()).c_str());
					this->handler_error(client, error);
					error_delete(error);
					return false;
				}

				for (; reader.bytesleft() > 0;)
				{
					const lw_ui16 peercount = reader.get <lw_ui16>();
					const lw_ui8 namelength = reader.get <lw_ui8>();
					const std::string_view name = reader.get(namelength);

					if (reader.failed)
						break;

					auto listing = std::make_shared<relayclient::channellisting>();
					listing->_name = name;
					listing->_namesimplified = lw_u8str_simplify(name);
					listing->_peercount = peercount;
					listing->internaltag = this;

					channellist.push_back(listing);
				}
				relayCliWriteLock.lw_unlock();

				if (handler_channellistreceived)
					handler_channellistreceived(client);

				break;
			}

			default:
			{
				lacewing::error error = error_new();
				error->add("Unrecognised response message received. Response type ID was %hhu, but "
					"expected response type IDs 0-4. Discarding message.", responsetype);
				this->handler_error(client, error);
				error_delete(error);
				return true;
			}
			}

			break;
		}


		// Used in getremaining() for data messages.
		// Text messages are not null-terminated, binary messages can be 0-sized too,
		// but the number messages (variant 1) are 4 bytes in size.
		#define Require4BytesForNumberMessages (variant == 1 ? sizeof(int) : 0), false, false, (variant == 1 ? sizeof(int) : 0xFFFFFFFFU)

		case 1: /* binaryservermessage */
		{
			const lw_ui8 subchannel = reader.get <lw_ui8>();
			const std::string_view data = reader.getremaining(Require4BytesForNumberMessages);

			if (reader.failed)
				break;

			if (handler_message_server)
				handler_message_server(client, blasted, subchannel, data, variant);

			break;
		}

		case 2: /* binarychannelmessage */
		{
			const  lw_ui8 subchannel = reader.get <lw_ui8>();
			const lw_ui16 channel	 = reader.get<lw_ui16>();
			const lw_ui16 peer		 = reader.get<lw_ui16>();

			if (reader.failed)
				break;

			const auto channel2 = findchannelbyid(channel);
			if (reader.failed || !channel2)
			{
				// Disconnected by user request before this message was processed; drop the message
				// without processing future messages (return false), and make no error.
				if (!connected)
					return false;
				break;
			}
			std::shared_ptr<relayclient::channel::peer> peer2;
			{
				auto channelReadLock = channel2->lock.createReadLock();
				peer2 = channel2->findpeerbyid(peer);
			}

			// A UDP message might be faster than the TCP Channel Join/Peer Connect message,
			// making a message for a channel that's OK'd to join on server side be delivered
			// before the "this" client receives its channel join message.
			// Thus, invalid channel.
			if (!peer2 || channel2->_readonly || peer2->_readonly)
				break;

			const std::string_view data = reader.getremaining(Require4BytesForNumberMessages);

			if (reader.failed)
				break;

			if (handler_message_channel)
				handler_message_channel(client, channel2, peer2, blasted,
					subchannel, data, variant);

			break;
		}

		case 3: /* binarypeermessage */
		{
			const lw_ui8 subchannel = reader.get <lw_ui8>();
			const lw_ui16 channel	= reader.get<lw_ui16>();
			const lw_ui16 peer		= reader.get<lw_ui16>();
			if (reader.failed)
				break;

			const auto channel2 = findchannelbyid(channel);
			if (reader.failed || !channel2)
			{
				// Disconnected by user request before this message was processed; drop the message
				// without processing future messages (return false), and make no error.
				if (!connected)
					return false;
				break;
			}
			std::shared_ptr<relayclient::channel::peer> peer2;
			{
				auto channelReadLock = channel2->lock.createReadLock();
				peer2 = channel2->findpeerbyid(peer);
			}

			// A UDP message might be faster than the TCP Channel Join/Peer Connect message,
			// making a message for a channel that's OK'd to join on server side be delivered
			// before the "this" client receives its channel join message.
			// Thus, invalid channel.
			if (!peer2 || channel2->_readonly || peer2->_readonly)
			{
				if (!blasted)
				{
					lacewing::error error = error_new();
					error->add("Peer message received from invalid %s. Discarding.", channel2 ? "peer" : "channel", 1);
					this->handler_error(client, error);
					error_delete(error);
					return true; // Trust client, though
				}
				break;
			}

			const std::string_view data = reader.getremaining(Require4BytesForNumberMessages);

			if (handler_message_peer)
				handler_message_peer(client, channel2, peer2, blasted,
					subchannel, data, variant);

			break;
		}

		case 4: /* binaryserverchannelmessage */
		{
			const lw_ui8 subchannel = reader.get <lw_ui8>();
			const lw_ui16 channel   = reader.get<lw_ui16>();
			if (reader.failed)
				break;

			const auto channel2 = findchannelbyid(channel);

			// A UDP message might outspeed against the TCP Channel Join message
			if (!channel2 || channel2->_readonly)
			{
				// Disconnected by user request before this message was processed; drop the message
				// without processing future messages (return false), and make no error.
				if (!connected)
					return false;
				break;
			}

			const std::string_view data = reader.getremaining(Require4BytesForNumberMessages);

			if (handler_message_serverchannel)
				handler_message_serverchannel(client, channel2, blasted,
					subchannel, data, variant);

			break;
		}

		case 5: /* objectservermessage */
		case 6: /* objectchannelmessage */
		case 7: /* objectpeermessage */
		case 8: /* objectserverchannelmessage */
		{
			lacewing::error error = lacewing::error_new();
			error->add("'Object' message type received, but Bluewing Client implementation does not support it.");
			this->handler_error(client, error);
			error_delete(error);
			return true;
		}

		case 9: /* peer */
		{
			const lw_ui16 channel = reader.get<lw_ui16>();
			if (reader.failed)
				break;
			auto channel2 = findchannelbyid(channel);

			// Channel not found... only UDP peer-to-channel/peer-to-peer messages should
			// be able to outrace a TCP Channel Leave message, not a TCP Peer message,
			// so we'll error it.
			if (!channel2)
			{
				// Disconnected by user request before this message was processed; drop the message
				// without processing future messages (return false), and make no error.
				if (!connected)
					return false;

				lacewing::error error = error_new();
				error->add("Peer message received, but channel ID %hu was not found in this client's joined channel list. Discarding.", channel);
				this->handler_error(client, error);
				error_delete(error);
				return true;
			}

			const lw_ui16 peerid = reader.get <lw_ui16>();

			// LW_ESCALATION_NOTE
			// auto channelReadLock = channel2->lock.createReadLock();
			auto channelWriteLock = channel2->lock.createWriteLock();
			auto peer = channel2->findpeerbyid(peerid);

			const lw_ui8 flags = reader.get <lw_ui8>();
			const std::string_view name = reader.getremaining(0U, false, false, 255U); // name's not null terminated

			if (reader.failed)
			{
				/* no flags/name - the peer must have left the channel */

				// Peer not found - we don't know about the peer, so no point reacting to them
				// leaving
				if (!peer)
					return true;

				peer->_readonly = true;

				channelWriteLock.lw_unlock(); // Don't leave it locked while handler is run

				if (handler_peer_disconnect)
					handler_peer_disconnect(client, channel2, peer);

				channel2 = findchannelbyid(channel);

				// Handler called disconnect, so channel is no longer accessible
				if (!channel2 || !connected)
					return true;

				// LW_ESCALATION_NOTE
				// auto channelWriteLock = channelReadLock.lw_upgrade();
				channelWriteLock.lw_relock();
				const auto i = std::find_if(channel2->peers.begin(), channel2->peers.end(),
					[=](std::shared_ptr<relayclient::channel::peer> &p) { return p->_id == peerid; });
				if (i != channel2->peers.end())
					channel2->peers.erase(i);

				return true;
			}

			if (!peer)
			{
				/* new peer */

				{
					// LW_ESCALATION_NOTE
					// auto channelWriteLock2 = channelReadLock.lw_upgrade();

					// this does channel2->peers.push_back()
					peer = channel2->addnewpeer(peerid, flags, name);

					channelWriteLock.lw_unlock(); // Don't leave it locked while handler is run (when escalation happens, it will unlock by {}s
				}

				if (handler_peer_connect)
					handler_peer_connect(client, channel2, peer);

				break;
			}

			/* existing peer */

			{
				auto peerWriteLock = peer->lock.createWriteLock();
				// LW_ESCALATION_NOTE
				// channelReadLock.lw_unlock();
				channelWriteLock.lw_unlock();

				peer->_ischannelmaster = (flags & 1) != 0;
				// TODO: Check channel for current master and rewrite?

				if (!lw_sv_cmp(name, peer->_name))
				{
					/* peer is changing their name */

					peer->_prevname = peer->_name;
					peer->_name = name;
					peer->_namesimplified = lw_u8str_simplify(name);

					const std::string prevNameLocal = peer->_prevname;

					peerWriteLock.lw_unlock();

					if (handler_peer_changename)
						handler_peer_changename(client, channel2, peer, prevNameLocal);
				}
			}

			if (flags & ~0x1)
			{
				lacewing::error error = error_new();
				error->add("Malformed message received (server error?). Unrecognised peer flags in peer message,"
					" expected 0 or 1, got %i. Ignoring unrecognised flags.", flags);
				this->handler_error(client, error);
				error_delete(error);
			}

			break;
		}

		case 10: /* udpwelcome */

			if (!blasted)
				break;

			if (connected)
			{
				lwp_trace("Discarding extra UDPWelcome at message address %p, already connected.", message);
				break;
			}

			{
				// UDP connection completed before TCP, possibly from bad use of hole punch.
				lacewing::client tcpSocket = socket;
				if (!tcpSocket || !tcpSocket->connected())
				{
					lw_log_if_debug("Discarding UDPWelcome at message address %p, TCP is not ready.", message);
					break;
				}
			}

			lw_log_if_debug("UDPWelcome received for message address %p, now connected.", message);

			connected = true;
			// Server UDP pings prompt outbound replies to refresh the client's NAT mapping.
			udphellotimer->stop();

			if (handler_connect)
				handler_connect(client);

			break;

		case 11: /* ping */
		{
			auto relayCliWriteLock = client.lock.createWriteLock();
			if (blasted)
			{
				// Hole punch connections send ping messages, as they can be received before or after connection
				// Continuing here is bad as server_address() is not guaranteed to be set
				if (!connected)
				{
					always_log("Discarding early UDP ping (assuming it was a hole punch).\n");
					break;
				}

				this->message.addheader(9, 0, true, id); /* pong */
				this->message.send(udp, udplocaladdress, ifidx, udpremoteaddress);
			}
			else
			{
				this->message.addheader(9, 0); /* pong */
				this->message.send(socket);
			}

			break;
		}
		case 12: /* implementation */
		{
			static char build[128] = { 0 };

			if (!build[0])
			{
				const char * platform;
				#ifdef _WIN32
					#ifdef _UNICODE
						platform = "Windows Unicode";
					#else
						platform = "Windows ANSI";
					#endif
				#elif defined (__ANDROID__)
					platform = "Android";
				#elif defined(__APPLE__)
					// Not ifdef!
					#if MacBuild
						platform = "Macintosh";
					#else
						platform = "iOS";
					#endif
				#else
					platform = "Unix-based";
					struct utsname name;
					if (uname(&name) == 0)
						platform = name.sysname;
				#endif

				sprintf(build, "Bluewing %s b%i", platform, relayclient::buildnum);
			}

			auto relayCliWriteLock = client.lock.createWriteLock();
			this->message.addheader(10, 0);
			this->message.add(build, -1);
			this->message.send(socket);
			break;
		}

		default:
		{
			lacewing::error error = error_new();
			error->add("Malformed message received (server error?). Unrecognised message type ID %hhu, expected type IDs 0-11. Discarding message.", type, 0);
			this->handler_error(client, error);
			error_delete(error);
			return true;
		}
		};

		if (reader.failed)
		{
			lacewing::error error = error_new();
			error->add("Malformed message received (server error?). Message type %hhu recognised but expected data was not found. Discarding message.", messagetypeid);
			this->handler_error(client, error);
			error_delete(error);
		}
		return true;
	}

	relayclientinternal::relayclientinternal(relayclient &_client, pump _eventpump) :
		client(_client), tcp{ tcp_session(_eventpump), tcp_session(_eventpump) }, udp(udp_new(_eventpump)),
		udphellotimer(timer_new(_eventpump, "udphello")), reader(_eventpump),
		message(_eventpump, true), messageMF(_eventpump, true)
	{
		udp->on_data(lacewing::handlerclientudpreceive);
		udp->on_error(lacewing::handlerclientudperror);

		handler_connect = 0;
		handler_connectiondenied = 0;
		handler_disconnect = 0;
		handler_message_server = 0;
		handler_message_channel = 0;
		handler_message_peer = 0;
		handler_message_serverchannel = 0;
		handler_error = 0;
		handler_channel_join = 0;
		handler_channel_joindenied = 0;
		handler_channel_leave = 0;
		handler_channel_leavedenied = 0;
		handler_name_set = 0;
		handler_name_changed = 0;
		handler_name_denied = 0;
		handler_peer_connect = 0;
		handler_peer_disconnect = 0;
		handler_peer_changename = 0;
		handler_channellistreceived = 0;

		message.framereset();
		messageMF.framereset();

		udp->tag(this);

		reader.tag = this;
		reader.messagehandler = messagehandler;

		udphellotimer->tag(this);
		udphellotimer->on_tick(udphellotick);

		clear();
		for (size_t slot = 0; slot < std::size(tcp); ++slot)
		{
			lacewing::client socket = tcp[slot].socket;
			socket->tag(this);
			socket->on_connect(lacewing::handlerconnect);
			socket->on_disconnect(lacewing::handlerdisconnect);
			socket->on_data(lacewing::handlerreceive);
			socket->on_error(lacewing::handlererror);
			socket->nagle(false);
		}

		// Set to last; our first connect switches slot to first then queues connect op
		this->socket = tcp[std::size(tcp)-1].socket;
	}

	void relayclientinternal::connect_on_pump(lacewing::client socket, lacewing::address address)
	{
		lw_pump_thread_check((lw_pump)socket->pump());
		lacewing::writelock cliWriteLock = client.lock.createWriteLock();
		const int slot = tcp[0].socket == socket ? 0 : 1;
		if (tcp[slot].in_use || (tcp[1 - slot].in_use && !disconnect_cleanup_pending))
		{
			lacewing::error err = lacewing::error_new();
			err->add("Cannot connect: TCP session is still active or slot is in use");
			if (handler_error)
				handler_error(client, err);
			lacewing::error_delete(err);
			return;
		}

		if (netscanning)
		{
			udphellotimer->stop();
			netscanning = false;
			udphellotimer->force_tick();
		}

		if (disconnect_cleanup_pending)
		{
			clear();
			disconnect_cleanup_pending = false;
		}

		tcp[slot].in_use = true;
		socket->connect(address);
	}

	void relayclientinternal::disconnect_on_pump(lacewing::client socket)
	{
		lw_pump_thread_check((lw_pump)socket->pump());
		lacewing::writelock cliWriteLock = client.lock.createWriteLock();
		if (!socket->connecting() && !socket->connected())
		{
#if 0 //def _DEBUG
			// Idiot check: if current slot is not in use, other slot must not be in use either;
			// we only rotate current slot when connecting.
			auto sess = socket == tcp[0].socket ? tcp[1] : tcp[0];
			assert((!sess.in_use || disconnect_cleanup_pending) && !"Failed to switch session");
#endif // _DEBUG
			return;
		}

		const bool connected = this->connected;
		this->connected = false;
		disconnect_cleanup_pending = true;
		disconnect_mark_all_as_readonly();
		if (udphellotimer)
			udphellotimer->stop();

		// No new TCP write can run concurrently on the pump. Half-close first so
		// Unix still has a live descriptor, then close and drain the session.
		// A graceful close can wait for the server's polite close response.
		// TODO: Add a timeout to force close if the server does not respond, and stop it during app shutdown.
		socket->close(!connected);
		udp->unhost();
	}

	void relayclientinternal::cleanup_socket_on_pump(lacewing::client socket)
	{
		lw_pump_thread_check((lw_pump)socket->pump());
		lacewing::writelock cliWriteLock = client.lock.createWriteLock();
		const int slot = tcp[0].socket == socket ? 0 : tcp[1].socket == socket ? 1 : -1;
		if (slot < 0 || (size_t)slot >= std::size(tcp) || tcp[slot].socket != socket ||
			!tcp[slot].in_use)
			return;

		// The close callback schedules this only after the old session has drained;
		// the same Lacewing client object can now be reused for a later connection.
		tcp[slot].in_use = false;
	}

	static void * relayclient_connect_on_pump(void * postP)
	{
		relayclient_post* const post = (relayclient_post*)postP;
		post->internal->connect_on_pump(post->socket, post->address);
		lacewing::address_delete(post->address);
		delete post;
		return nullptr;
	}

	static void * relayclient_disconnect_on_pump(void * postP)
	{
		relayclient_post * const post = (relayclient_post*)postP;
		post->internal->disconnect_on_pump(post->socket);
		delete post;
		return nullptr;
	}

	static void * relayclient_cleanup_on_pump(void * postP)
	{
		relayclient_post* const post = (relayclient_post*)postP;
		post->internal->cleanup_socket_on_pump(post->socket);
		delete post;
		return nullptr;
	}

	bool relayclientinternal::messagehandler(void * tag, lw_ui8 type, const char * message, size_t size)
	{
		return ((relayclientinternal *)tag)->messagehandler(type, message, size, false);
	}

	void relayclientinternal::udphellotick(lacewing::timer timer)
	{
		((relayclientinternal *)timer->tag())->udphellotick();
	}

	void relayclientinternal::netscantimeout(lacewing::timer timer)
	{
		((relayclientinternal*)timer->tag())->netscantimeout();
	}

	void relayclientinternal::netscantimeout()
	{
		// if netscanning is false when this is called, it was aborted due to a connect
		bool runHandler;
		{
			lacewing::writelock clientWriteLock = client.lock.createWriteLock();
			udphellotimer->stop();
			udphellotimer->on_tick(udphellotick);
			udp->unhost();
			lacewing::address_delete(udpremoteaddress);
			runHandler = netscanning;
			netscanning = false;
		} // ~clientWriteLock
		if (runHandler)
			handler_networkscancomplete(client);
	}

	void relayclientinternal::udphellotick()
	{
		lw_pump_thread_check((lw_pump)tcp[0].socket->pump());
		lacewing::client tcpSocket = socket;
		if (!tcpSocket || !tcpSocket->connected())
		{
			lwp_trace("TCP is not connected, aborted connect midway?");
			return;
		}

		// During the handshake this sends UDPHello every 0.5s; afterward the same timer
		// sends an occasional UDP ping reply to refresh the client's NAT mapping.
		if (!udp->hosting())
			return;

		if (connected)
			return;

		// Shouldn't be trying to send UDPHello without a remote address,
		// even in hole punch.
		assert(udpremoteaddress);

		// UDPHello handshake timeout
		if (std::chrono::system_clock::now() > udpexpire)
		{
			udphellotimer->stop();

			lacewing::error err = lacewing::error_new();
			err->add("UDP handshake timeout");
			lacewing::handlererror(tcpSocket, err);
			lacewing::error_delete(err);
			tcpSocket->close();
			return;
		}

		message.addheader(7, 0, true, id); /* udphello */
		message.send(udp, udplocaladdress, ifidx, udpremoteaddress);

	}

	relayclient::channel::channel(relayclientinternal &_client) noexcept : client(_client)
	{
		_id = 0xffff;
		_name.clear();
		_ischannelmaster = false;
	}

	relayclient::channel::~channel() noexcept
	{
		lacewing::writelock wl = lock.createWriteLock();
		_id = 0xffff;
		_ischannelmaster = false;
	}

	std::shared_ptr<relayclient::channel::peer> relayclient::channel::findpeerbyid(lw_ui16 id)
	{
		if (!lock.checkHoldsRead(false) && !lock.checkHoldsWrite(false))
			assert(false && "Readlock/writelock not held in findpeerbyid().");

		auto i = std::find_if(peers.cbegin(), peers.cend(),
			[&](const std::shared_ptr<relayclient::channel::peer> & p) { return p->_id == id; });
		return (i == peers.cend() ? nullptr : *i);
	}

	std::shared_ptr<relayclient::channel::peer> relayclient::channel::addnewpeer(lw_ui16 peerid, lw_ui8 flags, std::string_view name)
	{
		auto p = std::make_shared<relayclient::channel::peer>(*this, peerid, flags, name);
		peers.push_back(p);
		return p;
	}

	relayclient::channel::peer::peer(relayclient::channel &_channel, lw_ui16 id, lw_ui8 flags, std::string_view name) noexcept
		: channel(_channel)
	{
		// noexcept enforced, so we can't check params
		this->_id = id;
		this->_name = name;
		this->_namesimplified = lw_u8str_simplify(name);
		this->_ischannelmaster = flags;
	}

	relayclient::channel::peer::~peer() noexcept
	{
		// Not strictly needed, but causes deadlock if someone else is using this peer
		lacewing::writelock wl = lock.createWriteLock();
		_id = 0xFFFF;
	}
	bool relayclient::channel::peer::ischannelmaster() const
	{
		lacewing::readlock rl = lock.createReadLock();
		return _ischannelmaster;
	}

	lw_ui16 relayclient::channel::peer::id() const
	{
		// We won't check for read lock, as ID cannot change, so there's no use to threadsafe-ing its access.
		return _id;
	}

	/*
	relayclient::channel::peer * relayclient::channel::peer::next() const
	{
		relayclientinternal::peer &internal = *(relayclientinternal::peer *)internaltag;
		auto end = internal.channel.peers.end();
		auto i = std::find_if(internal.channel.peers.begin(), internal.channel.peers.end(),
			[&](relayclientinternal::peer * &p) { return p->id == internal.id; });
		return (i == end || ++i == end) ? nullptr : &(*i)->public_;
	}*/

	bool relayclient::channel::ischannelmaster() const
	{
		lacewing::readlock rl = lock.createReadLock();
		return _ischannelmaster;
	}

	bool relayclient::channel::readonly() const
	{
		// Atomic, and only changed once, so no point checking
		return _readonly;
	}

	const std::vector<std::shared_ptr<lacewing::relayclient::channel::peer>> & lacewing::relayclient::channel::getpeers() const
	{
		lock.checkHoldsRead();
		return this->peers;
	}

	/*relayclient::channel * relayclient::channel::next() const
	{
		relayclientinternal::channel &internal = *(relayclientinternal::channel *)internaltag;
		auto end = internal.client.channels.end();

		auto i = std::find_if(internal.client.channels.begin(), end,
			[&](relayclientinternal::channel * &c) { return c->id == internal.id; });
		return (i == end || ++i == end) ? nullptr : &(*i)->public_;
	}

	relayclient::channel * relayclient::firstchannel() const
	{
		std::vector<relayclientinternal::channel *> &c = ((lacewing::relayclientinternal *)internaltag)->channels;
		return (c.begin() == c.end()) ? nullptr : &(*c.begin())->public_;
	}

	relayclient::channel::peer * relayclient::channel::firstpeer() const
	{
		std::vector<relayclientinternal::peer *> &p = ((lacewing::relayclientinternal::channel *)internaltag)->peers;
		return (p.begin() == p.end()) ? nullptr : &(*p.begin())->public_;
	}*/
	lw_ui16 relayclient::channellisting::peercount() const
	{
		lacewing::readlock rl = ((relayclientinternal *)this->internaltag)->client.lock.createReadLock();
		return this->_peercount;
	}
	std::string relayclient::channellisting::name() const
	{
		(void)this->tag; // Mark as used
		lacewing::readlock rl = ((relayclientinternal *)this->internaltag)->client.lock.createReadLock();
		return this->_name;
	}

	std::string relayclient::channellisting::namesimplified() const
	{
		lacewing::readlock rl = ((relayclientinternal *)this->internaltag)->client.lock.createReadLock();
		return this->_namesimplified;
	}

	size_t relayclient::channellistingcount() const
	{
		lacewing::readlock rl = lock.createReadLock();
		return ((relayclientinternal *)internaltag)->channellist.size();
	}


	const std::vector<std::shared_ptr<relayclient::channellisting>>& relayclient::getchannellisting() const
	{
		lock.checkHoldsRead();
		return ((relayclientinternal *)internaltag)->channellist;
	}

#define autohandlerfunctions(pub, intern, handlername)			  \
	void pub::on##handlername(pub::handler_##handlername handler)	\
		{	((intern *) internaltag)->handler_##handlername = handler;	  \
		}																	\


	autohandlerfunctions(relayclient, relayclientinternal, connect)
	autohandlerfunctions(relayclient, relayclientinternal, connectiondenied)
	autohandlerfunctions(relayclient, relayclientinternal, networkscanreply)
	autohandlerfunctions(relayclient, relayclientinternal, networkscancomplete)
	autohandlerfunctions(relayclient, relayclientinternal, disconnect)
	autohandlerfunctions(relayclient, relayclientinternal, message_server)
	autohandlerfunctions(relayclient, relayclientinternal, message_channel)
	autohandlerfunctions(relayclient, relayclientinternal, message_peer)
	autohandlerfunctions(relayclient, relayclientinternal, message_serverchannel)
	autohandlerfunctions(relayclient, relayclientinternal, error)
	autohandlerfunctions(relayclient, relayclientinternal, channel_join)
	autohandlerfunctions(relayclient, relayclientinternal, channel_joindenied)
	autohandlerfunctions(relayclient, relayclientinternal, channel_leave)
	autohandlerfunctions(relayclient, relayclientinternal, channel_leavedenied)
	autohandlerfunctions(relayclient, relayclientinternal, name_set)
	autohandlerfunctions(relayclient, relayclientinternal, name_changed)
	autohandlerfunctions(relayclient, relayclientinternal, name_denied)
	autohandlerfunctions(relayclient, relayclientinternal, peer_connect)
	autohandlerfunctions(relayclient, relayclientinternal, peer_disconnect)
	autohandlerfunctions(relayclient, relayclientinternal, peer_changename)
	autohandlerfunctions(relayclient, relayclientinternal, channellistreceived)
}
