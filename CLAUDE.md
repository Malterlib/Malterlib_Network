# CLAUDE.md - Network Module

This file provides guidance to Claude Code (claude.ai/code) when working with the Network module of Malterlib.

## Module Overview

The Network module provides cross-platform networking functionality including TCP/IP sockets, SSL/TLS support, asynchronous socket operations using the actor model, and address resolution. It is built on top of the Core, Concurrency, and Cryptography modules.

## Architecture

### Core Components

#### Socket Interfaces
- **ICSocket** - Base interface for all socket implementations
- **CSocket_TCP** - TCP socket implementation
- **CSocket_SSL** - SSL/TLS socket implementation with certificate validation

#### Async Socket System
- **CAsyncSocketActor** - Actor-based asynchronous socket handling
- **CAsyncSocketClientActor** - Client-side async socket actor
- **CAsyncSocketServerActor** - Server-side async socket actor with accept loop
- **CResolveActor** - Asynchronous DNS resolution actor

#### Host Interfaces
- **fg_GetInterfaceAddressesIPv4** lists IPv4 interface addresses, masks and available point-to-point peers on macOS.
- **fg_SubscribeInterfaceAddressChangesIPv4** requests a refresh when the macOS routing socket reports address changes.

#### Address Types
- **CNetAddress** - Universal network address container
- **CNetAddressIPv4** - IPv4 address representation
- **CNetAddressIPv6** - IPv6 address representation
- **CNetAddressTCPv4** - TCP over IPv4 address with port
- **CNetAddressTCPv6** - TCP over IPv6 address with port
- **CNetAddressVSock** identifies a virtio socket (`AF_VSOCK`) by a 32-bit context ID and a 32-bit port. Write both
  numbers in decimal as `VSOCK:<Context ID>:<Port>`. For example, `VSOCK:2:1024` addresses port 1024 on the VM host.
  The resolver parses the address without DNS. On macOS and Linux, stream sockets can connect, listen and accept
  connections where a virtio transport is available. Windows supports parsing, formatting and comparison but rejects
  attempts to connect or listen.
  Use `CNetAddressVSock::m_Port` to read or set the port. For virtio addresses, `CNetAddress::f_GetPort` returns zero
  and `f_SetPort` returns false. Pass zero for the separate port argument to `CAsyncSocketClientActor::f_Connect`.

### Key Enums

```cpp
enum ENetTCPState : uint32
{
	ENetTCPState_None = 0
	, ENetTCPState_Send = DMibBit(0)        // Ready to send
	, ENetTCPState_Receive = DMibBit(1)     // Data available to receive
	, ENetTCPState_Connect = DMibBit(2)     // Connection established
	, ENetTCPState_Disconnect = DMibBit(3)  // Connection closed
	, ENetTCPState_Shutdown = DMibBit(4)    // Socket shutdown
	, ENetTCPState_Error = DMibBit(5)       // Socket error occurred
};

enum EAsyncSocketStatus : uint16
{
	EAsyncSocketStatus_None = 0
	, EAsyncSocketStatus_NormalClosure      // Graceful disconnect
	, EAsyncSocketStatus_AbnormalClosure    // Unexpected disconnect
	, EAsyncSocketStatus_Timeout            // Operation timed out
	, EAsyncSocketStatus_Rejected           // Connection rejected
	, EAsyncSocketStatus_AlreadyClosed      // Socket already closed
};

enum ENetFlag
{
	ENetFlag_None = 0
	, ENetFlag_ReuseAddress = DMibBit(0)    // Allow address reuse
	, ENetFlag_ReusePort = DMibBit(1)       // Allow port reuse
	, ENetFlag_NonBlocking = DMibBit(2)     // Non-blocking mode
};
```

## Usage Patterns

### Name Resolution

`CResolveActor::f_Resolve` and `f_ResolveHost` return cancellable lookups. Keep the
lookup's `m_Cancel` subscription alive while awaiting its `m_Result`, a vector of
`CNetAddress` values. Releasing `m_Cancel` asks the resolver actor to cancel the
lookup. A query already sent through c-ares may finish internally.

Destroying or replacing a lookup marks any result it still holds as discarded.
This prevents the future from reporting an exception as unobserved. A handler
already registered with `m_Result.f_OnResultSet` still receives the result,
including any cancellation error.

If you move `m_Result` out of the lookup, the future receives `Lookup cancelled`
only if the actor processes the cancellation before the lookup completes. If the
lookup completes first, the future keeps its result.

`f_Resolve` and `f_ResolveHost` use an actor-owned c-ares channel with socket readiness and timers
provided by the I/O loop. It does not enable c-ares' event thread. Channel setup
and hosts-file cache preparation run on a sequenced blocking actor. The optional
constructor name-server address overrides the system DNS servers for that actor.

`f_Resolve` shares `fg_PrepareResolveAddress` with the synchronous platform
resolver. Preparation handles endpoint syntax, local addresses, numeric addresses
(including IPv6 scopes), and service names without DNS, on a sequenced blocking
actor. Hostnames then use c-ares, trying IPv4 before IPv6 when no family is
specified. Ordering within a family follows c-ares. Empty input produces one
empty address. Scoped IPv6 host strings passed directly to `f_ResolveHost`,
custom blocking providers, and platforms without an I/O loop use the sequenced
blocking backend.

`CResolveActor::fs_GetShared(_Manager)` returns the process-wide resolver with the
default configuration, created on first use and destroyed by the concurrency
manager during shutdown. Use it instead of constructing a resolver per client;
hold the returned actor by value and release the reference rather than destroying
the actor. Construct a resolver directly when a custom host resolver, name server,
or concurrency limit is needed.

Resolver destruction cancels outstanding results, destroys the c-ares channel,
and awaits socket deregistration acknowledgements before releasing its state.

### Connected Datagram Sockets

On macOS and Linux, `CSocket::f_InheritDatagramHandle` adopts a connected or bound datagram socket, such as one end of
an `AF_UNIX` `SOCK_DGRAM` pair. The interface watcher also uses this function for its routing socket.
`SOCK_SEQPACKET` is unsupported because a receive can report a peer shutdown as an empty datagram. A pending
socket error can stop readiness notifications, so avoid sockets that can receive asynchronous errors, such as
a connected UDP socket whose peer may refuse a datagram.

Set close-on-exec when creating the descriptor. If closing the socket already in the wrapper throws, the caller keeps
the incoming descriptor. Otherwise the wrapper takes ownership even if setup fails. Adoption enables nonblocking I/O
and registers the socket on the thread's current I/O loop or the shared loop if the thread has none. Use
`CIoLoopCreateScope` to select a loop.

Treat `ENetTCPState_Read` as a prompt to read. The initial notification can arrive with an empty queue. While the
receive side is open, keep reading until `m_bReceived` is false. The receive then requests another notification.
If you stop earlier, schedule the next read yourself because queued datagrams may cause no further notification.

- `f_SendDatagram(pData, nBytes)` sends to the connected peer. A return value of `false` means the datagram was not
  sent. Only `EAGAIN` requests write readiness. On macOS, a full Unix datagram receive buffer can cause `ENOBUFS`
  while the sender stays writable, so a retry cannot depend on a write notification.
- `f_ReceiveDatagram(pData, nBytes)` reads at most one datagram and omits the sender address. Pass a nonempty buffer.
  `CDatagramReceiveResult::m_bReceived` is true even for an empty datagram. On macOS, after receive shutdown, an
  empty queue can also return zero bytes with `m_bReceived` set. End the drain loop when shutting down the receive
  side. `m_nBytes` counts the bytes copied. By default, excess bytes are discarded and `m_bTruncated` is set. With
  `SO_DONTTRUNC` on macOS, excess bytes stay queued for the next read and `m_bTruncated` stays false.

Other send and receive errors throw `CExceptionNet`. Windows rejects these operations. On Windows, adoption attempts
to close the incoming handle before reporting that the operation is unsupported.

### Interface Addresses

Include `<Mib/Network/InterfaceAddresses>` to list or watch IPv4 addresses on macOS. On other platforms, enumeration
throws `CExceptionNet` and the subscription future fails.

1. Await `fg_SubscribeInterfaceAddressChangesIPv4(CActorFunctorCoalesced)` before taking the first snapshot. The
   future returns a `CActorSubscription` once the routing socket is open and the watch has requested I/O registration.
   The socket can then receive changes during enumeration.
2. Call `fg_GetInterfaceAddressesIPv4()` initially and again when the callback runs. Each `CNetInterfaceAddressIPv4`
   contains the interface name, address and mask. A missing mask defaults to `255.255.255.255`. Read `m_PeerAddress`
   only when `m_bPointToPoint` is true. Enumeration throws `CExceptionNet` on failure.
3. Refresh periodically if missed changes matter. The kernel can omit a notification when the subnet route stays
   in place, and a full routing socket can drop messages.

The watch requests a refresh for `RTM_NEWADDR`, `RTM_DELADDR` and truncated messages. Several requests can share one
queued callback. A read error or socket closure requests a final refresh and stops the watch.

Dropping the subscription schedules asynchronous cleanup. Await the subscription's `f_Destroy()` while the actor
that subscribed is still alive to wait for the socket to close and the watch to release its reference to the
callback. A suspended callback can still hold its captures after teardown returns.

### Basic TCP Socket Connection

```cpp
// Create a TCP socket
auto pSocket = CSocket_TCP::fs_GetFactory()("");

// Connect to server
CNetAddress ServerAddress = CSocket::fs_ResolveAddress("192.168.1.100:8080");
pSocket->f_Connect
	(
		ServerAddress
		, [](ENetTCPState _StateAdded)
		{
			if (_StateAdded & ENetTCPState_Connect)
				DMibLog(Info, "Connected!");
			if (_StateAdded & ENetTCPState_Disconnect)
				DMibLog(Info, "Disconnected!");
		}
	)
;

// Send data
char const *pMessage = "Hello Server";
umint nBytesTransferred = pSocket->f_Send(pMessage, fg_StrLen(pMessage));
if (nBytesTransferred > 0)
	DMibLog(Info, "Sent {} bytes", nBytesTransferred);

// Receive data
char Buffer[1024];
umint nBytesTransferred = pSocket->f_Receive(Buffer, sizeof(Buffer));
if (nBytesTransferred > 0)
	DMibLog(Info, "Received: {}", NStr::CStr(Buffer, nBytesTransferred));

// Close connection
pSocket->f_Close();
```

### TLS versions and cryptographic strength

`CSSLSettings::m_Protocol` supports TLS 1.3 with TLS 1.2 fallback (`EProtocol_TLS`),
or a fixed version (`EProtocol_TLS_1_2` / `EProtocol_TLS_1_3`).

`m_MinimumCryptoStrength` defaults to `NCryptography::ECryptoStrength::mc_Compatible`, preferring
stronger algorithms while allowing weaker supported choices. Opt into a minimum
with `mc_EquivalentSymmetric128bit`, `mc_EquivalentSymmetric192bit`, or
`mc_EquivalentSymmetric256bit`; it applies to encryption, key exchange, and
certificate-chain keys and signatures. The distribution manager defaults to
`mc_EquivalentSymmetric256bit`. The local certificate's strength determines the order of
key exchange groups and signature algorithms. Without a certificate, the preference follows
the minimum, or 256 bits in compatible mode.

In TLS 1.3, the post-quantum groups come before the elliptic curves, and the preferred
strength orders each of the two kinds. They are ML-KEM-1024 (256-bit) and X25519 with
ML-KEM-768 (192-bit). Web browsers use the latter. Without a post-quantum group that both
peers allow, they use an elliptic curve that both allow. Without one, the handshake fails.

The initial ClientHello of a client that offers TLS 1.3 has a key share for one group of
each kind, selected by the minimum. A TLS 1.3 server that selects another group needs a retry.

### SSL/TLS Socket Connection

```cpp
// Create SSL context with certificate
CSSLSettings SSLSettings;
SSLSettings.m_PublicCertificateData = f_LoadCertificate();
SSLSettings.m_PrivateKeyData = f_LoadPrivateKey();
SSLSettings.m_LocalCertificateStore = f_LoadTrustedCertificates();

NStorage::TCSharedPointer<CSSLContext> pContext = fg_Construct(CSSLContext::EType_Client, SSLSettings);

// Create SSL socket factory
FVirtualSocketFactory fSSLFactory = CSocket_SSL::fs_GetFactory
	(
		pContext
		, [](EAuthenticationResult _Result, CSSLConnectionResult const &_ConnectionResult) -> bool
		{
			// Handle authentication result
			if (_Result == EAuthenticationResult_Success)
			{
				DMibLog(Info, "SSL authentication successful");
				return true;
			}
			DMibLog(Error, "SSL authentication failed: {}", _ConnectionResult.f_GetErrorMessage());
			return false;
		}
	)
;

// Create and connect SSL socket
auto pSSLSocket = fSSLFactory("example.com");
CNetAddress ServerAddress = CSocket::fs_ResolveAddress("example.com:443");
pSSLSocket->f_Connect
	(
		ServerAddress
		, [](ENetTCPState _StateAdded)
		{
			if (_StateAdded & ENetTCPState_Connect)
				fg_Log("SSL connection established");
		}
	)
;
```

### Async Socket Client

```cpp
// Create async client actor
TCActor<CAsyncSocketClientActor> ClientActor = fg_Construct();

// Connect to server
auto NewConnection = co_await ClientActor(&CAsyncSocketClientActor::f_Connect, "localhost:8080", "", NNetwork::ENetAddressType_TCPv4, 8080, nullptr);

// Define callbacks
CAsyncSocketCallbacks Callbacks;
Callbacks.m_fOnReceiveData = g_ActorFunctor / [](TCSharedPointer<CIOByteVector> _pMessage) -> TCFuture<void>
	{
		NStr::CStr Message(reinterpret_cast<char const *>(_pMessage->f_GetData()), _pMessage->f_GetSize());
		DMibLog(Info, "Received: {}", Message);
		co_return {};
	}
;

Callbacks.m_fOnClose = g_ActorFunctor / [](EAsyncSocketStatus _Status, NStr::CStr _Message, EAsyncSocketCloseOrigin _Origin) -> TCFuture<void>
	{
		DMibLog(Info, "Connection closed: {} (Status: {})", _Message, _Status);
		co_return {};
	}
;

auto Connection = co_await NewConnection.f_Accept(fg_Move(Callbacks));
```
## Platform-Specific Considerations

### Windows
- Uses Winsock2 API internally
- Requires proper WSAStartup/WSACleanup (handled automatically)
- IOCP used for async operations

### macOS/Linux
- Uses BSD sockets
- epoll (Linux) or kqueue (macOS) for async operations
- Unix domain sockets fully supported

### Cross-Platform
- All high-level APIs abstract platform differences
- Use CNetAddress for portable address handling
- Async actors work identically across platforms

## Testing

### Running Network Tests

```bash
# Build and run all network tests
MalterlibBuildShowProgress=false ./mib build Tests
/opt/Deploy/Tests/RunAllTests --paths '["Malterlib/Network/*"]'

# Run specific test
/opt/Deploy/Tests/RunAllTests --paths '["Malterlib/Network/AsyncSocket"]'
```

### Test Coverage Areas
- Basic TCP connectivity
- SSL/TLS connections with certificate validation
- Async socket client/server operations
- Address resolution (IPv4, IPv6, Unix)
- Error handling and timeout scenarios
- Large message fragmentation and reassembly
- Concurrent connection handling

## Dependencies

### Required Modules
- **Core** - Base types and memory management
- **Concurrency** - Actor system and futures
- **Cryptography** - SSL/TLS support

### External Libraries
- BoringSSL (for SSL/TLS)
- Platform networking libraries (Winsock2, BSD sockets)

## Security Considerations

### SSL/TLS Best Practices
- Always validate certificates in production
- Use strong cipher suites (configured in CSSLContext)
- Implement proper hostname verification
- Handle certificate expiration gracefully

### Input Validation
- Validate all received data before processing
- Implement message size limits
- Use secure allocators for sensitive data
- Clear sensitive data from memory after use

### Network Timeouts
- Always set appropriate timeouts for operations
- Implement exponential backoff for retries
- Handle partial reads/writes correctly
- Clean up resources on timeout

## Performance Tips

### Buffer Management
- Reuse buffers when possible to reduce allocations
- Use CIOByteVector for efficient buffer management
- Consider using memory pools for high-frequency allocations

### Async vs Sync
- Use async sockets for scalable server applications
- Sync sockets are simpler for client applications
- Actor model provides natural concurrency boundaries

## Debugging

### Common Issues

1. **Connection Refused**
   - Check if server is listening on correct address/port
   - Verify firewall settings
   - Ensure address format is correct

2. **SSL Handshake Failures**
   - Verify certificate validity
   - Check certificate chain completeness
   - Ensure cipher suite compatibility

3. **Async Actor Deadlocks**
   - Avoid blocking operations in actor callbacks
   - Use futures properly for synchronization
   - Check for circular dependencies

4. **Memory Leaks**
   - Ensure proper cleanup in error paths
   - Use RAII and smart pointers
   - Clear callbacks when destroying actors

## Important Notes

- Network operations are non-blocking always
- All callbacks are executed on the actor's thread
- Socket state changes are edge-triggered, not level-triggered
- Always check return values and handle partial operations
- The module uses Malterlib's custom memory allocators
- SSL contexts can be shared between multiple sockets
- Use the `UNIX:` prefix for Unix domain socket addresses and `VSOCK:` for virtio socket addresses.
- IPv6 addresses must be enclosed in brackets when specifying ports
