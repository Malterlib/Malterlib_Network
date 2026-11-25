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
- **fg_GetInterfaceAddressesIPv4** - The IPv4 addresses, masks and point-to-point peers of the host interfaces (macOS)
- **fg_SubscribeInterfaceAddressChangesIPv4** - Calls an actor functor when interface addresses are added or removed (macOS)

#### Address Types
- **CNetAddress** - Universal network address container
- **CNetAddressIPv4** - IPv4 address representation
- **CNetAddressIPv6** - IPv6 address representation
- **CNetAddressTCPv4** - TCP over IPv4 address with port
- **CNetAddressTCPv6** - TCP over IPv6 address with port
- **CNetAddressVSock** - Virtio socket (AF_VSOCK) address: the context ID of a machine and a port, both `uint32`. Its string
  form is `VSOCK:<Context ID>:<Port>` in decimal, such as `VSOCK:2:1024` for port 1024 of the host of a VM, and it
  resolves without DNS. Stream sockets connect, listen and accept with it on macOS (`sockaddr_vm` of `<sys/vsock.h>`) and
  Linux (`<linux/vm_sockets.h>`). Windows has no AF_VSOCK, so there the address parses, formats and compares, but its
  sockets refuse it. `CNetAddress::f_GetPort` and `f_SetPort` only handle TCP ports; read and set the port of a virtio
  socket address through `CNetAddressVSock`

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

`CSocket::f_InheritDatagramHandle` takes over a datagram socket descriptor, such as one end of an `AF_UNIX`
`SOCK_DGRAM` socket pair or a routing socket, makes it non-blocking and registers it on the io loop of the thread or
the current `CIoLoopCreateScope`. It first closes a socket the wrapper already holds; if that close throws, the caller
keeps the descriptor, and otherwise it owns the descriptor also when it throws. Its state callback reports
`ENetTCPState_Read` when a datagram is waiting, edge triggered like the other sockets: readiness is reported again only
after a receive finds no datagram, so a reader that stops with datagrams left continues on its own. An asynchronous
socket error, such as the one a connected UDP socket gets when a datagram reaches a closed port, can end readiness
for good, so adopt only sockets that don't get them, like the ones above.

- `f_SendDatagram(pData, nBytes)` sends to the connected peer and returns false when the socket can't take the
  datagram now, which the caller treats as a dropped datagram. Only `EAGAIN` requests write readiness: macOS reports a
  full receive buffer of a unix datagram peer as `ENOBUFS` while the socket stays writable.
- `f_ReceiveDatagram(pData, nBytes)` returns a `CDatagramReceiveResult`: `m_bReceived` is false when nothing was
  waiting, so an empty datagram is told apart from none, and `m_bTruncated` reports a datagram longer than the buffer,
  whose rest is discarded. On a macOS socket with `SO_DONTTRUNC` set, as an adopted one can have, the rest stays queued
  for the next receive and `m_bTruncated` stays false. The buffer must not be empty, since macOS can report a receive
  into one as received when nothing was waiting.
- Other errors throw `CExceptionNet`. Windows doesn't support these yet and throws.

### Interface Addresses

`<Mib/Network/InterfaceAddresses>`, macOS only for now; other platforms throw or fail with an error saying so.

- `fg_GetInterfaceAddressesIPv4()` lists the IPv4 addresses of the host interfaces as `CNetInterfaceAddressIPv4`:
  interface name, address, mask (255.255.255.255 when the interface has none) and the peer of a point-to-point
  interface. It throws `CExceptionNet` when the interfaces can't be listed.
- `fg_SubscribeInterfaceAddressChangesIPv4(CActorFunctorCoalesced)` resolves with a `CActorSubscription` once its
  routing socket is open, so a subscriber that lists the addresses after subscribing misses no message the socket
  gets. It reads the socket on an io loop and its own actor, and calls the functor once per burst of `RTM_NEWADDR` and
  `RTM_DELADDR` messages; a truncated message counts as a change. A read error or a closed socket, as when the
  readiness registration fails after the subscription resolved, stops the watch after a last call. The coalesced
  functor merges the calls made while one is queued.
  The kernel can omit the message for a change that leaves an existing subnet route in place, and a full routing
  socket drops messages without telling the reader, so a subscriber that must not miss a change also lists the
  addresses periodically. Destroying the subscription closes the socket and releases the functor.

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
`mc_EquivalentSymmetric256bit`. The minimum also selects the initial TLS 1.3 key
share. Group and signature preferences follow the local certificate's strength,
or the minimum when no certificate is configured (256-bit preference in compatible mode).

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
- Unix domain sockets use the "UNIX:" prefix in addresses, and virtio sockets the "VSOCK:" prefix
- IPv6 addresses must be enclosed in brackets when specifying ports
