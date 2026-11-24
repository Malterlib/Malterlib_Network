// Copyright © Unbroken AB
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception

#include <Mib/Concurrency/ConcurrencyManager>
#include <Mib/Concurrency/LogError>
#include <Mib/Concurrency/WeakActor>
#include <Mib/Network/Sockets/TCP>
#include <Mib/Cryptography/Exception>

#include "Malterlib_Network_AsyncSocket.h"

namespace NMib::NNetwork
{
	CAsyncSocketClientActor::CAsyncSocketClientActor()
		: mp_MaxMessageSize(24 * 1024 * 1024)
		, mp_FragmentationSize(32 * 1024)
		, mp_Timeout(60.0)
	{
	}

	CAsyncSocketClientActor::~CAsyncSocketClientActor()
	{
	}

	void CAsyncSocketClientActor::f_SetDefaultMaxMessageSize(umint _MaxMessageSize)
	{
		mp_MaxMessageSize = _MaxMessageSize;
	}

	// Also sets per-connection receive allocation size; choose it in proportion to expected connection count.
	void CAsyncSocketClientActor::f_SetDefaultFragmentationSize(umint _FragmentationSize)
	{
		mp_FragmentationSize = _FragmentationSize;
	}

	// Default adaptive send ceiling for new connections; zero uses eight initial frames.
	void CAsyncSocketClientActor::f_SetDefaultSendWindow(umint _nBytes)
	{
		mp_SendWindowBytes = _nBytes;
	}

	void CAsyncSocketClientActor::f_SetDefaultTimeout(fp64 _Timeout)
	{
		mp_Timeout = _Timeout;
	}

	// New and adopted connections use the bound I/O loop and initially prefer its queue. An empty binding restores per-connection selection.
	// Use f_PickIoLoopBinding on this client's concurrency manager at CAsyncSocketActor::mc_Priority so the loop outlives the sockets.
	void CAsyncSocketClientActor::f_SetDefaultIoLoopBinding(NConcurrency::CIoLoopBinding const &_Binding)
	{
		mp_IoLoopBinding = _Binding;
	}

	void CAsyncSocketClientActor::f_SetDefaultUpgradeCheckFactory(FAsyncSocketUpgradeCheckFactory const &_fCheckUpgradeFactory)
	{
		mp_fCheckUpgradeFactory = _fCheckUpgradeFactory;
	}

	NConcurrency::TCFuture<void> CAsyncSocketClientActor::fp_Destroy()
	{
		mp_PendingConnects.f_Clear();
		co_return {};
	}

	CAsyncSocketClientActor::CPendingConnection::~CPendingConnection()
	{
		*m_pDeleted = true;
	}

	auto CAsyncSocketClientActor::f_Connect
		(
			NStr::CStr _ConnectToAddress
			, NStr::CStr _BindToAddress
			, NMib::NNetwork::ENetAddressType _PreferAddress
			, uint16 _Port
			, NNetwork::FVirtualSocketFactory _fSocketFactory
		)
		-> NConcurrency::TCFuture<CAsyncSocketNewClientConnection>
	{
		if (_ConnectToAddress.f_IsEmpty())
			co_return DMibErrorInstance("Connect to address cannot be empty");

		if (!mp_AddressResolver)
			mp_AddressResolver = NConcurrency::fg_ConstructActor<NNetwork::CResolveActor>();

		auto [ConnectLookup, BindLookup] = co_await
			(
				mp_AddressResolver(&NNetwork::CResolveActor::f_Resolve, _ConnectToAddress, _PreferAddress)
				+ mp_AddressResolver(&NNetwork::CResolveActor::f_Resolve, _BindToAddress, _PreferAddress)
			)
		;

		auto [ConnectAddresses, BindAddresses] = co_await (fg_Move(ConnectLookup.m_Result) + fg_Move(BindLookup.m_Result));

		auto ConnectToAddress = fg_Move(ConnectAddresses[0]);
		auto BindToAddress = fg_Move(BindAddresses[0]);

		if (_Port)
		{
			// A virtio port is part of the address and can exceed the range of the TCP port argument.
			if (ConnectToAddress.f_GetType() == NNetwork::ENetAddressType_VSock)
				co_return DMibErrorInstance(NStr::fg_Format("Pass zero for the port argument to use the port in virtio socket address '{}'", _ConnectToAddress));

			ConnectToAddress.f_SetPort(_Port);
		}

		co_return co_await f_ConnectAddress(fg_Move(ConnectToAddress), fg_Move(BindToAddress), fg_Move(_fSocketFactory), fg_Move(_ConnectToAddress));
	}

	// Pass an owned handle to a connected stream socket. Adoption applies the client defaults and uses CSocket_TCP if _fSocketFactory is empty.
	// The factory receives an empty hostname. A TLS factory must supply any name needed for SNI or hostname verification.
	// On POSIX, set close-on-exec when creating the descriptor to avoid racing a process launch. Adoption enables nonblocking I/O on all duplicates.
	// _Socket closes the handle on failure before f_Detach. A custom f_InheritHandle must take ownership even on failure.
	// On Windows, the default transport leaves the handle open if clearing event selection or enabling nonblocking I/O fails.
	auto CAsyncSocketClientActor::f_AdoptConnection(NNetwork::CInheritedSocketHandle _Socket, NNetwork::FVirtualSocketFactory _fSocketFactory)
		-> NConcurrency::TCFuture<CAsyncSocketNewClientConnection>
	{
		if (!_fSocketFactory)
			_fSocketFactory = NNetwork::CSocket_TCP::fs_GetFactory();

		NConcurrency::CIoLoopBinding IoBinding = mp_IoLoopBinding ? mp_IoLoopBinding : f_ConcurrencyManager().f_PickIoLoopBinding(CAsyncSocketActor::mc_Priority);

		FAsyncSocketUpgradeCheck fCheckUpgrade;
		if (mp_fCheckUpgradeFactory)
		{
			auto CaptureScope = co_await (NConcurrency::g_CaptureExceptions % "Failed to create the upgrade check for the adopted connection");

			fCheckUpgrade = mp_fCheckUpgradeFactory();
		}

		NConcurrency::TCActor<CAsyncSocketActor> ConnectionActor = f_ConcurrencyManager().f_ConstructActor
			(
				fg_Construct<CAsyncSocketActor>(true, mp_MaxMessageSize, mp_FragmentationSize, mp_SendWindowBytes, mp_Timeout, fg_Move(fCheckUpgrade))
			)
		;

		if (IoBinding.m_pLoop)
			ConnectionActor->f_SetInitialQueue(IoBinding.m_iQueue);

		NStorage::TCUniquePointer<NNetwork::ICSocket> pSocket;
		{
			// The factory and callbacks invoked by f_InheritHandle must report failures as network or cryptography exceptions.
			// Any other exception that escapes this coroutine terminates the process.
			auto CaptureScope = co_await NConcurrency::g_CaptureExceptions.f_Specific<NCryptography::CExceptionCryptography, NNetwork::CExceptionNet>();

			NException::CDisableExceptionTraceScope DisableExceptionTrace;
			NConcurrency::CIoLoopCreateScope IoLoopScope(IoBinding);

			pSocket = _fSocketFactory("");

			// f_InheritHandle can report state before fp_SetSocket runs. The actor saves those reports until it owns the socket.
			pSocket->f_InheritHandle
				(
					_Socket.f_Detach()
					, [WeakConnectionActor = ConnectionActor.f_Weak()](NNetwork::ENetTCPState _StateAdded)
					{
						auto ConnectionActor = WeakConnectionActor.f_Lock();
						if (!ConnectionActor)
							return;

						DMibLogWarningOrDiscardResult
							(
								ConnectionActor.f_Bind<&CAsyncSocketActor::fp_StateAdded>(_StateAdded)
								, "Mib/Network"
								, "Reporting the socket state to the connection actor failed"
							)
						;
					}
				)
			;
		}

		co_await ConnectionActor(&CAsyncSocketActor::fp_SetSocket, fg_Move(pSocket));

		// For TLS, f_InheritHandle starts the handshake on the client actor. The connection actor continues it after handoff if needed.
		// With the connection timeout disabled, adoption can wait indefinitely for the peer.
		auto ConnectionResult = co_await ConnectionActor(&CAsyncSocketActor::fp_FinishConnection);
		if (ConnectionResult.m_Result == CAsyncSocketActor::EFinishConnectionResult_Error)
			co_return DMibErrorInstance(ConnectionResult.m_ConnectionInfo.m_Error);

		co_return CAsyncSocketNewClientConnection(fg_Move(ConnectionActor), fg_Move(ConnectionResult.m_ConnectionInfo.m_pSocketInfo), ConnectionResult.m_ConnectionInfo.m_PeerAddress);
	}

	auto CAsyncSocketClientActor::f_ConnectAddress
		(
			NNetwork::CNetAddress _ConnectToAddress
			, NNetwork::CNetAddress _BindAddress
			, NNetwork::FVirtualSocketFactory _fSocketFactory
			, NStr::CStr _Hostname
		)
		-> NConcurrency::TCFuture<CAsyncSocketNewClientConnection>
	{
		if (!_fSocketFactory)
			_fSocketFactory = NNetwork::CSocket_TCP::fs_GetFactory();

		if (_ConnectToAddress.f_IsEmpty())
			co_return DMibErrorInstance("Connect to address cannot be empty");

		// Use this actor's manager so loop ownership and shutdown share its lifetime.
		NConcurrency::CIoLoopBinding IoBinding = mp_IoLoopBinding ? mp_IoLoopBinding : f_ConcurrencyManager().f_PickIoLoopBinding(CAsyncSocketActor::mc_Priority);

		CPendingConnection *pPending;
		{
			CPendingConnection &Pending = mp_PendingConnects.f_Insert();
			pPending = &Pending;
			Pending.m_IoBinding = IoBinding;
			Pending.m_pSocket = _fSocketFactory(_Hostname);
		}

		auto CleanupPending = NConcurrency::g_OnScopeExitActor / [this, pPendingDeleted = pPending->m_pDeleted, pPending]
			{
				if (pPendingDeleted->f_Load())
					return;
				mp_PendingConnects.f_Remove(*pPending);
			}
		;

		NConcurrency::TCPromiseFuturePair<CAsyncSocketNewClientConnection> Promise;

		auto CaptureScope = co_await NConcurrency::g_CaptureExceptions.f_Specific<NCryptography::CExceptionCryptography, NNetwork::CExceptionNet>();

		NException::CDisableExceptionTraceScope DisableExceptionTrace;
		auto pReplied = NStorage::TCSharedPointer<NAtomic::TCAtomic<bool>>(fg_Construct(false));
		{
			NConcurrency::CIoLoopCreateScope IoLoopScope(IoBinding);

			pPending->m_pSocket->f_AsyncConnect
				(
					_ConnectToAddress
					,
					[
						pReplied
						, pPending
						, pPendingDeleted = pPending->m_pDeleted
						, WeakThis = fg_ThisActor(this).f_Weak()
						, Promise = fg_Move(Promise.m_Promise)
						, this
						, CleanupPending = fg_Move(CleanupPending)
					]
					(::NMib::NNetwork::ENetTCPState _StateAdded) mutable
					{
						if (_StateAdded & (NNetwork::ENetTCPState_Closed | NNetwork::ENetTCPState_RemoteClosed))
						{
							if (!pReplied->f_Exchange(true))
							{
								auto CleanupPromise = g_OnScopeExitShared / [Promise]
									{
										if (!Promise.f_IsSet())
											Promise.f_SetException(DMibErrorInstance("Client connection actor was deleted"));
									}
								;

								auto This = WeakThis.f_Lock();
								if (This)
								{
									NConcurrency::g_Dispatch(This) / [pPendingDeleted, pPending, Promise, CleanupPromise, CleanupPending]
										{
											NStr::CStr Error;
											if (!pPendingDeleted->f_Load())
												Error = pPending->m_pSocket->f_GetCloseReason();
											else
												Error = "Client connection actor was deleted";

											Promise.f_SetException(DMibErrorInstance(Error));
										}
										> NConcurrency::g_DiscardResult
									;
								}
							}

							CleanupPending.f_Clear();
						}
						else if (_StateAdded & NNetwork::ENetTCPState_Connected)
						{
							if (pReplied->f_Exchange(true))
								return (void)CleanupPending.f_Clear();

							auto CleanupPromise = g_OnScopeExitShared / [Promise]
								{
									if (!Promise.f_IsSet())
										Promise.f_SetException(DMibErrorInstance("Client connection actor was deleted"));
								}
							;

							auto This = WeakThis.f_Lock();
							if (!This || pPendingDeleted->f_Load())
								return (void)CleanupPromise.f_Clear();

							NConcurrency::g_Dispatch(This) / [this, pPendingDeleted, pPending, Promise, CleanupPromise, CleanupPending = fg_Move(CleanupPending)]() mutable
								{
									if (pPendingDeleted->f_Load())
										return (void)CleanupPromise.f_Clear();

									NStorage::TCUniquePointer<NNetwork::ICSocket> pNewSocket = fg_Move(pPending->m_pSocket);
									CleanupPending.f_Clear();

									FAsyncSocketUpgradeCheck fCheckUpgrade;
									if (mp_fCheckUpgradeFactory)
										fCheckUpgrade = mp_fCheckUpgradeFactory();

									// The connection actor must share its loop's manager or manager shutdown can free a loop still referenced by the socket.
									NConcurrency::TCActor<CAsyncSocketActor> ConnectionActor = f_ConcurrencyManager().f_ConstructActor
										(
											fg_Construct<CAsyncSocketActor>(true, mp_MaxMessageSize, mp_FragmentationSize, mp_SendWindowBytes, mp_Timeout, fg_Move(fCheckUpgrade))
										)
									;

									// Seed first-job placement on the bound loop queue without pinning later scheduling.
									if (pPending->m_IoBinding.m_pLoop)
										ConnectionActor->f_SetInitialQueue(pPending->m_IoBinding.m_iQueue);

									// Use the connection actor's manager to avoid starting another manager and crossing pools on every completion.
									auto fFinishConnection = [&ConnectionActor, &pNewSocket, Promise, CleanupPromise, pManager = &f_ConcurrencyManager()]() mutable
										{
											DMibLogWarningOrDiscardResult
												(
													ConnectionActor.f_Bind<&CAsyncSocketActor::fp_SetSocket>(fg_Move(pNewSocket))
													, "Mib/Network"
													, "Handing the connected socket to the connection actor failed"
												)
											;

											(
												NConcurrency::g_Dispatch(pManager->f_GetConcurrentActor()) / [ConnectionActor, CleanupPromise]
												() mutable -> NConcurrency::TCFuture<CAsyncSocketNewClientConnection>
												{
													auto ConnectionResult = co_await ConnectionActor(&CAsyncSocketActor::fp_FinishConnection);

													if (ConnectionResult.m_Result == CAsyncSocketActor::EFinishConnectionResult_Error)
														co_return DMibErrorInstance(ConnectionResult.m_ConnectionInfo.m_Error);

													co_return CAsyncSocketNewClientConnection
														(
															fg_Move(ConnectionActor)
															, fg_Move(ConnectionResult.m_ConnectionInfo.m_pSocketInfo)
															, ConnectionResult.m_ConnectionInfo.m_PeerAddress
														)
													;
												}
											)
											.f_OnResultSet
											(
												[Promise, CleanupPromise](NConcurrency::TCAsyncResult<CAsyncSocketNewClientConnection> &&_Result)
												{
													Promise.f_SetResult(fg_Move(_Result));
												}
											);
										}
									;

									// Lambda will be destroyed when this is called, this is why we capture everything in fFinishConnection
									pNewSocket->f_SetOnStateChange
										(
											[WeakConnectionActor = ConnectionActor.f_Weak()](NNetwork::ENetTCPState _StateAdded)
											{
												auto ConnectionActor = WeakConnectionActor.f_Lock();
												if (!ConnectionActor)
													return;
												DMibLogWarningOrDiscardResult
													(
														ConnectionActor.f_Bind<&CAsyncSocketActor::fp_StateAdded>(_StateAdded)
														, "Mib/Network"
														, "Reporting the socket state to the connection actor failed"
													)
												;
											}
										)
									;

									fFinishConnection();
								}
								> NConcurrency::g_DiscardResult
							;
						}
					}
					, _BindAddress
				)
			;
		}
		pReplied.f_Clear();

		co_return co_await fg_Move(Promise.m_Future);
	}
}
