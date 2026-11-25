// Copyright © Unbroken AB
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception

#include "Malterlib_Network_InterfaceAddresses.h"
#include "Malterlib_Network_AsyncSocket.h"

#include <Mib/Concurrency/LogError>

namespace NMib::NNetwork::NPrivate
{
	struct CInterfaceAddressChangesActor : public NConcurrency::CActor
	{
		CInterfaceAddressChangesActor(NConcurrency::CActorFunctorCoalesced &&_fOnChange);
		~CInterfaceAddressChangesActor();

		NConcurrency::TCFuture<void> f_Start(NConcurrency::CIoLoopBinding _Binding);

		static constexpr NConcurrency::EPriority mc_Priority = CAsyncSocketActor::mc_Priority;

	protected:
		NConcurrency::TCFuture<void> fp_Destroy() override;

	private:
		void fp_Read(bool _bClosed);

		static constexpr umint mcp_MessageBufferBytes = 2048; // Truncated messages count as address changes.
		static constexpr umint mcp_nMessagesPerRead = 64;     // The limit lets other work on the queue run during a burst.

		NConcurrency::CActorFunctorCoalesced mp_fOnChange;
		NContainer::TCVector<uint8> mp_MessageBuffer;
		CSocket mp_Socket;
		bool mp_bFailed = false;
	};

	CInterfaceAddressChangesActor::CInterfaceAddressChangesActor(NConcurrency::CActorFunctorCoalesced &&_fOnChange)
		: mp_fOnChange(fg_Move(_fOnChange))
	{
	}

	CInterfaceAddressChangesActor::~CInterfaceAddressChangesActor() = default;

	// Use the same binding for the actor's initial queue and the routing socket so a readiness report can run on the actor's thread.
	NConcurrency::TCFuture<void> CInterfaceAddressChangesActor::f_Start(NConcurrency::CIoLoopBinding _Binding)
	{
		auto CaptureScope = co_await (NConcurrency::g_CaptureExceptions % "Failed to start watching IPv4 interface addresses");

		mp_MessageBuffer.f_SetLen(mcp_MessageBufferBytes);

		{
			NConcurrency::CIoLoopCreateScope IoLoopScope(_Binding);

			mp_Socket.f_InheritDatagramHandle
				(
					NSys::NNetwork::fg_OpenInterfaceAddressChangesIPv4()
					, [WeakThis = fg_ThisActor(this).f_Weak()](ENetTCPState _StateAdded)
					{
						if (!(_StateAdded & (ENetTCPState_Read | ENetTCPState_Closed)))
							return;

						auto This = WeakThis.f_Lock();
						if (!This)
							return;

						bool bClosed = (_StateAdded & ENetTCPState_Closed) != 0;
						DMibLogWarningOrDiscardResult(This.f_Bind<&CInterfaceAddressChangesActor::fp_Read>(bClosed), "Mib/Network", "Failed to read IPv4 interface address changes");
					}
				)
			;
		}

		co_return {};
	}

	// A full batch may leave messages queued without another readiness event. Schedule the next read and carry _bClosed forward
	// until the queue is empty. A failed registration can report a close even when recvmsg sees only an empty queue.
	void CInterfaceAddressChangesActor::fp_Read(bool _bClosed)
	{
		if (mp_bFailed || !mp_Socket.f_IsValid())
			return;

		bool bChanged = false;
		bool bDrained = false;
		try
		{
			for (umint iMessage = 0; iMessage < mcp_nMessagesPerRead; ++iMessage)
			{
				CDatagramReceiveResult Received = mp_Socket.f_ReceiveDatagram(mp_MessageBuffer.f_GetArray(), mp_MessageBuffer.f_GetLen());
				if (!Received.m_bReceived)
				{
					bDrained = true;
					break;
				}

				if (Received.m_bTruncated || NSys::NNetwork::fg_IsInterfaceAddressChange(mp_MessageBuffer.f_GetArray(), Received.m_nBytes))
					bChanged = true;
			}
		}
		catch ([[maybe_unused]] NException::CException const &_Exception)
		{
			// The watch stops here, but the actor keeps the socket open until the subscription ends.
			DMibLogWithCategory(Mib/Network, Error, "Stopped watching IPv4 interface addresses: {}", _Exception);
			mp_bFailed = true;
			bChanged = true;
		}

		if (bDrained && _bClosed && !mp_bFailed)
		{
			DMibLogWithCategory(Mib/Network, Error, "Stopped watching IPv4 interface addresses: {}", mp_Socket.f_GetCloseReason());
			mp_bFailed = true;
			bChanged = true;
		}

		if (bChanged)
			mp_fOnChange.f_CallDiscard();

		if (bDrained || mp_bFailed)
			return;

		DMibLogWarningOrDiscardResult
			(
				fg_ThisActor(this).f_Bind<&CInterfaceAddressChangesActor::fp_Read>(_bClosed)
				, "Mib/Network"
				, "Failed to read the next batch of IPv4 address changes from the routing socket"
			)
		;
	}

	NConcurrency::TCFuture<void> CInterfaceAddressChangesActor::fp_Destroy()
	{
		if (mp_Socket.f_IsValid())
		{
			NConcurrency::TCPromiseFuturePair<void> Closed;
			mp_Socket.f_CloseAsync
				(
					[Promise = fg_Move(Closed.m_Promise)]() mutable
					{
						Promise.f_SetResult();
					}
				)
			;

			co_await fg_Move(Closed.m_Future);
		}

		co_await fg_Move(mp_fOnChange).f_Destroy().f_Wrap() > NConcurrency::fg_LogError("Mib/Network", "Failed to destroy the IPv4 address change callback's subscription");

		co_return {};
	}
}

namespace NMib::NNetwork
{
	// On macOS, return the host's IPv4 interface addresses, masks and available point-to-point peer addresses.
	// Enumeration throws CExceptionNet on failure or on an unsupported platform.
	NContainer::TCVector<CNetInterfaceAddressIPv4> fg_GetInterfaceAddressesIPv4()
	{
		return NSys::NNetwork::fg_GetInterfaceAddressesIPv4();
	}

	// On macOS, subscribe before listing addresses so the routing socket can receive changes during enumeration. The future resolves once
	// the socket is open and registration has been requested. On other platforms the future fails.
	// _fOnChange coalesces requests to refresh the list. Truncated messages also trigger a refresh. A read error or socket closure requests
	// one last refresh and stops the watch. Refresh periodically to recover from missing routing messages.
	// The functor keeps its actor alive. If that actor stores the subscription, release the subscription during actor teardown.
	auto fg_SubscribeInterfaceAddressChangesIPv4(NConcurrency::CActorFunctorCoalesced _fOnChange) -> NConcurrency::TCFuture<NConcurrency::CActorSubscription>
	{
		using namespace NPrivate;

		auto &Manager = NConcurrency::fg_ConcurrencyManager();
		NConcurrency::CIoLoopBinding Binding = Manager.f_PickIoLoopBinding(CInterfaceAddressChangesActor::mc_Priority);

		NConcurrency::TCActor<CInterfaceAddressChangesActor> Actor = Manager.f_ConstructActor(fg_Construct<CInterfaceAddressChangesActor>(fg_Move(_fOnChange)));
		if (Binding)
			Actor->f_SetInitialQueue(Binding.m_iQueue);

		auto StartResult = co_await Actor(&CInterfaceAddressChangesActor::f_Start, Binding).f_Wrap();
		if (!StartResult)
		{
			co_await fg_Move(Actor).f_Destroy().f_Wrap() > NConcurrency::fg_LogError("Mib/Network", "Failed to destroy the actor watching IPv4 interface addresses");
			co_return StartResult.f_GetException();
		}

		// Dropping the subscription schedules cleanup on the calling actor. To wait for the routing socket to close, await the subscription's
		// f_Destroy() while the calling actor is still alive. A suspended callback can retain its captures after teardown returns.
		co_return NConcurrency::g_ActorSubscription / [Actor = fg_Move(Actor)]() mutable -> NConcurrency::TCFuture<void>
			{
				co_await fg_Move(Actor).f_Destroy();
				co_return {};
			}
		;
	}
}
