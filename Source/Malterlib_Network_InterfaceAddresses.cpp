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

	// Before calling f_Start with a nonempty _Binding, use its queue as the actor's initial scheduling preference. The routing socket registers
	// on the same I/O loop so readiness can reach the actor without waking another thread. An empty binding leaves queue and loop selection
	// to their defaults.
	NConcurrency::TCFuture<void> CInterfaceAddressChangesActor::f_Start(NConcurrency::CIoLoopBinding _Binding)
	{
		auto CaptureScope = co_await (NConcurrency::g_CaptureExceptions % "Failed to watch the interface addresses");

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
						DMibLogWarningOrDiscardResult(This.f_Bind<&CInterfaceAddressChangesActor::fp_Read>(bClosed), "Mib/Network", "Failed to read the changes of the interface addresses");
					}
				)
			;
		}

		co_return {};
	}

	// The coalesced functor merges notifications while a subscriber call is queued. A batch that stops before the socket is drained must
	// schedule another read because queued datagrams may produce no further readiness edge. _bClosed reports that the socket stopped watching,
	// as when its readiness registration fails, which reads can't tell from an empty queue.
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
		catch (NException::CException const &_Exception)
		{
			// Notify the subscriber once to prompt a refresh. Further changes require polling because the watch stops on a read error.
			// The stopped socket stays open until the subscription is destroyed: a routing socket only fails on a broken host.
			DMibLogWithCategory(Mib/Network, Error, "Stopped watching the interface addresses: {}", _Exception);
			mp_bFailed = true;
			bChanged = true;
		}

		if (bDrained && _bClosed && !mp_bFailed)
		{
			DMibLogWithCategory(Mib/Network, Error, "Stopped watching the interface addresses: {}", mp_Socket.f_GetCloseReason());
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
				, "Failed to continue reading the changes of the interface addresses"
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

		co_await fg_Move(mp_fOnChange).f_Destroy().f_Wrap() > NConcurrency::fg_LogError("Mib/Network", "Failed to destroy the subscriber of the interface address changes");

		co_return {};
	}
}

namespace NMib::NNetwork
{
	// Returns host interface IPv4 addresses with their masks and point-to-point peers. Throws CExceptionNet if enumeration fails or the platform is
	// unsupported. Only macOS supports enumeration.
	NContainer::TCVector<CNetInterfaceAddressIPv4> fg_GetInterfaceAddressesIPv4()
	{
		return NSys::NNetwork::fg_GetInterfaceAddressesIPv4();
	}

	// On macOS, the future resolves after the routing socket opens and its readiness registration is queued. List the addresses after subscribing so
	// changes during enumeration can be reported.
	// _fOnChange coalesces refresh requests for routing messages that report address additions or removals, and for truncated messages. A read error
	// or a closed socket requests a final refresh and stops the watch. List addresses periodically if missed changes matter. The kernel can omit messages for changes
	// that leave an existing subnet route in place or drop messages when the routing socket fills. Dropping the subscription schedules asynchronous
	// teardown. Await the subscription's f_Destroy() to wait for teardown to finish. The future fails on unsupported platforms.
	// As with other actor functors, _fOnChange keeps its actor alive, so an actor that keeps the subscription destroys it when it is destroyed.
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
			co_await fg_Move(Actor).f_Destroy().f_Wrap() > NConcurrency::fg_LogError("Mib/Network", "Failed to destroy the watch of the interface addresses");
			co_return StartResult.f_GetException();
		}

		// As for other actor subscriptions, the teardown runs on the calling actor, which must outlive the subscription for its f_Destroy() to wait for the
		// routing socket to close. Without it, releasing the actor reference still closes the socket.
		co_return NConcurrency::g_ActorSubscription / [Actor = fg_Move(Actor)]() mutable -> NConcurrency::TCFuture<void>
			{
				co_await fg_Move(Actor).f_Destroy();
				co_return {};
			}
		;
	}
}
