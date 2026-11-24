// Copyright © Unbroken AB
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception

#pragma once

#include <Mib/Core/Core>
#include <Mib/Concurrency/ConcurrencyManager>
#include <Mib/Concurrency/ActorInterface>
#include <Mib/Concurrency/ActorFunctor>
#include <Mib/Container/PagedByteVector>
#include <Mib/Network/Socket>
#include <Mib/Memory/Allocators/Secure>
#include <Mib/Network/ResolveActor>

namespace NMib::NNetwork
{
	enum EAsyncSocketStatus : uint16
	{
		EAsyncSocketStatus_None = 0
		, EAsyncSocketStatus_NormalClosure
		, EAsyncSocketStatus_AbnormalClosure
		, EAsyncSocketStatus_Timeout
		, EAsyncSocketStatus_Rejected
		, EAsyncSocketStatus_AlreadyClosed
	};

	enum EAsyncSocketCloseOrigin
	{
		EAsyncSocketCloseOrigin_Local
		, EAsyncSocketCloseOrigin_Remote
	};

	enum EAsyncSocketUpgradeCheckResult : uint16
	{
		EAsyncSocketUpgradeCheckResult_MoreDataNeeded = 0
		, EAsyncSocketUpgradeCheckResult_Upgrade
		, EAsyncSocketUpgradeCheckResult_UpgradeWillNeverHappen
	};

	struct CAsyncSocketUpgradeCheckResult
	{
		EAsyncSocketUpgradeCheckResult m_Result = EAsyncSocketUpgradeCheckResult_MoreDataNeeded;
		umint m_nBytesConsumed = 0;
	};

	using FAsyncSocketUpgradeCheck = NFunction::TCFunctionMovable<CAsyncSocketUpgradeCheckResult (NContainer::CPagedByteVector const &_Message)>;
	using FAsyncSocketUpgradeCheckFactory = NFunction::TCFunction<FAsyncSocketUpgradeCheck ()>;

	namespace NAsyncSocket
	{
		struct CListenActor;
	}
	struct CAsyncSocketServerActor;
	struct CAsyncSocketClientActor;

	struct CAsyncSocketNewConnection;
	struct CAsyncSocketNewServerConnection;
	struct CAsyncSocketNewClientConnection;

	struct CAsyncSocketCallbacks
	{
		NConcurrency::TCActorFunctor<NConcurrency::TCFuture<void> (NContainer::CSharedByteVector _Message)> m_fOnReceiveData;
		NConcurrency::TCActorFunctor<NConcurrency::TCFuture<void> (EAsyncSocketStatus _Reason, NStr::CStr _Message, EAsyncSocketCloseOrigin _Origin)> m_fOnClose;
		umint m_nMaxUnhandledReceiveBytes = 0; // At a nonzero limit, reads can pause until the actor processes enough receive results. Handlers must finish without waiting for later data.
	};

	struct CAsyncSocketActor : public NConcurrency::CActor
	{
		struct CCloseInfo
		{
			EAsyncSocketStatus m_Status = EAsyncSocketStatus_None;
			NStr::CStr m_Reason;
		};

		struct CConnectionInfo
		{
			NStorage::TCUniquePointer<NNetwork::ICSocketConnectionInfo> m_pSocketInfo;
			NMib::NNetwork::CNetAddress m_PeerAddress;
			NStr::CStr m_Error;
			EAsyncSocketStatus m_ErrorStatus = EAsyncSocketStatus_None;
		};

		struct CInternal;

		CAsyncSocketActor(bool _bClient, umint _MaxMessageSize, umint _FragmentationSize, umint _SendWindowBytes, fp64 _Timeout, FAsyncSocketUpgradeCheck &&_fCheckUpgrade);
		~CAsyncSocketActor();

		NConcurrency::TCFuture<void> f_SetTimeout(fp64 _Seconds);
		NConcurrency::TCFuture<void> f_SetSendWindow(umint _nBytes);
		NConcurrency::TCFuture<NStorage::TCUniquePointer<NNetwork::ICSocketConnectionInfo>> f_UpgradeSocket(NNetwork::FVirtualSocketFactory _fSocketFactory, NStr::CStr _Hostname);

		NConcurrency::TCFuture<void> f_SendData(NContainer::CSharedByteVector _Message, uint32 _Priority);
		NConcurrency::TCFuture<CCloseInfo> f_Close(EAsyncSocketStatus _Status, NStr::CStr _Reason);
		NConcurrency::TCFuture<CCloseInfo> f_CloseWithLinger(EAsyncSocketStatus _Status, NStr::CStr _Reason, fp64 _MaxLingerTime);

#if DMibConfig_Tests_Enable
		NConcurrency::TCFuture<void> f_DebugStopProcessing(fp64 _Timeout);
		NConcurrency::TCFuture<void> f_DebugWaitForReceivePaused();
#endif

		static constexpr NConcurrency::EPriority mc_Priority = NConcurrency::EPriority_NormalHighCPU;

	private:
		friend struct NAsyncSocket::CListenActor;
		friend struct CAsyncSocketServerActor;
		friend struct CAsyncSocketNewConnection;
		friend struct CAsyncSocketNewServerConnection;
		friend struct CAsyncSocketNewClientConnection;
		friend struct CAsyncSocketClientActor;

		enum EFinishConnectionResult
		{
			EFinishConnectionResult_Error
			, EFinishConnectionResult_Success
		};

		struct CFinishConnectionResult
		{
			EFinishConnectionResult m_Result = EFinishConnectionResult_Error;
			CConnectionInfo m_ConnectionInfo;
		};

		NConcurrency::TCFuture<void> fp_Destroy() override;

		NConcurrency::TCFuture<void> fp_CallOnReceiveData(NContainer::CSharedByteVector _Data);
		void fp_ReceiveHandled(umint _nBytes);
		void fp_ResumeReceive();
		void fp_StateAdded(NNetwork::ENetTCPState _StateAdded);
		void fp_Disconnect(EAsyncSocketStatus _Status, NStr::CStr const &_Reason, bool _bFatal, EAsyncSocketCloseOrigin _Origin);
		void fp_SetSocket(NStorage::TCUniquePointer<NNetwork::ICSocket> &&_pSocket);
		void fp_SetSocketAndUpgradeCheck(NStorage::TCUniquePointer<NNetwork::ICSocket> &&_pSocket, FAsyncSocketUpgradeCheck &&_fCheckUpgrade);
		void fp_ProcessIncoming();
		bool fp_ProcessIncomingMessage();
		void fp_ProcessState(NNetwork::ENetTCPState _StateAdded);
		void fp_ProcessStateNow(NNetwork::ENetTCPState _StateAdded);
		void fp_UpdateSend();
		void fp_TryActivateCompletionIo();
		void fp_StartReceiveStream();
		void fp_SubmitSendOp(bool _bContinue = false, umint _iInheritedReservation = ~umint(0));
		void fp_DrainSocketOutput();
		void fp_ReceiveSegment(NSys::CIoStreamSegment &&_Segment);
		void fp_DrainHeldInput();
		void fp_ReceiveStreamInput(NSys::CIoStreamSegment &&_Segment, bool _bHeldOnly);
		void fp_ReceiveWindowResume();
		void fp_SendCompleted(NSys::CIoCompletion _Result, umint _iReservation);
		void fp_SendBufferReleased(umint _iTransfer, umint _nBytes);
		void fp_Shutdown();
		NConcurrency::CActorSubscription fp_AcceptConnection(CAsyncSocketCallbacks &&_Callbacks);
		void fp_CheckHandshake(CInternal &_Internal);
		void fp_RejectServerConnection(NStr::CStr _Error, NStr::CStr _Content = NStr::CStr());
		void fp_StopDeferring();
		void fp_TryStopDeferring();
		void fp_RejectConnection(NStr::CStr const &_Error);
		NConcurrency::TCFuture<CFinishConnectionResult> fp_FinishConnection();

		NStorage::TCUniquePointer<CInternal> mp_pInternal;
	};

	struct CAsyncSocketNewConnection
	{
		CAsyncSocketNewConnection(NConcurrency::TCActor<CAsyncSocketActor> const &_Connection);
		CAsyncSocketNewConnection(CAsyncSocketNewConnection &&_Other);
		~CAsyncSocketNewConnection();

		NConcurrency::TCUnsafeFuture<NConcurrency::TCActorInterface<CAsyncSocketActor>> f_Accept(CAsyncSocketCallbacks _Callbacks);
		void f_Reject(NStr::CStr const &_Error) const;
#if DMibConfig_Tests_Enable
		NConcurrency::TCFuture<void> f_DebugWaitForReceivePaused() const;
#endif

	protected:
		struct CRepliedHelper
		{
			CRepliedHelper(NConcurrency::TCActor<CAsyncSocketActor> const &_Connection);
			~CRepliedHelper();

			NConcurrency::TCActor<CAsyncSocketActor> m_Connection;
			NAtomic::TCAtomic<bool> m_bRepliedToConnection;
		};

		NConcurrency::TCActor<CAsyncSocketActor> mp_Connection;
		NStorage::TCSharedPointer<CRepliedHelper> mp_pHelper;
	};

	struct CAsyncSocketNewClientConnection : public CAsyncSocketNewConnection
	{
		CAsyncSocketNewClientConnection
			(
				NConcurrency::TCActor<CAsyncSocketActor> const &_Connection
				, NStorage::TCUniquePointer<NNetwork::ICSocketConnectionInfo> &&_pSocketInfo
				, NMib::NNetwork::CNetAddress const &_PeerAddress
			)
		;
		CAsyncSocketNewClientConnection(CAsyncSocketNewClientConnection &&_Other);

		NStorage::TCUniquePointer<NNetwork::ICSocketConnectionInfo> m_pSocketInfo;
		NMib::NNetwork::CNetAddress m_PeerAddress;

	private:
		CAsyncSocketNewClientConnection(CAsyncSocketNewClientConnection const &_Other);

		CAsyncSocketNewClientConnection &operator = (CAsyncSocketNewClientConnection const &_Other);
		CAsyncSocketNewClientConnection &operator = (CAsyncSocketNewClientConnection &&_Other);
	};

	struct CAsyncSocketNewServerConnection : public CAsyncSocketNewConnection
	{
		CAsyncSocketNewServerConnection(CAsyncSocketActor::CConnectionInfo &&_ConnectionInfo, NConcurrency::TCActor<CAsyncSocketActor> const &_Connection);
		CAsyncSocketNewServerConnection(CAsyncSocketNewServerConnection &&_Other);

		CAsyncSocketActor::CConnectionInfo m_Info;

	private:
		CAsyncSocketNewServerConnection(CAsyncSocketNewServerConnection const &_Other);

		CAsyncSocketNewServerConnection &operator = (CAsyncSocketNewServerConnection const &_Other);
		CAsyncSocketNewServerConnection &operator = (CAsyncSocketNewServerConnection &&_Other);
	};

	struct CAsyncSocketClientActor : public NConcurrency::CActor
	{
		CAsyncSocketClientActor();
		~CAsyncSocketClientActor();

		void f_SetDefaultMaxMessageSize(umint _MaxMessageSize);
		void f_SetDefaultFragmentationSize(umint _FragmentationSize);
		void f_SetDefaultSendWindow(umint _nBytes);
		void f_SetDefaultTimeout(fp64 _Timeout);
		void f_SetDefaultUpgradeCheckFactory(FAsyncSocketUpgradeCheckFactory const &_fCheckUpgradeFactory);
		void f_SetDefaultIoLoopBinding(NConcurrency::CIoLoopBinding const &_Binding);

		auto f_Connect
			(
				NStr::CStr _ConnectToAddress // The server to connect to
				, NStr::CStr _BindAddress // The src address to bind to. Leave empty to not bind
				, NMib::NNetwork::ENetAddressType _PreferAddress // The preferred type of address to connect to
				, uint16 _Port // Pass zero to keep the port in _ConnectToAddress. Virtio socket addresses require zero.
				, NNetwork::FVirtualSocketFactory _fSocketFactory // The factory to use for creating the sockets. If empty/nullptr it will default to CSocket_TCP::fs_GetFactory()
			)
			-> NConcurrency::TCFuture<CAsyncSocketNewClientConnection>
		; // You will receive an exception if connection fails
		auto f_AdoptConnection(NNetwork::CInheritedSocketHandle _Socket, NNetwork::FVirtualSocketFactory _fSocketFactory) -> NConcurrency::TCFuture<CAsyncSocketNewClientConnection>;
		auto f_ConnectAddress
			(
				NNetwork::CNetAddress _ConnectToAddress // The server to connect to
				, NNetwork::CNetAddress _BindAddress // The src address to bind to. Leave empty to not bind
				, NNetwork::FVirtualSocketFactory _fSocketFactory // The factory to use for creating the sockets. If empty/nullptr it will default to CSocket_TCP::fs_GetFactory()
				, NStr::CStr _Hostname // Tthe hostname to use for SSL connections
			)
			-> NConcurrency::TCFuture<CAsyncSocketNewClientConnection>
		; // You will receive an exception if connection fails

		static constexpr NConcurrency::EPriority mc_Priority = CAsyncSocketActor::mc_Priority; // Keep setup and connection callbacks on the socket actors' pool.

	private:
		struct CPendingConnection
		{
			~CPendingConnection();

			NStorage::TCUniquePointer<NNetwork::ICSocket> m_pSocket;
			NConcurrency::CIoLoopBinding m_IoBinding;
			NStorage::TCSharedPointer<NAtomic::TCAtomic<bool>> m_pDeleted = fg_Construct(false);
		};

		NConcurrency::TCFuture<void> fp_Destroy() override;

		NContainer::TCLinkedList<CPendingConnection> mp_PendingConnects;
		NConcurrency::TCActor<NNetwork::CResolveActor> mp_AddressResolver;
		umint mp_MaxMessageSize;
		umint mp_FragmentationSize;
		umint mp_SendWindowBytes = 0;
		fp64 mp_Timeout;
		FAsyncSocketUpgradeCheckFactory mp_fCheckUpgradeFactory;
		NConcurrency::CIoLoopBinding mp_IoLoopBinding;
	};

	struct CAsyncSocketServerCallbacks
	{
		NConcurrency::TCActorFunctor<NConcurrency::TCFuture<void> (CAsyncSocketNewServerConnection _Connection)> m_fNewConnection;
		NConcurrency::TCActorFunctor<NConcurrency::TCFuture<void> (CAsyncSocketActor::CConnectionInfo _ConnectionInfo)> m_fFailedConnection;
	};

	struct CAsyncSocketServerActor : public NConcurrency::CActor
	{
		struct CListenResult
		{
			NConcurrency::CActorSubscription m_Subscription;
			NContainer::TCVector<uint32> m_ListenPorts; // Virtio socket ports use the full 32 bits.
		};

		struct CInternal;

		CAsyncSocketServerActor();
		~CAsyncSocketServerActor();

		auto f_StartListen
			(
				uint16 _StartListen // The port to listen to
				, uint16 _nListen // The number of ports to listen to. In consecutive order from the _StartListen port
				, NMib::NNetwork::ENetFlag _ListenFlags
				, CAsyncSocketServerCallbacks _Callbacks
				, NNetwork::FVirtualSocketFactory _fSocketFactory // The factory to use for creating the sockets. If empty/nullptr it will default to CSocket_TCP::fs_GetFactory()
			)
			-> NConcurrency::TCFuture<CListenResult>
		;

		auto f_StartListenAddress
			(
				NContainer::TCVector<NNetwork::CNetAddress> _AddressesToListenTo // The addresses to listen to
				, NMib::NNetwork::ENetFlag _ListenFlags
				, CAsyncSocketServerCallbacks _Callbacks
				, NNetwork::FVirtualSocketFactory _fSocketFactory // The factory to use for creating the sockets. If empty/nullptr it will default to CSocket_TCP::fs_GetFactory()
			)
			-> NConcurrency::TCFuture<CListenResult>
		;

		void f_SetDefaultMaxMessageSize(umint _MaxMessageSize);
		void f_SetDefaultFragmentationSize(umint _FragmentationSize);
		void f_SetDefaultSendWindow(umint _nBytes);
		void f_SetDefaultTimeout(fp64 _Timeout);
		void f_SetDefaultUpgradeCheckFactory(FAsyncSocketUpgradeCheckFactory const &_fCheckUpgradeFactory);

		static constexpr NConcurrency::EPriority mc_Priority = CAsyncSocketActor::mc_Priority; // Keep setup and connection callbacks on the socket actors' pool.

	private:
		friend struct NAsyncSocket::CListenActor;

		NConcurrency::TCFuture<void> fp_Destroy() override;

		void fp_AddConnection(NConcurrency::TCActor<CAsyncSocketActor> &&_Connection, umint _ListenID);

		NStorage::TCUniquePointer<CInternal> mp_pInternal;
	};
}

#ifndef DMibPNoShortCuts
using namespace NMib::NNetwork;
#endif
