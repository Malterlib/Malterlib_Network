// Copyright © Unbroken AB
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception

#include <Mib/Network/AsyncSocket>
#include <Mib/Network/Sockets/SSL>
#include <Mib/Concurrency/AsyncDestroy>
#include <Mib/Concurrency/ConcurrencyManager>
#include <Mib/Cryptography/Certificate>
#include <Mib/Cryptography/BoringSSL>
#include <Mib/Test/Exception>

namespace
{
	using namespace NMib;
	using namespace NMib::NNetwork;
	using namespace NMib::NConcurrency;
	using namespace NMib::NStorage;
	using namespace NMib::NStr;
	using namespace NMib::NCryptography;

	struct CTLSVersions_Tests : NTest::CTest
	{
		static NContainer::CByteVector fs_ConfiguredClientHello(CSSLSettings const &_Settings);
		static auto fs_ConnectPeer(CSSLContext::EType _Type, CSSLSettings const &_Settings, CSSLSettings const &_ServerCredentials, NContainer::TCVector<uint16_t> const &_Groups)
			-> NStorage::TCTuple<uint16, uint16>
		;
		static NContainer::TCVector<uint16> fs_ClientHelloIDs(NContainer::CByteVector const &_Hello, uint16 _ExtensionType);
		static NContainer::CByteVector fs_ClientHello(uint32 _MinimumBits, bool _bConfigurePolicy = true);
		static umint fs_CipherOffset(NContainer::CByteVector const &_Hello);
		static NContainer::CByteVector fs_AES128OnlyHello();
		static void fs_CheckServerCipherFilter(CSSLSettings const &_Credentials, bool _bStrict);
		static void fs_CheckInitialKeyShare(CSSLSettings const &_Credentials, NContainer::CByteVector const &_Hello, uint16_t _Group);
		static CSSLSettings fs_Settings(CStr const &_Name, bool _bStrong, bool _bCA = false, EDigestType _Digest = EDigestType_SHA512);
		static NContainer::CByteVector fs_RSAChainCertificate(CSSLSettings const &_Signer, int _Bits);
		static CSSLSettings fs_SignedSettings(CSSLSettings const &_Issuer, CStr const &_Name, bool _bStrong, bool _bCA, EDigestType _Digest = EDigestType_SHA512);
		static auto fs_CheckConnection(CSSLSettings _ClientSettings, CSSLSettings _ServerSettings, CStr _ExpectedProtocol, uint16 _ExpectedKeyStrength, bool _bExpectedRetry)
			-> TCFuture<CStr>
		;
		static TCFuture<void> fs_ExpectConnectionFailure(CSSLSettings _ClientSettings, FVirtualSocketFactory _fServerFactory);
		static TCFuture<void> fs_ExpectHandshakeFailure(CSSLSettings _ClientSettings, CSSLSettings _ServerSettings);
		void f_DoTests();

	private:
		static NContainer::CByteVector fsp_ClientHello(uint32 _MinimumBits, bool _bConfigurePolicy);
		static void fsp_CheckServerCipherFilter(CSSLSettings const &_Credentials, bool _bStrict);
	};

	NContainer::CByteVector CTLSVersions_Tests::fs_ConfiguredClientHello(CSSLSettings const &_Settings)
	{
		CNetAddressTCPv4 Address;
		Address.f_SetLocalhost();
		Address.m_Port = 0;
		CSocket Listener;
		Listener.f_Listen(Address, nullptr, ENetFlag_None);
		Address.m_Port = Listener.f_GetListenPort();

		CSocket Socket;
		Socket.f_Connect(Address);

		TCSharedPointer<NThread::CEventAutoReset> pChanged = fg_Construct();
		CSocket Peer;

		// Accepting only succeeds once the connection has arrived, and the listener reports no state,
		// so it is retried until it does
		for (NTime::CStopwatch AcceptTimeout(true); !Peer.f_IsValid();)
		{
			Peer.f_Accept
				(
					&Listener
					, [pChanged](ENetTCPState _StateAdded)
					{
						pChanged->f_Signal();
					}
				)
			;

			if (Peer.f_IsValid())
				break;

			if (AcceptTimeout.f_GetTime() >= 10.0 * NTest::gc_TimeoutMultiplier)
				DMibError("Could not accept the connection for the configured ClientHello");

			NSys::fg_Thread_Sleep(0.005f);
		}

		TCSharedPointer<CSSLContext> pContext = fg_Construct(CSSLContext::EType_Client, _Settings);
		CSSLConnection Connection(pContext, {}, {}, "localhost");
		Connection.f_GiveSocket(&Socket);
		Connection.f_Connect();

		NContainer::CByteVector Hello;
		Hello.f_SetLen(CSSLConnection::mc_nMaxRecordSize);
		umint nReceived = 0;
		NTime::CStopwatch Timeout(true);

		for (;;)
		{
			Connection.f_FlushPending();

			bool bEndOfStream = false;
			nReceived += Peer.f_Receive(Hello.f_GetArray() + nReceived, Hello.f_GetLen() - nReceived, bEndOfStream);
			if (nReceived >= 5 && nReceived >= 5 + (umint(Hello[3]) << 8) + Hello[4])
				break;

			if (bEndOfStream || nReceived == Hello.f_GetLen() || Timeout.f_GetTime() >= 10.0 * NTest::gc_TimeoutMultiplier)
				DMibError("Could not receive configured ClientHello");

			pChanged->f_WaitTimeout(0.1);
		}

		Hello.f_SetLen(nReceived);

		return Hello;
	}

	// Completes a TLS 1.3 handshake with a BoringSSL peer that only has the given groups, in its order of preference.
	// Returns the selected group and the strength that our side reports for it.
	auto CTLSVersions_Tests::fs_ConnectPeer(CSSLContext::EType _Type, CSSLSettings const &_Settings, CSSLSettings const &_ServerCredentials, NContainer::TCVector<uint16_t> const &_Groups)
		-> NStorage::TCTuple<uint16, uint16>
	{
		using namespace NCryptography::NBoringSSL;

		CNetAddressTCPv4 Address;
		Address.f_SetLocalhost();
		Address.m_Port = 0;
		CSocket Listener;
		Listener.f_Listen(Address, nullptr, ENetFlag_None);
		Address.m_Port = Listener.f_GetListenPort();

		CSocket Socket;
		Socket.f_Connect(Address);

		CSocket PeerSocket;
		NTime::CStopwatch Timeout(true);
		auto fWait = [&]
			{
				if (Timeout.f_GetTime() >= 10.0 * NTest::gc_TimeoutMultiplier)
					DMibError("Timed out connecting to the TLS peer");

				NSys::fg_Thread_Sleep(0.005f);
			}
		;

		for (PeerSocket.f_Accept(&Listener, nullptr); !PeerSocket.f_IsValid(); PeerSocket.f_Accept(&Listener, nullptr))
			fWait();

		bool bServer = _Type == CSSLContext::EType_Server;
		TCSharedPointer<CSSLContext> pContext = fg_Construct(_Type, _Settings);
		CSSLConnection Connection(pContext, {}, {}, bServer ? CStr() : CStr("localhost"));
		Connection.f_GiveSocket(&Socket);

		bssl::UniquePtr<SSL> pPeer;
		fg_RunProtectRegisters
			(
				[&]
				{
					bssl::UniquePtr<SSL_CTX> pPeerContext(SSL_CTX_new(TLS_method()));
					uint16_t Signatures[] = {SSL_SIGN_ECDSA_SECP521R1_SHA512, SSL_SIGN_ECDSA_SECP256R1_SHA256};
					if
					(
						!pPeerContext
						|| !SSL_CTX_set_min_proto_version(pPeerContext.get(), TLS1_3_VERSION)
						|| !SSL_CTX_set1_group_ids(pPeerContext.get(), _Groups.f_GetArray(), _Groups.f_GetLen())
						|| !SSL_CTX_set_signing_algorithm_prefs(pPeerContext.get(), Signatures, fg_ArraySize(Signatures))
						|| !SSL_CTX_set_verify_algorithm_prefs(pPeerContext.get(), Signatures, fg_ArraySize(Signatures))
					)
					{
						DMibErrorCryptography(fg_GetExceptionStr("Could not configure the TLS peer"));
					}

					if (!bServer)
					{
						bssl::UniquePtr<X509> pCertificate(fg_LoadCertificate(_ServerCredentials.m_PublicCertificateData));
						bssl::UniquePtr<EVP_PKEY> pKey(fg_LoadPrivateKey(_ServerCredentials.m_PrivateKeyData));
						if (!SSL_CTX_use_certificate(pPeerContext.get(), pCertificate.get()) || !SSL_CTX_use_PrivateKey(pPeerContext.get(), pKey.get()))
							DMibErrorCryptography(fg_GetExceptionStr("Could not set the TLS peer's certificate and private key"));
					}

					pPeer.reset(SSL_new(pPeerContext.get()));
					bssl::UniquePtr<BIO> pRead(BIO_new(BIO_s_mem()));
					bssl::UniquePtr<BIO> pWrite(BIO_new(BIO_s_mem()));
					if (!pPeer || !pRead || !pWrite)
						DMibErrorCryptography(fg_GetExceptionStr("Could not allocate the TLS peer or its buffers"));

					SSL_set_bio(pPeer.get(), pRead.release(), pWrite.release());
					if (bServer)
						SSL_set_connect_state(pPeer.get());
					else
						SSL_set_accept_state(pPeer.get());
				}
			)
		;

		NContainer::CByteVector Outgoing;
		umint nSent = 0;
		for (bool bPeerDone = false;; fWait())
		{
			if (!Connection.f_Connected())
			{
				if (bServer)
					Connection.f_Accept();
				else
					Connection.f_Connect();
			}
			Connection.f_FlushPending();

			uint8 Received[4096];
			bool bEndOfStream = false;
			umint nReceived = PeerSocket.f_Receive(Received, sizeof(Received), bEndOfStream);

			fg_RunProtectRegisters
				(
					[&]
					{
						if (nReceived && BIO_write(SSL_get_rbio(pPeer.get()), Received, int(nReceived)) != int(nReceived))
							DMibErrorCryptography(fg_GetExceptionStr("Could not write handshake data to the TLS peer"));

						ERR_clear_error();
						auto Result = SSL_do_handshake(pPeer.get());
						if (Result == 1)
							bPeerDone = true;
						else if (SSL_get_error(pPeer.get(), Result) != SSL_ERROR_WANT_READ)
							DMibErrorCryptography(fg_GetExceptionStr("TLS handshake with the peer failed"));

						uint8 Data[4096];
						for (int nData; (nData = BIO_read(SSL_get_wbio(pPeer.get()), Data, sizeof(Data))) > 0;)
							Outgoing.f_Insert(Data, nData);

						ERR_clear_error();
					}
				)
			;

			if (nSent < Outgoing.f_GetLen())
				nSent += PeerSocket.f_Send(Outgoing.f_GetArray() + nSent, Outgoing.f_GetLen() - nSent);

			if (bPeerDone && Connection.f_Connected())
				break;

			if (bEndOfStream && !bPeerDone)
				DMibError("The connection was closed before the handshake with the TLS peer completed");
		}

		return {SSL_get_group_id(pPeer.get()), Connection.f_GetKeyExchangeStrength()};
	}

	NContainer::TCVector<uint16> CTLSVersions_Tests::fs_ClientHelloIDs(NContainer::CByteVector const &_Hello, uint16 _ExtensionType)
	{
		using namespace NCryptography::NBoringSSL;

		if (_Hello.f_GetLen() < 9 || _Hello[0] != 22 || _Hello[5] != 1)
			DMibError("Expected a ClientHello record");

		CBS Message, SessionID, Ciphers, Compression, Extensions;
		CBS_init(&Message, _Hello.f_GetArray() + 9, _Hello.f_GetLen() - 9);
		if
		(
			!CBS_skip(&Message, 34)
			|| !CBS_get_u8_length_prefixed(&Message, &SessionID)
			|| !CBS_get_u16_length_prefixed(&Message, &Ciphers)
			|| !CBS_get_u8_length_prefixed(&Message, &Compression)
			|| !CBS_get_u16_length_prefixed(&Message, &Extensions)
		)
		{
			DMibError("Invalid ClientHello fixture");
		}

		while (CBS_len(&Extensions))
		{
			uint16 Type;
			CBS Extension, Algorithms;
			if (!CBS_get_u16(&Extensions, &Type) || !CBS_get_u16_length_prefixed(&Extensions, &Extension))
				DMibError("Invalid ClientHello extension");

			if (Type != _ExtensionType)
				continue;

			if (!CBS_get_u16_length_prefixed(&Extension, &Algorithms) || CBS_len(&Extension))
				DMibError("Invalid TLS algorithms extension");

			NContainer::TCVector<uint16> Result;
			while (CBS_len(&Algorithms))
			{
				uint16 Algorithm;
				if (!CBS_get_u16(&Algorithms, &Algorithm))
					DMibError("Invalid TLS algorithm ID");

				Result.f_InsertLast(Algorithm);

				if (_ExtensionType == TLSEXT_TYPE_key_share)
				{
					CBS Share;
					if (!CBS_get_u16_length_prefixed(&Algorithms, &Share) || !CBS_len(&Share))
						DMibError("Invalid TLS key share");
				}
			}

			return Result;
		}

		DMibError("Missing TLS algorithms extension");
	}

	NContainer::CByteVector CTLSVersions_Tests::fs_ClientHello(uint32 _MinimumBits, bool _bConfigurePolicy)
	{
		return NCryptography::NBoringSSL::fg_RunProtectRegisters
			(
				[&]
				{
					return fsp_ClientHello(_MinimumBits, _bConfigurePolicy);
				}
			)
		;
	}

	umint CTLSVersions_Tests::fs_CipherOffset(NContainer::CByteVector const &_Hello)
	{
		if (_Hello.f_GetLen() < 46 || _Hello[5] != 1)
			DMibError("Expected a ClientHello message");

		umint Offset = 44 + _Hello[43];
		if (Offset + 2 > _Hello.f_GetLen())
			DMibError("Incomplete ClientHello session ID");

		umint Length = (umint(_Hello[Offset]) << 8) + _Hello[Offset + 1];
		if (Length < 2 || (Length & 1) || Offset + 2 + Length > _Hello.f_GetLen())
			DMibError("Invalid ClientHello cipher list");

		return Offset;
	}

	NContainer::CByteVector CTLSVersions_Tests::fs_AES128OnlyHello()
	{
		auto Hello = fs_ClientHello(0);
		auto Offset = fs_CipherOffset(Hello);
		umint CipherBytes = (umint(Hello[Offset]) << 8) + Hello[Offset + 1];

		NContainer::CByteVector Restricted;
		Restricted.f_SetLen(Hello.f_GetLen() - CipherBytes + 2);
		NMemory::fg_MemCopy(Restricted.f_GetArray(), Hello.f_GetArray(), Offset);
		Restricted[Offset] = 0;
		Restricted[Offset + 1] = 2;
		Restricted[Offset + 2] = 0x13;
		Restricted[Offset + 3] = 0x01; // TLS_AES_128_GCM_SHA256
		NMemory::fg_MemCopy(Restricted.f_GetArray() + Offset + 4, Hello.f_GetArray() + Offset + 2 + CipherBytes, Hello.f_GetLen() - Offset - 2 - CipherBytes);

		auto RecordLength = Restricted.f_GetLen() - 5;
		auto HandshakeLength = Restricted.f_GetLen() - 9;
		Restricted[3] = uint8(RecordLength >> 8);
		Restricted[4] = uint8(RecordLength);
		Restricted[6] = uint8(HandshakeLength >> 16);
		Restricted[7] = uint8(HandshakeLength >> 8);
		Restricted[8] = uint8(HandshakeLength);

		return Restricted;
	}

	void CTLSVersions_Tests::fs_CheckServerCipherFilter(CSSLSettings const &_Credentials, bool _bStrict)
	{
		NCryptography::NBoringSSL::fg_RunProtectRegisters
			(
				[&]
				{
					fsp_CheckServerCipherFilter(_Credentials, _bStrict);
				}
			)
		;
	}

	void CTLSVersions_Tests::fs_CheckInitialKeyShare(CSSLSettings const &_Credentials, NContainer::CByteVector const &_Hello, uint16_t _Group)
	{
		NCryptography::NBoringSSL::fg_RunProtectRegisters
			(
				[&]
				{
					using namespace NCryptography::NBoringSSL;

					bssl::UniquePtr<SSL_CTX> pContext(SSL_CTX_new(TLS_server_method()));
					uint16_t Group = _Group;
					uint16_t Signature = SSL_SIGN_ECDSA_SECP521R1_SHA512;
					if
					(
						!pContext
						|| !SSL_CTX_set_min_proto_version(pContext.get(), TLS1_3_VERSION)
						|| !SSL_CTX_set1_group_ids(pContext.get(), &Group, 1)
						|| !SSL_CTX_set_signing_algorithm_prefs(pContext.get(), &Signature, 1)
					)
					{
						DMibErrorCryptography(fg_GetExceptionStr("Could not prepare single-group server fixture"));
					}

					bssl::UniquePtr<X509> pCertificate(fg_LoadCertificate(_Credentials.m_PublicCertificateData));
					bssl::UniquePtr<EVP_PKEY> pKey(fg_LoadPrivateKey(_Credentials.m_PrivateKeyData));
					if (!SSL_CTX_use_certificate(pContext.get(), pCertificate.get()) || !SSL_CTX_use_PrivateKey(pContext.get(), pKey.get()))
						DMibErrorCryptography(fg_GetExceptionStr("Could not install single-group server credentials"));

					bssl::UniquePtr<SSL> pConnection(SSL_new(pContext.get()));
					bssl::UniquePtr<BIO> pRead(BIO_new(BIO_s_mem()));
					bssl::UniquePtr<BIO> pWrite(BIO_new(BIO_s_mem()));
					if (!pConnection || !pRead || !pWrite || BIO_write(pRead.get(), _Hello.f_GetArray(), int(_Hello.f_GetLen())) != int(_Hello.f_GetLen()))
						DMibErrorCryptography(fg_GetExceptionStr("Could not feed single-group handshake fixture"));

					SSL_set_bio(pConnection.get(), pRead.release(), pWrite.release());
					SSL_set_accept_state(pConnection.get());

					ERR_clear_error();
					auto Result = SSL_accept(pConnection.get());
					auto Error = SSL_get_error(pConnection.get(), Result);

					DMibExpect(Error, ==, SSL_ERROR_WANT_READ)(fg_GetErrors());
					DMibExpectFalse(bool(SSL_used_hello_retry_request(pConnection.get())));
					DMibExpect(SSL_get_group_id(pConnection.get()), ==, Group);

					ERR_clear_error();
				}
			)
		;
	}

	CSSLSettings CTLSVersions_Tests::fs_Settings(CStr const &_Name, bool _bStrong, bool _bCA, EDigestType _Digest)
	{
		CSSLSettings Settings;
		Settings.m_VerificationFlags |= CSSLSettings::EVerificationFlag_AllowMissingPeerCertificate;

		CCertificateOptions Options;
		Options.m_CommonName = _Name;
		Options.m_Hostnames = NContainer::fg_CreateVector<CStr>("localhost");
		if (_bStrong)
			Options.m_KeySetting = CPublicKeySettings_EC_Secp521r1{};
		else
			Options.m_KeySetting = CPublicKeySettings_EC_Secp256r1{};

		if (_bCA)
			Options.f_MakeCA();

		CCertificateSignOptions SignOptions;
		SignOptions.m_Digest = _Digest;

		CCertificate::fs_GenerateSelfSignedCertAndKey(Options, Settings.m_PublicCertificateData, Settings.m_PrivateKeyData, SignOptions);

		return Settings;
	}

	NContainer::CByteVector CTLSVersions_Tests::fs_RSAChainCertificate(CSSLSettings const &_Signer, int _Bits)
	{
		return NCryptography::NBoringSSL::fg_RunProtectRegisters
			(
				[&]
				{
					using namespace NCryptography::NBoringSSL;

					bssl::UniquePtr<BIGNUM> pModulus(BN_new());
					bssl::UniquePtr<BIGNUM> pExponent(BN_new());
					if (!pModulus || !pExponent || !BN_set_bit(pModulus.get(), _Bits - 1) || !BN_set_bit(pModulus.get(), 0) || !BN_set_word(pExponent.get(), RSA_F4))
						DMibErrorCryptography(fg_GetExceptionStr("Could not prepare RSA modulus fixture"));

					// Only the public modulus length is exercised; no RSA private key or handshake is needed.
					bssl::UniquePtr<RSA> pRSAKey(RSA_new_public_key(pModulus.get(), pExponent.get()));
					bssl::UniquePtr<EVP_PKEY> pKey(EVP_PKEY_new());
					bssl::UniquePtr<X509> pCertificate(fg_LoadCertificate(_Signer.m_PublicCertificateData));
					bssl::UniquePtr<EVP_PKEY> pSigner(fg_LoadPrivateKey(_Signer.m_PrivateKeyData));
					if
					(
						!pRSAKey
						|| !pKey
						|| !EVP_PKEY_set1_RSA(pKey.get(), pRSAKey.get())
						|| !X509_set_pubkey(pCertificate.get(), pKey.get())
						|| !X509_sign(pCertificate.get(), pSigner.get(), EVP_sha512())
					)
					{
						DMibErrorCryptography(fg_GetExceptionStr("Could not prepare RSA certificate fixture"));
					}

					return fg_ConvertX509ToBinary(pCertificate.get());
				}
			)
		;
	}

	CSSLSettings CTLSVersions_Tests::fs_SignedSettings(CSSLSettings const &_Issuer, CStr const &_Name, bool _bStrong, bool _bCA, EDigestType _Digest)
	{
		CSSLSettings Settings;
		Settings.m_VerificationFlags |= CSSLSettings::EVerificationFlag_AllowMissingPeerCertificate;

		CCertificateOptions Options;
		Options.m_CommonName = _Name;
		Options.m_Hostnames = NContainer::fg_CreateVector<CStr>("localhost");
		if (_bStrong)
			Options.m_KeySetting = CPublicKeySettings_EC_Secp521r1{};
		else
			Options.m_KeySetting = CPublicKeySettings_EC_Secp256r1{};

		if (_bCA)
			Options.f_MakeCA();

		NContainer::CByteVector Request;
		CCertificate::fs_GenerateClientCertificateRequest(Options, Request, Settings.m_PrivateKeyData, EDigestType_SHA512);

		CCertificateSignOptions SignOptions;
		SignOptions.m_Digest = _Digest;
		SignOptions.m_LeafRole = _bCA ? ECertificateLeafRole_Unrestricted : ECertificateLeafRole_ServerAuth;

		CCertificate::fs_SignClientCertificate(_Issuer.m_PublicCertificateData, _Issuer.m_PrivateKeyData, Request, Settings.m_PublicCertificateData, SignOptions);

		Settings.m_CACertificateData = _Issuer.m_PublicCertificateData;

		return Settings;
	}

	auto CTLSVersions_Tests::fs_CheckConnection(CSSLSettings _ClientSettings, CSSLSettings _ServerSettings, CStr _ExpectedProtocol, uint16 _ExpectedKeyStrength, bool _bExpectedRetry)
		-> TCFuture<CStr>
	{
		TCSharedPointer<CSSLContext> pServerContext = fg_Construct(CSSLContext::EType_Server, _ServerSettings);
		TCSharedPointer<CSSLContext> pClientContext = fg_Construct(CSSLContext::EType_Client, _ClientSettings);

		auto Server = fg_ConstructActor<CAsyncSocketServerActor>();
		auto Client = fg_ConstructActor<CAsyncSocketClientActor>();
		auto DestroyServer = co_await fg_AsyncDestroy(Server);
		auto DestroyClient = co_await fg_AsyncDestroy(Client);

		TCPromise<CSocketConnectionInfo_SSL> ServerInfo;
		TCPromise<TCActorInterface<CAsyncSocketActor>> ServerAccepted;
		CAsyncSocketServerCallbacks Callbacks;
		Callbacks.m_fNewConnection = g_ActorFunctor / [ServerInfo, ServerAccepted](CAsyncSocketNewServerConnection _Connection) -> TCFuture<void>
			{
				auto *pInfo = static_cast<CSocketConnectionInfo_SSL *>(_Connection.m_Info.m_pSocketInfo.f_Get());
				DMibRequire(pInfo);

				ServerInfo.f_SetResult(CSocketConnectionInfo_SSL(*pInfo));
				ServerAccepted.f_SetResult(co_await _Connection.f_Accept({}));

				co_return {};
			}
		;

		CNetAddressTCPv4 Address;
		Address.f_SetLocalhost();
		Address.m_Port = 0;

		auto Listen = co_await Server
			(
				&CAsyncSocketServerActor::f_StartListenAddress
				, NContainer::fg_CreateVector<CNetAddress>(Address)
				, ENetFlag_None
				, fg_Move(Callbacks)
				, CSocket_SSL::fs_GetFactory(pServerContext)
			)
		;

		auto Connection = co_await Client
			(
				&CAsyncSocketClientActor::f_Connect
				, CStr("localhost")
				, CStr{}
				, ENetAddressType_TCPv4
				, Listen.m_ListenPorts[0]
				, CSocket_SSL::fs_GetFactory(pClientContext)
			)
		;

		auto *pInfo = static_cast<CSocketConnectionInfo_SSL *>(Connection.m_pSocketInfo.f_Get());
		DMibAssertTrue(pInfo != nullptr);

		DMibExpect(pInfo->m_ProtocolVersion, ==, _ExpectedProtocol);
		DMibExpect(pInfo->m_CipherStrength, ==, uint16(256));
		DMibExpect(pInfo->m_KeyExchangeStrength, ==, _ExpectedKeyStrength);
		DMibExpect(pInfo->m_bHelloRetryRequest, ==, _bExpectedRetry);

		auto ClientDigest = pInfo->m_SessionKeyDigest.f_GetString();

		auto ClientSocket = co_await Connection.f_Accept({});
		auto DestroyClientSocket = co_await fg_AsyncDestroy(ClientSocket);

		auto ServerSocket = co_await ServerAccepted.f_Future().f_Timeout(10.0 * NTest::gc_TimeoutMultiplier, "TLS server did not accept");
		auto DestroyServerSocket = co_await fg_AsyncDestroy(ServerSocket);

		auto Info = co_await ServerInfo.f_Future();

		DMibExpect(Info.m_ProtocolVersion, ==, _ExpectedProtocol);
		DMibExpect(Info.m_CipherStrength, ==, uint16(256));
		DMibExpect(Info.m_KeyExchangeStrength, ==, _ExpectedKeyStrength);
		DMibExpect(Info.m_bHelloRetryRequest, ==, _bExpectedRetry);
		DMibExpect(Info.m_SessionKeyDigest.f_GetString(), ==, ClientDigest);

		co_await Listen.m_Subscription->f_Destroy();

		co_return ClientDigest;
	}

	TCFuture<void> CTLSVersions_Tests::fs_ExpectConnectionFailure(CSSLSettings _ClientSettings, FVirtualSocketFactory _fServerFactory)
	{
		TCSharedPointer<CSSLContext> pClientContext = fg_Construct(CSSLContext::EType_Client, _ClientSettings);

		auto Server = fg_ConstructActor<CAsyncSocketServerActor>();
		auto Client = fg_ConstructActor<CAsyncSocketClientActor>();
		auto DestroyServer = co_await fg_AsyncDestroy(Server);
		auto DestroyClient = co_await fg_AsyncDestroy(Client);

		CNetAddressTCPv4 Address;
		Address.f_SetLocalhost();
		Address.m_Port = 0;

		auto Listen = co_await Server
			(
				&CAsyncSocketServerActor::f_StartListenAddress
				, NContainer::fg_CreateVector<CNetAddress>(Address)
				, ENetFlag_None
				, CAsyncSocketServerCallbacks{}
				, fg_Move(_fServerFactory)
			)
		;

		auto Result = co_await Client
			(
				&CAsyncSocketClientActor::f_Connect
				, CStr("localhost")
				, CStr{}
				, ENetAddressType_TCPv4
				, Listen.m_ListenPorts[0]
				, CSocket_SSL::fs_GetFactory(pClientContext)
			)
			.f_Timeout(10.0 * NTest::gc_TimeoutMultiplier, "TLS rejection timed out").f_Wrap()
		;

		DMibExpectFalse(bool(Result));
		if (!Result)
		{
			DMibExpect(Result.f_GetExceptionStr().f_Find("TLS rejection timed out"), <, 0);

			if (uint16(_ClientSettings.m_MinimumCryptoStrength))
				DMibExpect(Result.f_GetExceptionStr().f_Find("Configured TLS minimum:"), >=, 0)(Result.f_GetExceptionStr());
		}

		co_await Listen.m_Subscription->f_Destroy();

		co_return {};
	}

	TCFuture<void> CTLSVersions_Tests::fs_ExpectHandshakeFailure(CSSLSettings _ClientSettings, CSSLSettings _ServerSettings)
	{
		TCSharedPointer<CSSLContext> pServerContext = fg_Construct(CSSLContext::EType_Server, _ServerSettings);

		co_await fs_ExpectConnectionFailure(fg_Move(_ClientSettings), CSocket_SSL::fs_GetFactory(pServerContext));

		co_return {};
	}

	void CTLSVersions_Tests::f_DoTests()
	{
		DMibTestSuite("Negotiation") -> TCFuture<void>
		{
			auto CompatibleServer = fs_Settings("Compatible server", false);
			auto StrongServer = fs_Settings("Strong server", true);
			using EStrength = NCryptography::ECryptoStrength;

			struct CCase
			{
				ch8 const *m_pName;
				CSSLSettings::EProtocol m_Client;
				CSSLSettings::EProtocol m_Server;
				ch8 const *m_pExpected;
				bool m_bStrict = false;
			};

			CCase Cases[] =
				{
					// malterlib-format table
					  {"Default",     CSSLSettings::EProtocol_TLS,     CSSLSettings::EProtocol_TLS,     "TLSv1.3"}
					, {"TLS12Server", CSSLSettings::EProtocol_TLS,     CSSLSettings::EProtocol_TLS_1_2, "TLSv1.2"}
					, {"TLS12Client", CSSLSettings::EProtocol_TLS_1_2, CSSLSettings::EProtocol_TLS,     "TLSv1.2"}
					, {"TLS13Server", CSSLSettings::EProtocol_TLS,     CSSLSettings::EProtocol_TLS_1_3, "TLSv1.3"}
					, {"TLS13Client", CSSLSettings::EProtocol_TLS_1_3, CSSLSettings::EProtocol_TLS,     "TLSv1.3"}
					, {"StrictTLS12", CSSLSettings::EProtocol_TLS_1_2, CSSLSettings::EProtocol_TLS_1_2, "TLSv1.2", true}
					, {"StrictTLS13", CSSLSettings::EProtocol_TLS_1_3, CSSLSettings::EProtocol_TLS_1_3, "TLSv1.3", true}
				}
			;
			NContainer::TCMap<CStr, CStr> PreviousDigests;

			for (auto const &Case : Cases)
			{
				DMibTestPath(Case.m_pName);

				auto Server = Case.m_bStrict ? StrongServer : CompatibleServer;
				Server.m_Protocol = Case.m_Server;
				Server.m_MinimumCryptoStrength = Case.m_bStrict ? EStrength::mc_EquivalentSymmetric256bit : EStrength::mc_Compatible;

				CSSLSettings Client;
				Client.m_Protocol = Case.m_Client;
				Client.m_CACertificateData = Server.m_PublicCertificateData;
				Client.m_MinimumCryptoStrength = Server.m_MinimumCryptoStrength;

				bool bPostQuantum = CStr(Case.m_pExpected) == "TLSv1.3";
				auto Digest = co_await fs_CheckConnection(fg_Move(Client), fg_Move(Server), Case.m_pExpected, Case.m_bStrict ? 256 : (bPostQuantum ? 192 : 128), false);
				auto &Previous = PreviousDigests[CStr(Case.m_pExpected)];
				if (!Previous.f_IsEmpty())
					DMibExpect(Digest, !=, Previous);

				Previous = fg_Move(Digest);
			}

			DMibTestCategory("AlgorithmPreferences") -> TCFuture<void>
			{
				using namespace NCryptography::NBoringSSL;

				CSSLSettings Medium;
				CCertificateOptions Options;
				Options.m_CommonName = "P384 signature preference";
				Options.m_KeySetting = CPublicKeySettings_EC_Secp384r1{};
				CCertificateSignOptions SignOptions;
				SignOptions.m_Digest = EDigestType_SHA512;

				CCertificate::fs_GenerateSelfSignedCertAndKey(Options, Medium.m_PublicCertificateData, Medium.m_PrivateKeyData, SignOptions);

				struct CPreferenceCase
				{
					ch8 const *m_pName;
					CSSLSettings m_Settings;
					EStrength m_Minimum;
					uint16 m_First;
					NContainer::TCVector<uint16> m_Groups;
					uint16 m_InitialShare;
				};

				CPreferenceCase PreferenceCases[] =
					{
						{
							"P256"
							, CompatibleServer
							, EStrength::mc_Compatible
							, SSL_SIGN_ECDSA_SECP256R1_SHA256
							, {SSL_GROUP_X25519, SSL_GROUP_SECP256R1, SSL_GROUP_SECP384R1, SSL_GROUP_SECP521R1}
							, SSL_GROUP_SECP384R1
						}
						,
						{
							"P384"
							, Medium
							, EStrength::mc_Compatible
							, SSL_SIGN_ECDSA_SECP384R1_SHA384
							, {SSL_GROUP_SECP384R1, SSL_GROUP_SECP521R1, SSL_GROUP_X25519, SSL_GROUP_SECP256R1}
							, SSL_GROUP_SECP384R1
						}
						,
						{
							"P521"
							, StrongServer
							, EStrength::mc_Compatible
							, SSL_SIGN_ECDSA_SECP521R1_SHA512
							, {SSL_GROUP_SECP521R1, SSL_GROUP_SECP384R1, SSL_GROUP_X25519, SSL_GROUP_SECP256R1}
							, SSL_GROUP_SECP384R1
						}
						,
						{
							"P256Minimum128"
							, CompatibleServer
							, EStrength::mc_EquivalentSymmetric128bit
							, SSL_SIGN_ECDSA_SECP256R1_SHA256
							, {SSL_GROUP_X25519, SSL_GROUP_SECP256R1, SSL_GROUP_SECP384R1, SSL_GROUP_SECP521R1}
							, SSL_GROUP_X25519
						}
						,
						{
							"P384Minimum128"
							, Medium
							, EStrength::mc_EquivalentSymmetric128bit
							, SSL_SIGN_ECDSA_SECP384R1_SHA384
							, {SSL_GROUP_SECP384R1, SSL_GROUP_SECP521R1, SSL_GROUP_X25519, SSL_GROUP_SECP256R1}
							, SSL_GROUP_X25519
						}
						,
						{
							"P521Minimum192"
							, StrongServer
							, EStrength::mc_EquivalentSymmetric192bit
							, SSL_SIGN_ECDSA_SECP521R1_SHA512
							, {SSL_GROUP_SECP521R1, SSL_GROUP_SECP384R1}
							, SSL_GROUP_SECP384R1
						}
						,
						{
							"P384Minimum192"
							, Medium
							, EStrength::mc_EquivalentSymmetric192bit
							, SSL_SIGN_ECDSA_SECP384R1_SHA384
							, {SSL_GROUP_SECP384R1, SSL_GROUP_SECP521R1}
							, SSL_GROUP_SECP384R1
						}
						,
						{
							"P521Minimum256"
							, StrongServer
							, EStrength::mc_EquivalentSymmetric256bit
							, SSL_SIGN_ECDSA_SECP521R1_SHA512
							, {SSL_GROUP_SECP521R1}
							, SSL_GROUP_SECP521R1
						}
						,
						{
							"NoLocalKey"
							, {}
							, EStrength::mc_Compatible
							, SSL_SIGN_ECDSA_SECP521R1_SHA512
							, {SSL_GROUP_SECP521R1, SSL_GROUP_SECP384R1, SSL_GROUP_X25519, SSL_GROUP_SECP256R1}
							, SSL_GROUP_SECP384R1
						}
						,
						{
							"NoLocalKeyMinimum128"
							, {}
							, EStrength::mc_EquivalentSymmetric128bit
							, SSL_SIGN_ECDSA_SECP256R1_SHA256
							, {SSL_GROUP_X25519, SSL_GROUP_SECP256R1, SSL_GROUP_SECP384R1, SSL_GROUP_SECP521R1}
							, SSL_GROUP_X25519
						}
						,
						{
							"NoLocalKeyMinimum192"
							, {}
							, EStrength::mc_EquivalentSymmetric192bit
							, SSL_SIGN_ECDSA_SECP384R1_SHA384
							, {SSL_GROUP_SECP384R1, SSL_GROUP_SECP521R1}
							, SSL_GROUP_SECP384R1
						}
						,
						{
							"NoLocalKeyMinimum256"
							, {}
							, EStrength::mc_EquivalentSymmetric256bit
							, SSL_SIGN_ECDSA_SECP521R1_SHA512
							, {SSL_GROUP_SECP521R1}
							, SSL_GROUP_SECP521R1
						}
					}
				;

				for (auto const &Case : PreferenceCases)
				{
					DMibTestPath(Case.m_pName);

					for (auto Protocol : {CSSLSettings::EProtocol_TLS_1_2, CSSLSettings::EProtocol_TLS_1_3})
					{
						DMibTestPath(Protocol == CSSLSettings::EProtocol_TLS_1_2 ? "TLS12" : "TLS13");

						auto Settings = Case.m_Settings;
						Settings.m_Protocol = Protocol;
						Settings.m_MinimumCryptoStrength = Case.m_Minimum;

						auto Blocking = fg_BlockingActor();
						auto Hello = co_await
							(
								g_Dispatch(Blocking) / [Settings = fg_Move(Settings)]
								{
									return fs_ConfiguredClientHello(Settings);
								}
							)
						;

						auto Groups = fs_ClientHelloIDs(Hello, TLSEXT_TYPE_supported_groups);

						NContainer::TCVector<uint16> ExpectedGroups;
						if (Protocol == CSSLSettings::EProtocol_TLS_1_3)
						{
							ExpectedGroups.f_InsertLast(SSL_GROUP_MLKEM1024);
							if (Case.m_Minimum != EStrength::mc_EquivalentSymmetric256bit)
							{
								ExpectedGroups.f_InsertLast(SSL_GROUP_X25519_MLKEM768);
								if (Case.m_Groups[0] != SSL_GROUP_SECP521R1)
									fg_Swap(ExpectedGroups[0], ExpectedGroups[1]);
							}
						}

						for (auto Group : Case.m_Groups)
							ExpectedGroups.f_InsertLast(Group);

						DMibAssert(Groups.f_GetLen(), ==, ExpectedGroups.f_GetLen());
						for (umint iGroup = 0; iGroup < Groups.f_GetLen(); ++iGroup)
						{
							DMibTestPath("Group {}"_f << iGroup);

							DMibExpect(Groups[iGroup], ==, ExpectedGroups[iGroup]);
						}

						if (Protocol == CSSLSettings::EProtocol_TLS_1_3)
						{
							auto Shares = fs_ClientHelloIDs(Hello, TLSEXT_TYPE_key_share);

							DMibAssert(Shares.f_GetLen(), ==, umint(2));
							DMibExpect(Shares[0], ==, uint16(Case.m_Minimum == EStrength::mc_EquivalentSymmetric256bit ? SSL_GROUP_MLKEM1024 : SSL_GROUP_X25519_MLKEM768));
							DMibExpect(Shares[1], ==, Case.m_InitialShare);
						}

						auto Algorithms = fs_ClientHelloIDs(Hello, TLSEXT_TYPE_signature_algorithms);

						DMibAssertFalse(Algorithms.f_IsEmpty());
						DMibExpect(Algorithms[0], ==, Case.m_First);
						for (auto Algorithm : Algorithms)
						{
							DMibTestPath("{}"_f << Algorithm);

							auto *pDigest = SSL_get_signature_algorithm_digest(Algorithm);
							DMibAssertTrue(pDigest != nullptr);
							DMibExpect(uint16(EVP_MD_size(pDigest) * 4), >=, uint16(Case.m_Minimum));
						}
					}
				}

				co_return {};
			};

			DMibTestCategory("CipherFiltering")
			{
				DMibExpectExceptionType(fs_ClientHello(257), CExceptionCryptography);

				struct COfferCase
				{
					ch8 const *m_pName;
					uint32 m_Minimum;
					bool m_bConfigurePolicy;
				};

				COfferCase Offers[] =
					{
						// malterlib-format table
						  {"Default",      0, false}
						, {"Compatible",   0, true}
						, {"Minimum128", 128, true}
						, {"Minimum192", 192, true}
						, {"Minimum256", 256, true}
					}
				;

				for (auto const &Offer : Offers)
				{
					DMibTestPath(Offer.m_pName);

					auto Hello = fs_ClientHello(Offer.m_Minimum, Offer.m_bConfigurePolicy);
					auto Offset = fs_CipherOffset(Hello);
					umint CipherBytes = (umint(Hello[Offset]) << 8) + Hello[Offset + 1];

					NContainer::TCVector<uint16> Offered;
					for (umint iByte = 0; iByte < CipherBytes; iByte += 2)
						Offered.f_InsertLast(uint16((uint16(Hello[Offset + 2 + iByte]) << 8) + Hello[Offset + 3 + iByte]));

					NContainer::TCVector<uint16> Expected = {0x1302, 0x1303};
					if (Offer.m_Minimum <= 128)
						Expected.f_InsertLast(0x1301);

					DMibAssert(Offered.f_GetLen(), ==, Expected.f_GetLen());
					for (umint iCipher = 0; iCipher < Expected.f_GetLen(); ++iCipher)
					{
						DMibTestPath("Cipher {}"_f << iCipher);
						DMibExpect(Offered[iCipher], ==, Expected[iCipher]);
					}
				}

				for (bool bStrict : {false, true})
				{
					DMibTestPath(bStrict ? "StrictServer" : "CompatibleServer");

					fs_CheckServerCipherFilter(CompatibleServer, bStrict);
				}
			};

			DMibTestCategory("InitialKeyShare") -> TCFuture<void>
			{
				using namespace NCryptography::NBoringSSL;

				EStrength Minimums[] =
					{
						EStrength::mc_Compatible
						, EStrength::mc_EquivalentSymmetric128bit
						, EStrength::mc_EquivalentSymmetric192bit
						, EStrength::mc_EquivalentSymmetric256bit
					}
				;
				uint16_t Groups[] = {SSL_GROUP_SECP384R1, SSL_GROUP_X25519, SSL_GROUP_SECP384R1, SSL_GROUP_SECP521R1};

				for (umint iMinimum = 0; iMinimum < fg_ArraySize(Minimums); ++iMinimum)
				{
					DMibTestPath("{}"_f << uint16(Minimums[iMinimum]));

					CSSLSettings Settings;
					Settings.m_Protocol = CSSLSettings::EProtocol_TLS_1_3;
					Settings.m_MinimumCryptoStrength = Minimums[iMinimum];

					auto Blocking = fg_BlockingActor();
					auto Hello = co_await
						(
							g_Dispatch(Blocking) / [Settings = fg_Move(Settings)]
							{
								return fs_ConfiguredClientHello(Settings);
							}
						)
					;

					fs_CheckInitialKeyShare(StrongServer, Hello, Groups[iMinimum]);
				}

				co_return {};
			};

			DMibTestCategory("SelectedGroup") -> TCFuture<void>
			{
				struct CGroupCase
				{
					ch8 const *m_pName;
					EStrength m_Minimum;
					NContainer::TCVector<uint16_t> m_PeerGroups;
					uint16 m_Selected;
					uint16 m_Strength;
				};

				NContainer::TCVector<uint16_t> AllGroups{SSL_GROUP_SECP256R1, SSL_GROUP_SECP521R1, SSL_GROUP_X25519_MLKEM768, SSL_GROUP_MLKEM1024};
				auto Blocking = fg_BlockingActor();

				CGroupCase Cases[] =
					{
						{"OnlyMLKEM1024", EStrength::mc_Compatible, {SSL_GROUP_MLKEM1024}, SSL_GROUP_MLKEM1024, 256}
						, {"OnlyMLKEM1024Minimum256", EStrength::mc_EquivalentSymmetric256bit, {SSL_GROUP_MLKEM1024}, SSL_GROUP_MLKEM1024, 256}
						, {"OnlyX25519MLKEM768", EStrength::mc_Compatible, {SSL_GROUP_X25519_MLKEM768}, SSL_GROUP_X25519_MLKEM768, 192}
						, {"OnlyX25519MLKEM768Minimum192", EStrength::mc_EquivalentSymmetric192bit, {SSL_GROUP_X25519_MLKEM768}, SSL_GROUP_X25519_MLKEM768, 192}
						, {"OnlyCurve", EStrength::mc_Compatible, {SSL_GROUP_X25519}, SSL_GROUP_X25519, 128}
						, {"OnlyCurveMinimum256", EStrength::mc_EquivalentSymmetric256bit, {SSL_GROUP_SECP521R1}, SSL_GROUP_SECP521R1, 256}
						, {"NoMLKEM1024Minimum256", EStrength::mc_EquivalentSymmetric256bit, {SSL_GROUP_X25519_MLKEM768, SSL_GROUP_SECP521R1}, SSL_GROUP_SECP521R1, 256}
					}
				;

				for (auto Type : {CSSLContext::EType_Client, CSSLContext::EType_Server})
				{
					for (auto Protocol : {CSSLSettings::EProtocol_TLS, CSSLSettings::EProtocol_TLS_1_3, CSSLSettings::EProtocol_SSL})
					{
						for (auto const &Case : Cases)
						{
							DMibTestPath("{} Protocol {} {}"_f << (Type == CSSLContext::EType_Client ? "Client" : "Server") << uint32(Protocol) << Case.m_pName);

							CSSLSettings Settings;
							if (Type == CSSLContext::EType_Server)
								Settings = StrongServer;
							else
								Settings.m_CACertificateData = StrongServer.m_PublicCertificateData;

							Settings.m_Protocol = Protocol;
							Settings.m_MinimumCryptoStrength = Case.m_Minimum;

							auto [Group, Strength] = co_await
								(
									g_Dispatch(Blocking) / [Type, Settings = fg_Move(Settings), StrongServer, Groups = Case.m_PeerGroups]
									{
										return fs_ConnectPeer(Type, Settings, StrongServer, Groups);
									}
								)
							;

							DMibExpect(Group, ==, Case.m_Selected);
							DMibExpect(Strength, ==, Case.m_Strength);
						}
					}
				}

				// The strength of the certificate decides between the post-quantum groups, also when the peer prefers a curve
				for (bool bStrong : {false, true})
				{
					DMibTestPath(bStrong ? "StrongCertificate" : "CompatibleCertificate");

					auto [Group, Strength] = co_await
						(
							g_Dispatch(Blocking) / [Settings = bStrong ? StrongServer : CompatibleServer, AllGroups]
							{
								return fs_ConnectPeer(CSSLContext::EType_Server, Settings, {}, AllGroups);
							}
						)
					;

					DMibExpect(Group, ==, uint16(bStrong ? SSL_GROUP_MLKEM1024 : SSL_GROUP_X25519_MLKEM768));
					DMibExpect(Strength, ==, uint16(bStrong ? 256 : 192));
				}

				co_return {};
			};

			DMibTestCategory("RetryForPreferredGroup") -> TCFuture<void>
			{
				// The certificate makes the server prefer ML-KEM-1024, which the client allows but sends no key share for
				CSSLSettings Client;
				Client.m_CACertificateData = StrongServer.m_PublicCertificateData;

				co_await fs_CheckConnection(fg_Move(Client), StrongServer, "TLSv1.3", 256, true);

				co_return {};
			};

			DMibTestCategory("ProtocolMismatch") -> TCFuture<void>
			{
				for (bool bClientTLS13 : {false, true})
				{
					DMibTestPath(bClientTLS13 ? "TLS13Client" : "TLS12Client");

					auto Server = CompatibleServer;
					Server.m_Protocol = bClientTLS13 ? CSSLSettings::EProtocol_TLS_1_2 : CSSLSettings::EProtocol_TLS_1_3;

					CSSLSettings Client;
					Client.m_Protocol = bClientTLS13 ? CSSLSettings::EProtocol_TLS_1_3 : CSSLSettings::EProtocol_TLS_1_2;
					Client.m_CACertificateData = Server.m_PublicCertificateData;

					co_await fs_ExpectHandshakeFailure(fg_Move(Client), fg_Move(Server));
				}

				co_return {};
			};

			DMibTestCategory("RSAChainStrength")
			{
				struct CRSAKeyCase
				{
					int m_Bits;
					EStrength m_Minimum;
					bool m_bAccepted;
				};

				CRSAKeyCase Keys[] =
					{
						{6789, EStrength::mc_EquivalentSymmetric128bit, false}
						, {6790, EStrength::mc_EquivalentSymmetric128bit, true}
						, {8192, EStrength::mc_EquivalentSymmetric192bit, false}
						, {16384, EStrength::mc_EquivalentSymmetric256bit, false}
					}
				;

				for (auto const &Key : Keys)
				{
					DMibTestPath("{}"_f << Key.m_Bits);

					auto Server = StrongServer;
					Server.m_CACertificateData = fs_RSAChainCertificate(StrongServer, Key.m_Bits);
					Server.m_MinimumCryptoStrength = Key.m_Minimum;

					if (Key.m_bAccepted)
						DMibExpectNoException(CSSLContext(CSSLContext::EType_Server, Server));
					else
						DMibExpectExceptionType(CSSLContext(CSSLContext::EType_Server, Server), CExceptionCryptography);
				}
			};

			DMibTestCategory("WeakLocalKey")
			{
				auto Server = CompatibleServer;
				Server.m_MinimumCryptoStrength = EStrength::mc_EquivalentSymmetric256bit;

				DMibExpectExceptionType(CSSLContext(CSSLContext::EType_Server, Server), CExceptionCryptography);
			};

			DMibTestCategory("UnsupportedKeyExchangeFlag")
			{
				auto Settings = CompatibleServer;
				Settings.m_VerificationFlags |= CSSLSettings::EVerificationFlag_DisallowEllipticCurveDHKeyExchange;

				DMibExpectExceptionType(CSSLContext(CSSLContext::EType_Server, Settings), CExceptionCryptography);
			};

			DMibTestCategory("RootSelfSignature") -> TCFuture<void>
			{
				auto Root = fs_Settings("Trusted root", true, true, EDigestType_SHA256);
				auto Credentials = fs_SignedSettings(Root, "Strong leaf", true, false);

				for (auto Protocol : {CSSLSettings::EProtocol_TLS_1_2, CSSLSettings::EProtocol_TLS_1_3})
				{
					DMibTestPath(Protocol == CSSLSettings::EProtocol_TLS_1_2 ? "TLS12" : "TLS13");

					auto Server = Credentials;
					Server.m_Protocol = Protocol;
					Server.m_MinimumCryptoStrength = EStrength::mc_EquivalentSymmetric256bit;

					CSSLSettings Client;
					Client.m_Protocol = Protocol;
					Client.m_MinimumCryptoStrength = Server.m_MinimumCryptoStrength;
					Client.m_CACertificateData = Root.m_PublicCertificateData;

					co_await fs_CheckConnection(fg_Move(Client), fg_Move(Server), Protocol == CSSLSettings::EProtocol_TLS_1_2 ? "TLSv1.2" : "TLSv1.3", 256, false);
				}

				CSSLSettings UntrustedClient;
				UntrustedClient.m_MinimumCryptoStrength = EStrength::mc_EquivalentSymmetric256bit;
				UntrustedClient.m_VerificationFlags = CSSLSettings::EVerificationFlag_IgnoreTrustFailures | CSSLSettings::EVerificationFlag_IgnoreVerificationFailures;

				co_await fs_ExpectHandshakeFailure(fg_Move(UntrustedClient), fs_Settings("Untrusted self-signed leaf", true, false, EDigestType_SHA256));

				co_return {};
			};

			DMibTestCategory("PeerClosesDuringHandshake") -> TCFuture<void>
			{
				CSSLSettings Client;
				Client.m_MinimumCryptoStrength = EStrength::mc_EquivalentSymmetric256bit;

				// A plain TCP listener without an accept callback closes before a TLS handshake can complete.
				co_await fs_ExpectConnectionFailure(fg_Move(Client), {});

				co_return {};
			};

			DMibTestCategory("PeerStrength") -> TCFuture<void>
			{
				auto Root = fs_Settings("Peer strength root", true, true);

				for (bool bWeakKey : {false, true})
				{
					DMibTestPath(bWeakKey ? "WeakKey" : "WeakSignatureHash");

					auto Server = fs_SignedSettings(Root, "Peer strength leaf", !bWeakKey, false, bWeakKey ? EDigestType_SHA512 : EDigestType_SHA256);

					CSSLSettings Client;
					Client.m_MinimumCryptoStrength = EStrength::mc_EquivalentSymmetric256bit;
					Client.m_CACertificateData = Root.m_PublicCertificateData;
					Client.m_VerificationFlags |= CSSLSettings::EVerificationFlag_IgnoreTrustFailures | CSSLSettings::EVerificationFlag_IgnoreVerificationFailures;

					co_await fs_ExpectHandshakeFailure(fg_Move(Client), fg_Move(Server));
				}

				co_return {};
			};

			DMibTestCategory("CertificateChain") -> TCFuture<void>
			{
				for (bool bWeakRoot : {false, true})
				{
					DMibTestPath(bWeakRoot ? "WeakRoot" : "WeakIntermediate");

					auto Root = fs_Settings("Root", !bWeakRoot, true);
					auto Intermediate = fs_SignedSettings(Root, "Intermediate", bWeakRoot, true);
					auto Server = fs_SignedSettings(Intermediate, "Server", true, false);

					CSSLSettings Client;
					Client.m_CACertificateData = Root.m_PublicCertificateData;
					Client.m_MinimumCryptoStrength = EStrength::mc_EquivalentSymmetric256bit;

					co_await fs_ExpectHandshakeFailure(fg_Move(Client), fg_Move(Server));
				}

				co_return {};
			};

			co_return {};
		};
	}

	NContainer::CByteVector CTLSVersions_Tests::fsp_ClientHello(uint32 _MinimumBits, bool _bConfigurePolicy)
	{
		using namespace NCryptography::NBoringSSL;

		bssl::UniquePtr<SSL_CTX> pContext(SSL_CTX_new(TLS_client_method()));
		if
		(
			!pContext
			|| !SSL_CTX_set_min_proto_version(pContext.get(), TLS1_3_VERSION)
			|| !SSL_CTX_set_max_proto_version(pContext.get(), TLS1_3_VERSION)
			|| (_bConfigurePolicy && !SSL_CTX_set_tls13_cipher_policy(pContext.get(), _MinimumBits, 1))
		)
		{
			DMibErrorCryptography(fg_GetExceptionStr("Could not prepare TLS client fixture"));
		}

		// Match the TLS 1.3 default cipher order for hardware-accelerated AES on every host.
		static constexpr uint16 c_Ciphers[] = {SSL_CIPHER_AES_256_GCM_SHA384, SSL_CIPHER_AES_128_GCM_SHA256, SSL_CIPHER_CHACHA20_POLY1305_SHA256};
		if (!SSL_CTX_set1_tls13_ciphers(pContext.get(), c_Ciphers, nullptr, fg_ArraySize(c_Ciphers)))
			DMibErrorCryptography(fg_GetExceptionStr("Could not set TLS 1.3 ciphers of the client fixture"));

		bssl::UniquePtr<SSL> pConnection(SSL_new(pContext.get()));
		bssl::UniquePtr<BIO> pRead(BIO_new(BIO_s_mem()));
		bssl::UniquePtr<BIO> pWrite(BIO_new(BIO_s_mem()));
		if (!pConnection || !pRead || !pWrite)
			DMibErrorCryptography(fg_GetExceptionStr("Could not allocate TLS fixture"));

		auto *pWriteBIO = pWrite.get();
		SSL_set_bio(pConnection.get(), pRead.release(), pWrite.release());
		SSL_set_connect_state(pConnection.get());

		ERR_clear_error();
		auto Result = SSL_connect(pConnection.get());
		if (Result >= 0 || SSL_get_error(pConnection.get(), Result) != SSL_ERROR_WANT_READ)
			DMibErrorCryptography(fg_GetExceptionStr("Could not generate ClientHello fixture"));

		char *pData = nullptr;
		auto Length = BIO_get_mem_data(pWriteBIO, &pData);
		if (Length < 5 || uint8(pData[0]) != 22)
			DMibError("Expected a TLS handshake record");

		umint RecordLength = (umint(uint8(pData[3])) << 8) + uint8(pData[4]) + 5;
		if (RecordLength > umint(Length))
			DMibError("Incomplete ClientHello fixture");

		NContainer::CByteVector Bytes;
		Bytes.f_SetLen(RecordLength);
		NMemory::fg_MemCopy(Bytes.f_GetArray(), pData, RecordLength);

		return Bytes;
	}

	void CTLSVersions_Tests::fsp_CheckServerCipherFilter(CSSLSettings const &_Credentials, bool _bStrict)
	{
		using namespace NCryptography::NBoringSSL;

		bssl::UniquePtr<SSL_CTX> pContext(SSL_CTX_new(TLS_server_method()));
		if
		(
			!pContext
			|| !SSL_CTX_set_min_proto_version(pContext.get(), TLS1_3_VERSION)
			|| !SSL_CTX_set_max_proto_version(pContext.get(), TLS1_3_VERSION)
			|| !SSL_CTX_set_tls13_cipher_policy(pContext.get(), _bStrict ? 256 : 0, 1)
		)
		{
			DMibErrorCryptography(fg_GetExceptionStr("Could not prepare TLS server fixture"));
		}

		bssl::UniquePtr<X509> pCertificate(fg_LoadCertificate(_Credentials.m_PublicCertificateData));
		bssl::UniquePtr<EVP_PKEY> pKey(fg_LoadPrivateKey(_Credentials.m_PrivateKeyData));
		if (!SSL_CTX_use_certificate(pContext.get(), pCertificate.get()) || !SSL_CTX_use_PrivateKey(pContext.get(), pKey.get()))
			DMibErrorCryptography(fg_GetExceptionStr("Could not install TLS fixture credentials"));

		bssl::UniquePtr<SSL> pConnection(SSL_new(pContext.get()));
		bssl::UniquePtr<BIO> pRead(BIO_new(BIO_s_mem()));
		bssl::UniquePtr<BIO> pWrite(BIO_new(BIO_s_mem()));
		if (!pConnection || !pRead || !pWrite)
			DMibErrorCryptography(fg_GetExceptionStr("Could not allocate TLS fixture"));

		auto Hello = fs_AES128OnlyHello();
		if (BIO_write(pRead.get(), Hello.f_GetArray(), int(Hello.f_GetLen())) != int(Hello.f_GetLen()))
			DMibErrorCryptography(fg_GetExceptionStr("Could not feed ClientHello fixture"));

		SSL_set_bio(pConnection.get(), pRead.release(), pWrite.release());
		SSL_set_accept_state(pConnection.get());

		ERR_clear_error();
		auto Result = SSL_accept(pConnection.get());
		auto Error = SSL_get_error(pConnection.get(), Result);
		auto Reason = ERR_GET_REASON(ERR_peek_last_error());
		auto Details = fg_GetErrors();

		if (_bStrict)
		{
			DMibExpect(Error, ==, SSL_ERROR_SSL)(Details);
			DMibExpect(Reason, ==, SSL_R_NO_SHARED_CIPHER)(Details);
		}
		else
		{
			DMibExpect(Error, ==, SSL_ERROR_WANT_READ)(Details);

			auto *pCipher = SSL_get_pending_cipher(pConnection.get());
			DMibAssertTrue(pCipher != nullptr);
			DMibExpect(SSL_CIPHER_get_bits(pCipher, nullptr), ==, 128);
		}

		ERR_clear_error();
	}
}

DMibTestRegister(CTLSVersions_Tests, Malterlib::Network);
