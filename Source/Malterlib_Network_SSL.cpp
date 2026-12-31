// Copyright © Unbroken AB
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception

#include "Malterlib_Network_SSL.h"
#include "Malterlib_Network_SSLTransport.h"
#include "Malterlib_Network_Socket.h"
#include <Mib/Core/IoSubSystem>

#include <Mib/Cryptography/BoringSSL>
#include <Mib/Encoding/Base64>

namespace NMib::NNetwork
{
	using namespace NCryptography::NBoringSSL;
	using namespace NCryptography;

	namespace
	{
		struct CSSLLowLevelDataIndex
		{
			CSSLLowLevelDataIndex();

			int m_ExDataIndex = 0;
		};

		CSSLLowLevelDataIndex::CSSLLowLevelDataIndex()
		{
			m_ExDataIndex = SSL_get_ex_new_index(0, (void *)"CSSLConnection Index", nullptr, nullptr, nullptr);
		}

		constinit NStorage::TCAggregate<CSSLLowLevelDataIndex> g_SSLLowLevelDataIndex = {DAggregateInit};

#if DMibConfig_IoDebug_Enable
		bool fg_SendBatchingEnabled(NMib::NSys::CIoSubSystem *_pIo)
		{
			return NSys::fg_ResolveIoKnob(_pIo->f_SslSendBatching(), DMibConfig_SSLSendBatching != 0);
		}

		bool fg_ZeroCopyEnabled(NMib::NSys::CIoSubSystem *_pIo)
		{
			return NSys::fg_ResolveIoKnob(_pIo->f_SslZeroCopy(), DMibConfig_SSLZeroCopy != 0);
		}

		bool fg_CompletionIoSendEnabled(NMib::NSys::CIoSubSystem *_pIo)
		{
			return NSys::fg_ResolveIoKnob(_pIo->f_SslCompletionIoSend(), DMibConfig_SSLCompletionIoSend != 0);
		}

		bool fg_CompletionIoReceiveEnabled(NMib::NSys::CIoSubSystem *_pIo)
		{
			return NSys::fg_ResolveIoKnob(_pIo->f_SslCompletionIoReceive(), DMibConfig_SSLCompletionIoReceive != 0);
		}
#else
		constexpr bool fg_SendBatchingEnabled(NMib::NSys::CIoSubSystem *_pIo)
		{
			return DMibConfig_SSLSendBatching != 0;
		}

		constexpr bool fg_ZeroCopyEnabled(NMib::NSys::CIoSubSystem *_pIo)
		{
			return DMibConfig_SSLZeroCopy != 0;
		}

		constexpr bool fg_CompletionIoSendEnabled(NMib::NSys::CIoSubSystem *_pIo)
		{
			return DMibConfig_SSLCompletionIoSend != 0;
		}

		constexpr bool fg_CompletionIoReceiveEnabled(NMib::NSys::CIoSubSystem *_pIo)
		{
			return DMibConfig_SSLCompletionIoReceive != 0;
		}
#endif

		uint16 fg_PublicKeyStrength(EVP_PKEY const *_pKey)
		{
			if (!_pKey)
				return 0;

			auto Bits = EVP_PKEY_bits(_pKey);
			switch (EVP_PKEY_id(_pKey))
			{
			case EVP_PKEY_RSA:
			case EVP_PKEY_RSA_PSS:
				// Lenstra / Verheul: keylength.com symmetric-key comparison, standard factoring column and default parameters.
				if (Bits >= 49979)
					return 256;
				if (Bits >= 22089)
					return 192;
				if (Bits >= 6790)
					return 128;
				if (Bits >= 4509)
					return 112;

				return 0;

			case EVP_PKEY_EC:
				if (Bits >= 512)
					return 256;
				if (Bits >= 384)
					return 192;
				if (Bits >= 256)
					return 128;
				if (Bits >= 224)
					return 112;

				return 0;

			case EVP_PKEY_ED25519: return 128;
			default: return 0;
			}
		}

		uint16 fg_DigestSignatureStrength(int _DigestNID)
		{
			auto *pDigest = EVP_get_digestbynid(_DigestNID);

			return pDigest ? uint16(EVP_MD_size(pDigest) * 4) : 0;
		}

		uint16 fg_AlgorithmDigestStrength(X509_ALGOR const *_pAlgorithm)
		{
			if (!_pAlgorithm)
				return 80; // An omitted RSA-PSS hash parameter means SHA-1.

			ASN1_OBJECT const *pObject = nullptr;
			X509_ALGOR_get0(&pObject, nullptr, nullptr, _pAlgorithm);

			return fg_DigestSignatureStrength(OBJ_obj2nid(pObject));
		}

		uint16 fg_CertificateSignatureStrength(X509 *_pCertificate)
		{
			auto SignatureNID = X509_get_signature_nid(_pCertificate);
			if (SignatureNID == NID_ED25519)
				return 128;

			if (SignatureNID != NID_rsassaPss)
			{
				int DigestNID = NID_undef, KeyNID = NID_undef;
				if (!OBJ_find_sigid_algs(SignatureNID, &DigestNID, &KeyNID))
					return 0;

				return fg_DigestSignatureStrength(DigestNID);
			}

			X509_ALGOR const *pAlgorithm = nullptr;
			X509_get0_signature(nullptr, &pAlgorithm, _pCertificate);

			int Type = V_ASN1_UNDEF;
			void const *pValue = nullptr;
			X509_ALGOR_get0(nullptr, &Type, &pValue, pAlgorithm);
			if (Type != V_ASN1_SEQUENCE || !pValue)
				return 0;

			auto *pSequence = static_cast<ASN1_STRING const *>(pValue);
			if (ASN1_STRING_length(pSequence) <= 0)
				return 0;

			auto *pData = ASN1_STRING_get0_data(pSequence);
			auto *pEnd = pData + ASN1_STRING_length(pSequence);
			bssl::UniquePtr<RSA_PSS_PARAMS> pParams(d2i_RSA_PSS_PARAMS(nullptr, &pData, pEnd - pData));
			if (!pParams || pData != pEnd)
				return 0;

			uint16 MaskStrength = 80;
			if (pParams->maskGenAlgorithm)
			{
				ASN1_OBJECT const *pMaskObject = nullptr;
				X509_ALGOR_get0(&pMaskObject, &Type, &pValue, pParams->maskGenAlgorithm);
				if (OBJ_obj2nid(pMaskObject) != NID_mgf1 || Type != V_ASN1_SEQUENCE || !pValue)
					return 0;

				pSequence = static_cast<ASN1_STRING const *>(pValue);
				if (ASN1_STRING_length(pSequence) <= 0)
					return 0;

				pData = ASN1_STRING_get0_data(pSequence);
				pEnd = pData + ASN1_STRING_length(pSequence);
				bssl::UniquePtr<X509_ALGOR> pMaskHash(d2i_X509_ALGOR(nullptr, &pData, pEnd - pData));
				if (!pMaskHash || pData != pEnd)
					return 0;

				MaskStrength = fg_AlgorithmDigestStrength(pMaskHash.get());
			}

			return fg_Min(fg_AlgorithmDigestStrength(pParams->hashAlgorithm), MaskStrength);
		}

		bool fg_IsSelfIssuedCertificate(X509 *_pCertificate)
		{
			return _pCertificate && X509_check_issued(_pCertificate, _pCertificate) == X509_V_OK;
		}

		bool fg_IsTrustedSelfIssuedRoot(X509_STORE_CTX *_pStoreContext, X509 *_pCertificate)
		{
			if (!fg_IsSelfIssuedCertificate(_pCertificate))
				return false;

			X509 *pIssuer = nullptr;
			auto Result = X509_STORE_CTX_get1_issuer(&pIssuer, _pStoreContext, _pCertificate);
			bssl::UniquePtr<X509> pOwnedIssuer(pIssuer);

			return Result == 1 && X509_cmp(pOwnedIssuer.get(), _pCertificate) == 0;
		}

		// Trust anchors authenticate through their configured keys, not their self-signatures.
		bool fg_CertificateMeetsStrength(X509 *_pCertificate, uint16 _Minimum, bool _bTrustAnchor)
		{
			return _pCertificate && fg_PublicKeyStrength(X509_get0_pubkey(_pCertificate)) >= _Minimum && (_bTrustAnchor || fg_CertificateSignatureStrength(_pCertificate) >= _Minimum);
		}

		SSL_CTX *fg_CreateSSLContext(SSL_METHOD const *_pMethod)
		{
			return SSL_CTX_new(_pMethod);
		}

		int fg_ExDataIndex()
		{
			return g_SSLLowLevelDataIndex->m_ExDataIndex;
		}

		int fg_SSLTransportBioRead(BIO *_pBio, char *_pData, int _nBytes)
		{
			BIO_clear_retry_flags(_pBio);

			auto *pTransport = (CSSLTransport *)BIO_get_data(_pBio);
			if (!pTransport || _nBytes <= 0)
				return 0;

			umint nRead = 0;
			switch (pTransport->f_Read(_pData, (umint)_nBytes, nRead))
			{
			case CSSLTransport::ETransferResult::mc_Data: return (int)nRead;
			case CSSLTransport::ETransferResult::mc_WouldBlock:
				BIO_set_retry_read(_pBio);
				return -1;
			case CSSLTransport::ETransferResult::mc_EndOfStream: return 0;
			case CSSLTransport::ETransferResult::mc_Failed: return -1;
			}

			DMibNeverGetHere;
			return -1;
		}

		int fg_SSLTransportBioWrite(BIO *_pBio, char const *_pData, int _nBytes)
		{
			BIO_clear_retry_flags(_pBio);

			auto *pTransport = (CSSLTransport *)BIO_get_data(_pBio);
			if (!pTransport || _nBytes <= 0)
				return 0;

			umint nWritten = 0;
			switch (pTransport->f_Write(_pData, (umint)_nBytes, nWritten))
			{
			case CSSLTransport::ETransferResult::mc_Data: return (int)nWritten;
			case CSSLTransport::ETransferResult::mc_WouldBlock:
				BIO_set_retry_write(_pBio);
				return -1;
			case CSSLTransport::ETransferResult::mc_EndOfStream:
			case CSSLTransport::ETransferResult::mc_Failed:
				return -1;
			}

			DMibNeverGetHere;
			return -1;
		}

		long fg_SSLTransportBioCtrl(BIO *_pBio, int _Command, long _Argument, void *_pParameter)
		{
			auto *pTransport = (CSSLTransport *)BIO_get_data(_pBio);
			if (!pTransport)
				return 0;

			switch (_Command)
			{
			case BIO_CTRL_FLUSH:
				{
					BIO_clear_retry_flags(_pBio);

					CSSLTransport::ETransferResult Result = pTransport->f_Flush();
					if (Result == CSSLTransport::ETransferResult::mc_WouldBlock)
						BIO_set_retry_write(_pBio);

					return Result == CSSLTransport::ETransferResult::mc_Data ? 1 : -1;
				}
			case BIO_CTRL_PENDING: return (long)pTransport->f_GetPendingRead();
			case BIO_CTRL_WPENDING: return (long)pTransport->f_GetPendingWrite();
			case BIO_CTRL_EOF: return pTransport->f_IsEndOfStream() ? 1 : 0;
			case BIO_CTRL_GET_CLOSE: return 0; // The transport is owned by the socket, never by the BIO
			case BIO_CTRL_SET_CLOSE: return 1;
			}

			return 0;
		}

		// BIOs retain this process-wide method through actors, which are destroyed before aggregate teardown frees it.
		struct CSSLTransportBioMethod
		{
			CSSLTransportBioMethod();
			~CSSLTransportBioMethod();

			BIO_METHOD *m_pMethod = nullptr;
		};

		CSSLTransportBioMethod::CSSLTransportBioMethod()
		{
			m_pMethod = BIO_meth_new(BIO_get_new_index() | BIO_TYPE_SOURCE_SINK, "Malterlib socket transport");
			if (!m_pMethod)
				DMibErrorCryptography("Could not create the TLS transport method");

			BIO_meth_set_read(m_pMethod, fg_SSLTransportBioRead);
			BIO_meth_set_write(m_pMethod, fg_SSLTransportBioWrite);
			BIO_meth_set_ctrl(m_pMethod, fg_SSLTransportBioCtrl);
		}

		CSSLTransportBioMethod::~CSSLTransportBioMethod()
		{
			BIO_meth_free(m_pMethod);
		}

		constinit NStorage::TCAggregate<CSSLTransportBioMethod> g_SSLTransportBioMethod = {DAggregateInit};
	}

	// CSSLContext::CSession methods.
	struct CSSLContext::CSession
	{
		CSession(SSL_CTX *_pContext);
		~CSession();
		SSL *f_GetSSL();

	protected:
		SSL_CTX *mp_pContext;
		SSL *mp_pSSL;
	};

	CSSLContext::CSession::CSession(SSL_CTX *_pContext)
		: mp_pSSL(nullptr)
		, mp_pContext(_pContext)
	{
		fg_RunProtectRegisters
			(
				[&]() -> decltype(auto)
				{
					mp_pSSL = SSL_new(_pContext);
				}
			)
		;
	}

	CSSLContext::CSession::~CSession()
	{
		if (mp_pSSL)
		{
			fg_RunProtectRegisters
				(
					[&]() -> decltype(auto)
					{
						SSL_set_shutdown(mp_pSSL, SSL_RECEIVED_SHUTDOWN | SSL_SENT_SHUTDOWN);
						auto pSession = SSL_get_session(mp_pSSL);
						if (pSession)
							SSL_CTX_remove_session(mp_pContext, pSession);
						SSL_free(mp_pSSL);
					}
				)
			;
		}
	}

	SSL *CSSLContext::CSession::f_GetSSL()
	{
		return mp_pSSL;
	}

	// CSSLContext methods
	struct CSSLContext::CInternal
	{
		CInternal(CSSLContext::EType _Type, CSSLSettings const &_Settings);
		~CInternal();
		bool f_IsServerContext() const;
		bool f_IsClientContext() const;
		NStorage::TCUniquePointer<CSSLContext::CSession> f_CreateSession();
		CSSLContext::EState f_GetState() const;
		void f_ReportInvalidContext(CSSLConnectionResult &_ConnectionResult) const;
		CSSLSettings::EVerificationFlag f_GetVerificationFlags() const;
		CSSLSettings const &f_GetSettings() const;
		static bool fs_VerifyHostname(NStr::CStr const &_Hostname, X509 *_pCertificate);
		static int fs_VerifyCallback(int _PreVerifyOK, X509_STORE_CTX *_pStoreContext);
		static X509_CRL *fs_LoadCRL(NContainer::CByteVector const &_CRLData);

	protected:
		void fp_ProcessSettings();
		bool fp_LoadCertificateAuthority();
		bool fp_LoadPublicCertificate();
		void fp_LoadCRLs();
		void fp_ConfigureAlgorithms(EVP_PKEY const *_pKey);
		bool fp_LoadPrivateKey();
		void fp_VerifyPublicCertAndPrivateKey();
		void fp_LoadTrustedStoreFromOS();

		SSL_CTX *mp_pContext;

		CSSLContext::EType mp_Type;
		CSSLContext::EState mp_State;

		CSSLSettings mp_Settings;
	};

	CSSLContext::CInternal::CInternal(CSSLContext::EType _Type, CSSLSettings const &_Settings)
		: mp_pContext(nullptr)
		, mp_Type(_Type)
		, mp_State(CSSLContext::EState_None)
		, mp_Settings(_Settings)
	{
		fg_RunProtectRegisters
			(
				[&]() -> decltype(auto)
				{
					auto Cleanup = g_OnScopeExit / [&]
						{
							if (mp_pContext)
								SSL_CTX_free(mp_pContext);
						}
					;

					auto Minimum = uint16(mp_Settings.m_MinimumCryptoStrength);
					if (Minimum != 0 && Minimum != 128 && Minimum != 192 && Minimum != 256)
						DMibErrorCryptography("Unsupported minimum cryptographic strength");

					if (mp_Settings.m_Protocol != CSSLSettings::EProtocol_SSL)
					{
						if (f_IsClientContext())
							mp_pContext = fg_CreateSSLContext(TLS_client_method());
						else
							mp_pContext = fg_CreateSSLContext(TLS_server_method());

						auto MinVersion = mp_Settings.m_Protocol == CSSLSettings::EProtocol_TLS_1_3 ? TLS1_3_VERSION : TLS1_2_VERSION;
						ERR_clear_error();
						if (!SSL_CTX_set_min_proto_version(mp_pContext, MinVersion))
							DMibErrorCryptography(fg_GetExceptionStr("Failed to set minimum TLS version"));

						if (mp_Settings.m_Protocol != CSSLSettings::EProtocol_TLS)
						{
							ERR_clear_error();
							if (!SSL_CTX_set_max_proto_version(mp_pContext, MinVersion))
								DMibErrorCryptography(fg_GetExceptionStr("Failed to set maximum TLS version"));
						}
					}
					else
					{
						if (f_IsClientContext())
							mp_pContext = fg_CreateSSLContext(SSLv23_client_method());
						else
							mp_pContext = fg_CreateSSLContext(SSLv23_server_method());
					}

					SSL_CTX_set_app_data(mp_pContext, this);

					ERR_clear_error();
					if (!SSL_CTX_set_tls13_cipher_policy(mp_pContext, Minimum, 1))
						DMibErrorCryptography(fg_GetExceptionStr("Failed to configure TLS 1.3 cipher strength"));

					if (mp_Settings.m_VerificationFlags & CSSLSettings::EVerificationFlag_DisallowEllipticCurveDHKeyExchange)
						DMibErrorCryptography("Disabling elliptic-curve key exchange is not supported by this TLS backend");

					if (Minimum)
					{
						if (mp_Settings.m_Protocol == CSSLSettings::EProtocol_SSL)
						{
							ERR_clear_error();
							if (!SSL_CTX_set_min_proto_version(mp_pContext, TLS1_2_VERSION))
								DMibErrorCryptography(fg_GetExceptionStr("Failed to set the minimum TLS version for cryptographic strength"));
						}
					}

					SSL_CTX_set_default_passwd_cb_userdata(mp_pContext, nullptr);

					// Quiet shutdown sends no close_notify, so a Malterlib peer sees plain EOF; both receive paths treat that as truncation
					SSL_CTX_set_quiet_shutdown(mp_pContext, 1);
					if (!(mp_Settings.m_VerificationFlags & CSSLSettings::EVerificationFlag_AllowInsecureSSLVersions))
						SSL_CTX_set_options(mp_pContext, SSL_OP_NO_SSLv2 | SSL_OP_NO_SSLv3 | SSL_OP_NO_TLSv1 | SSL_OP_NO_TLSv1_1);
					SSL_CTX_set_options(mp_pContext, SSL_OP_CIPHER_SERVER_PREFERENCE | SSL_OP_NO_TICKET);
					SSL_CTX_set_session_cache_mode(mp_pContext, SSL_SESS_CACHE_OFF);

					char const *pCipherList = "AES256+EECDH:CHACHA20:AES128+EECDH:!aNULL:!SHA:!SHA256:!SHA384:!DSS";
					if (Minimum >= 192)
						pCipherList = "AES256+EECDH:CHACHA20:!aNULL:!SHA:!SHA256:!SHA384:!DSS";
					else if (Minimum)
						pCipherList = "AES256+EECDH:CHACHA20:AES128+EECDH:!aNULL:!SHA:!SHA256:!SHA384:!DSS";
					else if (mp_Settings.m_VerificationFlags & CSSLSettings::EVerificationFlag_AllowInsecureCipherSuites)
						pCipherList = "AES256:CHACHA20:AES128:ALL";

					ERR_clear_error();
					if (!SSL_CTX_set_cipher_list(mp_pContext, pCipherList))
						DMibErrorCryptography(fg_GetExceptionStr("Failed to configure TLS cipher preferences"));

					fp_ProcessSettings();
					Cleanup.f_Clear();
				}
			)
		;
	}

	CSSLContext::CInternal::~CInternal()
	{
		fg_RunProtectRegisters
			(
				[&]() -> decltype(auto)
				{
					if (mp_pContext)
						SSL_CTX_free(mp_pContext);
				}
			)
		;
	}

	bool CSSLContext::CInternal::f_IsServerContext() const
	{
		return mp_Type == CSSLContext::EType_Server;
	}

	bool CSSLContext::CInternal::f_IsClientContext() const
	{
		return mp_Type == CSSLContext::EType_Client;
	}

	NStorage::TCUniquePointer<CSSLContext::CSession> CSSLContext::CInternal::f_CreateSession()
	{
		return fg_Construct(mp_pContext);
	}

	CSSLContext::EState CSSLContext::CInternal::f_GetState() const
	{
		return mp_State;
	}

	void CSSLContext::CInternal::f_ReportInvalidContext(CSSLConnectionResult &_ConnectionResult) const
	{
		if (mp_State & CSSLContext::EState_InvalidCertificateAuthorityLocation)
			_ConnectionResult.f_LogMiscError(CSSLConnectionResult::EMiscError_InvalidCertificateAuthorityLocation);

		if (mp_State & CSSLContext::EState_InvalidPublicCertificate)
			_ConnectionResult.f_LogMiscError(CSSLConnectionResult::EMiscError_InvalidPublicCertificate);

		if (mp_State & CSSLContext::EState_InvalidPrivateKey)
			_ConnectionResult.f_LogMiscError(CSSLConnectionResult::EMiscError_InvalidPrivateKey);

		if (mp_State & CSSLContext::EState_CertificatePrivateKeyMisMatch)
			_ConnectionResult.f_LogMiscError(CSSLConnectionResult::EMiscError_CertificatePrivateKeyMisMatch);

		if (mp_State & CSSLContext::EState_InvalidCRLData)
			_ConnectionResult.f_LogMiscError(CSSLConnectionResult::EMiscError_InvalidCRLData);

		if (mp_State & CSSLContext::EState_InvalidCRLPath)
			_ConnectionResult.f_LogMiscError(CSSLConnectionResult::EMiscError_InvalidCRLPath);

		if (mp_State & CSSLContext::EState_InvalidCertificateAuthorityData)
			_ConnectionResult.f_LogMiscError(CSSLConnectionResult::EMiscError_InvalidCertificateAuthorityData);
	}

	CSSLSettings::EVerificationFlag CSSLContext::CInternal::f_GetVerificationFlags() const
	{
		return mp_Settings.m_VerificationFlags;
	}

	CSSLSettings const &CSSLContext::CInternal::f_GetSettings() const
	{
		return mp_Settings;
	}

	bool CSSLContext::CInternal::fs_VerifyHostname(NStr::CStr const &_Hostname, X509 *_pCertificate)
	{
		NContainer::CByteVector CertData = fg_ConvertX509ToBinary(_pCertificate);

		NContainer::TCVector<NStr::CStr> Hostnames = CCertificate::fs_GetCertificateHostnames(CertData);
		for (auto const &CertHostName : Hostnames)
		{
			if (_Hostname.f_CmpNoCase(CertHostName) == 0)
				return true;

			// Alternatively, check for wildcard domain matching.
			if (CertHostName.f_StartsWith("*."))
			{
				aint iFirstPos = CertHostName.f_Find(".");
				aint iLastPos = CertHostName.f_FindReverse(".");
				if (iFirstPos == iLastPos)
					continue;

				aint iSubDomainPos = _Hostname.f_Find(".");
				if (iSubDomainPos == -1 || iSubDomainPos == _Hostname.f_GetLen() - 1)
					continue;

				NStr::CStr NonWildCardPart = CertHostName.f_Extract(2);
				NStr::CStr HostnameAfterSubDomainLevel = _Hostname.f_Extract(iSubDomainPos + 1);

				if (NonWildCardPart.f_CmpNoCase(HostnameAfterSubDomainLevel) == 0)
					return true;
			}
		}

		return false;
	}

	int CSSLContext::CInternal::fs_VerifyCallback(int _PreVerifyOK, X509_STORE_CTX *_pStoreContext)
	{
		int Error = X509_STORE_CTX_get_error(_pStoreContext);
		int Depth = X509_STORE_CTX_get_error_depth(_pStoreContext);

		SSL *pSSL = (SSL *)X509_STORE_CTX_get_ex_data(_pStoreContext, SSL_get_ex_data_X509_STORE_CTX_idx());
		if (!pSSL)
			return 0;

		CSSLConnection *pCSSL = (CSSLConnection *)SSL_get_ex_data(pSSL, fg_ExDataIndex());
		if (!pCSSL)
			return 0;

		// Check for renegotiation and return the original result as we do not support our verification methods
		// for renegotiations yet.
		if (pCSSL->f_Connected())
			return _PreVerifyOK;

		if (_PreVerifyOK == 0)
		{
			if (Error == X509_V_ERR_SUBJECT_ISSUER_MISMATCH || Error == X509_V_ERR_AKID_SKID_MISMATCH || Error == X509_V_ERR_AKID_ISSUER_SERIAL_MISMATCH)
			{
				// Don't log these. And I quote:
				// The presence of rejection messages does not itself imply that anything is wrong: during the normal verify process several rejections may take place.
				// We must handle these because of our use of X509_V_FLAG_CB_ISSUER_CHECK:
				// The X509_V_FLAG_CB_ISSUER_CHECK flag enables debugging of certificate issuer checks.
				// It is not needed unless you are logging certificate verification.
				// If this flag is set then additional status codes will be sent to the verification callback and it must be prepared to handle such cases without assuming they are hard
				// errors.
				return 0;
			}
		}

		CSSLConnectionResult &Result = pCSSL->f_GetConnectionResult();

		auto *pContext = static_cast<CInternal *>(SSL_CTX_get_app_data(SSL_get_SSL_CTX(pSSL)));
		auto Minimum = uint16(pContext->mp_Settings.m_MinimumCryptoStrength);
		if (Minimum)
		{
			auto *pChain = X509_STORE_CTX_get0_chain(_pStoreContext);
			auto nCertificates = sk_X509_num(pChain);
			bool bTrustedRoot = nCertificates && fg_IsTrustedSelfIssuedRoot(_pStoreContext, sk_X509_value(pChain, nCertificates - 1));

			for (umint iCertificate = 0; iCertificate < nCertificates; ++iCertificate)
			{
				if (!fg_CertificateMeetsStrength(sk_X509_value(pChain, iCertificate), Minimum, bTrustedRoot && iCertificate + 1 == nCertificates))
				{
					Result.f_AddSSLError("Peer certificate chain does not meet the minimum cryptographic strength");
					X509_STORE_CTX_set_error(_pStoreContext, X509_V_ERR_APPLICATION_VERIFICATION);

					return 0;
				}
			}
		}

		// Update chain of certificates
		if (!Result.f_HasLoggedCertificateChain())
		{
			auto *pChain = X509_STORE_CTX_get0_chain(_pStoreContext);
			auto nCertsInChain = sk_X509_num(pChain);
			while (nCertsInChain)
			{
				X509 *pCert = sk_X509_value(pChain, nCertsInChain - 1);
				NContainer::CByteVector CertData;
				try
				{
					CertData = fg_ConvertX509ToBinary(pCert);

					Result.f_LogCertificate(nCertsInChain - 1, CertData);
					--nCertsInChain;

					// Check the hostname on the peer certificate
					if (nCertsInChain == 0 && pCSSL->f_GetVerificationFlags() & CSSLSettings::EVerificationFlag_VerifyHostnameMatches)
					{
						if (!fs_VerifyHostname(pCSSL->f_GetHostname(), pCert))
							Result.f_LogMiscError(CSSLConnectionResult::EMiscError_HostnameMisMatch);
					}
				}
				catch (CExceptionCryptography const &_Exception)
				{
					Result.f_LogMiscError(CSSLConnectionResult::EMiscError_InternalError);
					Result.f_AddSSLError(_Exception.f_GetErrorStr());
				}
			}
		}

		if (_PreVerifyOK == 0)
			Result.f_LogError(Depth, Error);

		return 1;
	}

	X509_CRL *CSSLContext::CInternal::fs_LoadCRL(NContainer::CByteVector const &_CRLData)
	{
		ERR_clear_error();
		BIO *pMemoryBio = BIO_new_mem_buf(const_cast<void *>(static_cast<void const *>(_CRLData.f_GetArray())), _CRLData.f_GetLen());
		if (!pMemoryBio)
			DMibErrorCryptography(fg_GetExceptionStr("Error creating BIO"));
		auto Cleanup = g_OnScopeExit / [&]
			{
				BIO_free(pMemoryBio);
			}
		;

		ERR_clear_error();
		X509_CRL *pCRL = PEM_read_bio_X509_CRL(pMemoryBio, nullptr, nullptr, nullptr);
		if (!pCRL)
			DMibErrorCryptography(fg_GetExceptionStr("Error reading x509 certificate revocation list from BIO"));

		return pCRL;
	}

	void CSSLContext::CInternal::fp_ProcessSettings()
	{
		bool bVerifyIssuer = false;
		int VerifyFlags = SSL_VERIFY_PEER;

		if (fp_LoadCertificateAuthority())
		{
			SSL_CTX_set_verify_depth(mp_pContext, mp_Settings.m_VerificationDepth);

			if (mp_Settings.m_VerificationFlags & CSSLSettings::EVerificationFlag_AllowPinnedTrustAnchor)
				X509_STORE_set_flags(SSL_CTX_get_cert_store(mp_pContext), X509_V_FLAG_PINNED_TRUST_ANCHOR);

			if (f_IsServerContext())
			{
				if (!(mp_Settings.m_VerificationFlags & CSSLSettings::EVerificationFlag_AllowMissingPeerCertificate))
					VerifyFlags |= SSL_VERIFY_FAIL_IF_NO_PEER_CERT;
			}
			else if (f_IsClientContext())
				bVerifyIssuer = true;
		}
		else if (f_IsClientContext() && mp_Settings.m_VerificationFlags & CSSLSettings::EVerificationFlag_UseOSStoreIfNoCASpecified)
		{
			fp_LoadTrustedStoreFromOS();
			bVerifyIssuer = true;
		}

		if (f_IsClientContext())
		{
			unsigned long ClientFlags = 0;
			if (bVerifyIssuer)
				ClientFlags |= X509_V_FLAG_CHECK_SS_SIGNATURE | X509_V_FLAG_CB_ISSUER_CHECK;
			X509_STORE_set_flags(SSL_CTX_get_cert_store(mp_pContext), ClientFlags);
		}

		SSL_CTX_set_verify(mp_pContext, VerifyFlags, fs_VerifyCallback);

		auto Minimum = uint16(mp_Settings.m_MinimumCryptoStrength);

		bool bVerifyCertAndKey = false;
		if (fp_LoadPublicCertificate())
			bVerifyCertAndKey = true;

		if (fp_LoadPrivateKey())
			bVerifyCertAndKey = true;

		if (bVerifyCertAndKey)
			fp_VerifyPublicCertAndPrivateKey();

		if (Minimum && SSL_CTX_get0_certificate(mp_pContext))
		{
			if (!fg_CertificateMeetsStrength(SSL_CTX_get0_certificate(mp_pContext), Minimum, false))
				DMibErrorCryptography("Local certificate does not meet the minimum cryptographic strength");

			STACK_OF(X509) * pChain = nullptr;
			SSL_CTX_get0_chain_certs(mp_pContext, &pChain);

			for (umint iCertificate = 0; iCertificate < sk_X509_num(pChain); ++iCertificate)
			{
				auto *pCertificate = sk_X509_value(pChain, iCertificate);
				bool bTrustAnchor = iCertificate + 1 == sk_X509_num(pChain) && fg_IsSelfIssuedCertificate(pCertificate);
				if (!fg_CertificateMeetsStrength(pCertificate, Minimum, bTrustAnchor))
					DMibErrorCryptography("Local certificate chain does not meet the minimum cryptographic strength");
			}
		}

		fp_LoadCRLs();
	}

	bool CSSLContext::CInternal::fp_LoadCertificateAuthority()
	{
		bool bUsingCertificateAuthority = false;

		if (!mp_Settings.m_CAStoreLocation.f_IsEmpty())
		{
			X509_STORE *pStore = SSL_CTX_get_cert_store(mp_pContext);

			if (!NFile::CFile::fs_FileExists(mp_Settings.m_CAStoreLocation, NFile::EFileAttrib_Directory))
				DMibErrorCryptography(fg_Format("Certificate store location '{}' does not exist", mp_Settings.m_CAStoreLocation));
			else
			{
				NContainer::TCVector<NStr::CStr> CertificateFiles = NFile::CFile::fs_FindFiles(mp_Settings.m_CAStoreLocation + "/*", NFile::EFileAttrib_File, false);

				if (CertificateFiles.f_IsEmpty())
					DMibErrorCryptography(fg_Format("No certificates found at location '{}'", mp_Settings.m_CAStoreLocation));

				for (auto iCertificateFile = CertificateFiles.f_GetIterator(); iCertificateFile; ++iCertificateFile)
				{
					NContainer::CByteVector CertificateData = NFile::CFile::fs_ReadFile(*iCertificateFile);
					if (CertificateData.f_IsEmpty())
						continue;

					bUsingCertificateAuthority = true;

					X509 *pCertificate = fg_LoadCertificate(CertificateData);
					auto Cleanup0 = g_OnScopeExit / [&]
						{
							X509_free(pCertificate);
						}
					;

					ERR_clear_error();
					if (!X509_STORE_add_cert(pStore, pCertificate))
						DMibErrorCryptography(fg_GetExceptionStr(fg_Format("Failed to add certificate '{}' to store", *iCertificateFile)));
				}

				if (!bUsingCertificateAuthority)
					DMibErrorCryptography(fg_Format("No certificates found at location '{}'", mp_Settings.m_CAStoreLocation));
			}
		}

		if (!mp_Settings.m_CACertificateData.f_IsEmpty())
		{
			X509_STORE *pStore = SSL_CTX_get_cert_store(mp_pContext);
			X509 *pCertificate = fg_LoadCertificate(mp_Settings.m_CACertificateData);
			auto Cleanup0 = g_OnScopeExit / [&]
				{
					X509_free(pCertificate);
				}
			;

			ERR_clear_error();
			if (!X509_STORE_add_cert(pStore, pCertificate))
				DMibErrorCryptography(fg_GetExceptionStr("Failed to add certificate '{}' to store"));

			ERR_clear_error();
			if (!SSL_CTX_add1_chain_cert(mp_pContext, pCertificate))
				DMibErrorCryptography(fg_GetExceptionStr("Failed to add certificate '{}' to certificate chain"));

			bUsingCertificateAuthority = true;
		}

		return bUsingCertificateAuthority;
	}

	bool CSSLContext::CInternal::fp_LoadPublicCertificate()
	{
		if (mp_Settings.m_PublicCertificateData.f_IsEmpty())
			return false;

		X509 *pCertificate = fg_LoadCertificate(mp_Settings.m_PublicCertificateData);
		auto Cleanup0 = g_OnScopeExit / [&]
			{
				X509_free(pCertificate);
			}
		;

		ERR_clear_error();
		if (SSL_CTX_use_certificate(mp_pContext, pCertificate) <= 0)
			DMibErrorCryptography(fg_GetExceptionStr("Failed to add certificate '{}' to store"));

		return true;
	}

	void CSSLContext::CInternal::fp_LoadCRLs()
	{
		if (!mp_Settings.m_CRLData.f_IsEmpty())
		{
			ERR_clear_error();
			X509_STORE *pStore = SSL_CTX_get_cert_store(mp_pContext);
			if (!pStore)
				DMibErrorCryptography(fg_GetExceptionStr("Failed to get cert store"));

			X509_CRL *pCRL = fs_LoadCRL(mp_Settings.m_CRLData);

			auto Cleanup = g_OnScopeExit / [&]
				{
					X509_CRL_free(pCRL);
				}
			;

			ERR_clear_error();
			if (!X509_STORE_add_crl(pStore, pCRL))
				DMibErrorCryptography(fg_GetExceptionStr("Failed to add certificate revocation list to store"));

			ERR_clear_error();
			if (!X509_STORE_set_flags(pStore, X509_V_FLAG_CRL_CHECK | X509_V_FLAG_CRL_CHECK_ALL))
				DMibErrorCryptography(fg_GetExceptionStr("Failed to set store flags"));
		}

		if (!mp_Settings.m_PathToCRLs.f_IsEmpty())
		{
			ERR_clear_error();
			X509_STORE *pStore = SSL_CTX_get_cert_store(mp_pContext);
			if (!pStore)
				DMibErrorCryptography(fg_GetExceptionStr("Failed to get cert store"));

			if (!NFile::CFile::fs_FileExists(mp_Settings.m_PathToCRLs, NFile::EFileAttrib_Directory))
				DMibErrorCryptography(fg_Format("CRL path '{}' does not exist", mp_Settings.m_PathToCRLs));

			NContainer::TCVector<NStr::CStr> RevocationListFiles = NFile::CFile::fs_FindFiles(mp_Settings.m_PathToCRLs + "/*", NFile::EFileAttrib_File, false);

			bool bAdded = false;
			for (auto iCRLFile = RevocationListFiles.f_GetIterator(); iCRLFile; ++iCRLFile)
			{
				NContainer::CByteVector RevocationListData = NFile::CFile::fs_ReadFile(*iCRLFile);
				if (RevocationListData.f_IsEmpty())
					continue;

				X509_CRL *pCRL = fs_LoadCRL(RevocationListData);
				auto Cleanup = g_OnScopeExit / [&]
					{
						X509_CRL_free(pCRL);
					}
				;

				ERR_clear_error();
				if (!X509_STORE_add_crl(pStore, pCRL))
					DMibErrorCryptography(fg_GetExceptionStr("Failed to add certificate revocation list to store"));
				bAdded = true;
			}

			if (bAdded)
				X509_STORE_set_flags(pStore, X509_V_FLAG_CRL_CHECK | X509_V_FLAG_CRL_CHECK_ALL);
		}
	}

	void CSSLContext::CInternal::fp_ConfigureAlgorithms(EVP_PKEY const *_pKey)
	{
		static uint16_t const s_DefaultAlgos[] =
			{
				SSL_SIGN_ECDSA_SECP521R1_SHA512
				, SSL_SIGN_RSA_PSS_SHA512
				, SSL_SIGN_RSA_PKCS1_SHA512
				, SSL_SIGN_ECDSA_SECP384R1_SHA384
				, SSL_SIGN_RSA_PSS_SHA384
				, SSL_SIGN_RSA_PKCS1_SHA384
				, SSL_SIGN_ECDSA_SECP256R1_SHA256
				, SSL_SIGN_RSA_PSS_SHA256
				, SSL_SIGN_RSA_PKCS1_SHA256
			}
		;

		uint16 StrengthOrder[] = {256, 192, 128};
		auto Minimum = uint16(mp_Settings.m_MinimumCryptoStrength);
		auto PreferredStrength = Minimum ? Minimum : uint16(256);
		if (_pKey)
			PreferredStrength = fg_PublicKeyStrength(_pKey);

		if (PreferredStrength <= 128)
			fg_Swap(StrengthOrder[0], StrengthOrder[2]);
		else if (PreferredStrength <= 192)
			fg_Swap(StrengthOrder[0], StrengthOrder[1]);

		struct CGroup
		{
			uint16 m_Strength;
			uint16_t m_ID;
		};

		static constexpr CGroup c_PostQuantumGroups[] =
			{
				// malterlib-format table
				  {256, SSL_GROUP_MLKEM1024}
				, {192, SSL_GROUP_X25519_MLKEM768}
			}
		;
		static constexpr CGroup c_Groups[] =
			{
				// malterlib-format table
				  {256, SSL_GROUP_SECP521R1}
				, {192, SSL_GROUP_SECP384R1}
				, {128, SSL_GROUP_X25519}
				, {128, SSL_GROUP_SECP256R1}
			}
		;
		NContainer::TCVector<uint16_t> AllowedGroups;
		NContainer::TCVector<uint16_t> AllowedAlgorithms;

		auto fAllowGroups = [&](auto const &_Groups)
			{
				for (auto Strength : StrengthOrder)
				{
					for (auto const &Group : _Groups)
					{
						if (Group.m_Strength == Strength && Strength >= Minimum)
							AllowedGroups.f_InsertLast(Group.m_ID);
					}
				}
			}
		;

		// Post-quantum groups of any strength come before elliptic curves
		if (mp_Settings.m_Protocol != CSSLSettings::EProtocol_TLS_1_2)
			fAllowGroups(c_PostQuantumGroups);

		fAllowGroups(c_Groups);

		for (auto Strength : StrengthOrder)
		{
			if (Strength < Minimum)
				continue;

			for (auto Algorithm : s_DefaultAlgos)
			{
				auto *pDigest = SSL_get_signature_algorithm_digest(Algorithm);
				if (pDigest && uint16(EVP_MD_size(pDigest) * 4) == Strength)
					AllowedAlgorithms.f_InsertLast(Algorithm);
			}
		}

		ERR_clear_error();
		if (!SSL_CTX_set1_group_ids(mp_pContext, AllowedGroups.f_GetArray(), AllowedGroups.f_GetLen()))
			DMibErrorCryptography(fg_GetExceptionStr("Failed to set supported TLS groups"));

		auto *pAlgos = AllowedAlgorithms.f_GetArray();
		auto nAlgos = AllowedAlgorithms.f_GetLen();

		ERR_clear_error();
		if (!SSL_CTX_set_signing_algorithm_prefs(mp_pContext, pAlgos, nAlgos))
			DMibErrorCryptography(fg_GetExceptionStr("Failed to set preferred signing algorithms on ssl context"));

		ERR_clear_error();
		if (!SSL_CTX_set_verify_algorithm_prefs(mp_pContext, pAlgos, nAlgos))
			DMibErrorCryptography(fg_GetExceptionStr("Failed to set preferred verify algorithms on ssl context"));
	}

	bool CSSLContext::CInternal::fp_LoadPrivateKey()
	{
		if (mp_Settings.m_PrivateKeyData.f_IsEmpty())
		{
			fp_ConfigureAlgorithms(nullptr);

			return false;
		}

		EVP_PKEY *pKey = fg_LoadPrivateKey(mp_Settings.m_PrivateKeyData);
		auto Cleanup = g_OnScopeExit / [&]
			{
				EVP_PKEY_free(pKey);
			}
		;

		auto Minimum = uint16(mp_Settings.m_MinimumCryptoStrength);
		if (Minimum && fg_PublicKeyStrength(pKey) < Minimum)
			DMibErrorCryptography("Local private key does not meet the minimum cryptographic strength");

		fp_ConfigureAlgorithms(pKey);

		ERR_clear_error();
		if (SSL_CTX_use_PrivateKey(mp_pContext, pKey) <= 0)
			DMibErrorCryptography(fg_GetExceptionStr("Failed to use private key in SSL context"));

		return true;
	}

	void CSSLContext::CInternal::fp_VerifyPublicCertAndPrivateKey()
	{
		ERR_clear_error();
		if (!SSL_CTX_check_private_key(mp_pContext))
			DMibErrorCryptography(fg_GetExceptionStr("Certificate private and public key verfication failed"));
	}

	void CSSLContext::CInternal::fp_LoadTrustedStoreFromOS()
	{
		CCertificate::fs_GetSystemCertificates(SSL_CTX_get_cert_store(mp_pContext));
	}

	CSSLContext::CSSLContext(CSSLContext::EType _Type, CSSLSettings const &_Settings)
		: mp_pInternal(nullptr)
	{
		fg_RunProtectRegisters
			(
				[&]() -> decltype(auto)
				{
					mp_pInternal = fg_Construct(_Type, _Settings);
				}
			)
		;
	}

	CSSLContext::~CSSLContext()
	{
		fg_RunProtectRegisters
			(
				[&]() -> decltype(auto)
				{
					mp_pInternal = nullptr;
				}
			)
		;
	}

	NStorage::TCUniquePointer<CSSLContext::CSession> CSSLContext::fp_CreateSession()
	{
		return fg_RunProtectRegisters
			(
				[&]() -> decltype(auto)
				{
					return mp_pInternal->f_CreateSession();
				}
			)
		;
	}

	bool CSSLContext::f_IsValid() const
	{
		return fg_RunProtectRegisters
			(
				[&]() -> decltype(auto)
				{
					return bool(mp_pInternal->f_GetState() == CSSLContext::EState_None);
				}
			)
		;
	}

	void CSSLContext::f_ReportInvalidContext(CSSLConnectionResult &_ConnectionResult) const
	{
		fg_RunProtectRegisters
			(
				[&]() -> decltype(auto)
				{
					mp_pInternal->f_ReportInvalidContext(_ConnectionResult);
				}
			)
		;
	}

	bool CSSLContext::f_IsClientContext() const
	{
		return fg_RunProtectRegisters
			(
				[&]() -> decltype(auto)
				{
					return mp_pInternal->f_IsClientContext();
				}
			)
		;
	}

	bool CSSLContext::f_IsServerContext() const
	{
		return fg_RunProtectRegisters
			(
				[&]() -> decltype(auto)
				{
					return mp_pInternal->f_IsServerContext();
				}
			)
		;
	}

	CSSLSettings::EVerificationFlag CSSLContext::f_GetVerificationFlags() const
	{
		return fg_RunProtectRegisters
			(
				[&]() -> decltype(auto)
				{
					return mp_pInternal->f_GetVerificationFlags();
				}
			)
		;
	}

	CSSLSettings const &CSSLContext::f_GetSettings() const
	{
		return fg_RunProtectRegisters
			(
				[&]() -> decltype(auto)
				{
					return mp_pInternal->f_GetSettings();
				}
			)
		;
	}

	bool CSSLContext::f_CanAskUserToTrustServers() const
	{
		return fg_RunProtectRegisters
			(
				[&]() -> decltype(auto)
				{
					return (f_GetVerificationFlags() & CSSLSettings::EVerificationFlag_UserCanAcceptUntrusted);
				}
			)
		;
	}

	// CSSLConnection methods.
	struct CSSLConnection::CInternal
	{
		CInternal
			(
				CSSLConnection *_pSSL
				, NStorage::TCSharedPointer<CSSLContext> const &_pContext
				, FAuthenticationResultCallback &&_fAuthenticationResultCallback
				, FUserTrustDecisionCallback &&_fUserTrustCallback
				, NStr::CStr const &_Hostname
			)
		;
		~CInternal();
		SSL *f_GetSSL();
		EState f_GetState() const;
		void f_SetState(EState _State);

		bool f_ReceivedShutdown() const;
		bool f_Connected() const;
		void f_SetExpectedConnectionResult(CSSLConnectionResult const &_ExpectedResult);
		void f_GiveSocket(CSocket *_pSocket);
		bool f_HasSocket() const;

		void f_SetSendBatching(bool _bBatching);
		bool f_IsSendBufferFull() const;

		CSocketOperationResult f_FlushPending();
		NCryptography::CHashDigest_SHA256 f_GetSessionKeyDigest();
		uint16 f_GetCipherStrength();
		uint16 f_GetKeyExchangeStrength();
		bool f_UsedHelloRetryRequest();
		NStr::CStr f_GetProtocolVersion();
		bool f_Connect();
		bool f_Accept();
		bool f_Shutdown();
		bool f_BeginSend(void const * &o_pData, umint &o_nBytes, umint &o_iBuffer);
		bool f_IsSendPinned() const;
		bool f_CanBeginSend() const;
		void f_ConsiderSendWindowGrowth();
		smint f_NextBeginSend() const;
		umint f_GetPendingSend() const;
		umint f_GetPendingSendUnpinned() const;

		void f_FailSend(NStr::CStr &&_Error);
		void f_FailReceive(NStr::CStr &&_Error);
		umint f_GetSendDepth() const;
		void f_SetSendDepth(umint _nDepth);
		void f_SetSendWindow(umint _nBytes);
		NStorage::TCSharedPointer<NContainer::CByteVector> f_GetPinnedKeepAlive(umint _iBuffer) const;
		void f_SetCompletionSend(bool _bCompletionSend);
		bool f_IsCompletionSend() const;
		void f_SetCompletionReceive(bool _bCompletionReceive);
		void f_AbortSend(umint _iBuffer);
		void f_SendCompleted(umint _iBuffer, umint _nBytes);
		umint f_GetFillBuffer() const;
		void f_ReleaseSendBuffer(umint _iBuffer);
		void f_AppendCipherSegment(void const *_pData, umint _nBytes, NStorage::TCSharedPointer<CVirtualDestroyBase const> &&_pOwner);
		void f_ClearCipherQueue();
		void f_CompactCipherIfStalled();
		umint f_GetInboundBufferSize() const;
		void f_SetTransferSizeHint(umint _nBytes);

		bool f_TrySealVectored(NSys::CIoSpan const *_pSpans, umint _nSpans, CSocketOperationResult &o_Result);
		CSocketOperationResult f_Send(void const *_pData, umint _nLen);

		bool f_TryOpenInto(void *_pData, umint _nLen, CSocketOperationResult &o_Result);
		CSocketOperationResult f_Receive(void *_pData, umint _nLen);
		bool f_GetHandshakeInProgress() const;
		void f_SetHostname(NStr::CStr const &_Hostname);
		NStr::CStr f_GetHostname() const;
		NStr::CStr f_GetLastError() const;
		CSSLSettings::EVerificationFlag f_GetVerificationFlags() const;
		NMib::NSys::CIoSubSystem *f_GetIo() const;

	protected:
		void fp_AttachTransport();

		bool fp_CheckTransportError(EState _State);
		bool fp_Process(bool _bAccept);
		void fp_ProcessConnection(int _Ret, bool _bConnect, EAuthenticationResult &_ResultForCallback);
		static NStr::CStr fsp_GetErrorString(uint32_t _Error);
		bool fp_GenerateSystemErrors(int _Ret, EAuthenticationResult &_Result, NStr::CStr &_SystemErrors, bool &_bConnectionRefused);

		CSSLConnection *mp_pSSL;
		NStorage::TCSharedPointer<CSSLContext> mp_pContext;
		NMib::NSys::CIoSubSystem *mp_pIo = &NMib::NSys::fg_IoSubSystem();

		NStr::CStr mp_Hostname;
		NStr::CStr mp_LastError;
		EState mp_State;
		FAuthenticationResultCallback mp_fAuthenticationResultCallback;
		FUserTrustDecisionCallback mp_fUserTrustCallback;

		CSSLConnectionResult mp_ExpectedResultCallback;
		NStorage::TCUniquePointer<CSSLContext::CSession> mp_pSession;
		CSSLTransport mp_Transport;
		umint mp_nTransferSizeHint = 0;

		bool mp_bShutdownAfterHeld = false; // Defer terminal state until previously authenticated held plaintext drains.
		bool mp_bReadFailedAfterHeld = false;

		bool mp_bConnected;
		bool mp_bHandshakeInProgress;
		bool mp_bUsingTrustDecision;
	};

	CSSLConnection::CInternal::CInternal
		(
			CSSLConnection *_pSSL
			, NStorage::TCSharedPointer<CSSLContext> const &_pContext
			, FAuthenticationResultCallback &&_fAuthenticationResultCallback
			, FUserTrustDecisionCallback &&_fUserTrustCallback
			, NStr::CStr const &_Hostname
		)
		: mp_pSSL(_pSSL)
		, mp_pSession(mp_pContext->fp_CreateSession())
		, mp_pContext(_pContext)
		, mp_Hostname(_Hostname)
		, mp_State(EState_None)
		, mp_bConnected(false)
		, mp_fAuthenticationResultCallback(fg_Move(_fAuthenticationResultCallback))
		, mp_fUserTrustCallback(fg_Move(_fUserTrustCallback))
		, mp_bHandshakeInProgress(false)
		, mp_bUsingTrustDecision(false)
	{
		fp_AttachTransport();

		if (mp_pContext->f_IsClientContext())
		{
			auto Minimum = mp_pContext->f_GetSettings().m_MinimumCryptoStrength;
			uint16_t PostQuantumGroup = SSL_GROUP_X25519_MLKEM768;
			uint16_t Group = SSL_GROUP_SECP384R1;
			if (Minimum == NCryptography::ECryptoStrength::mc_EquivalentSymmetric128bit)
				Group = SSL_GROUP_X25519;
			else if (Minimum == NCryptography::ECryptoStrength::mc_EquivalentSymmetric256bit)
			{
				PostQuantumGroup = SSL_GROUP_MLKEM1024;
				Group = SSL_GROUP_SECP521R1;
			}

			// A server that selects one of these groups can proceed without a HelloRetryRequest.
			uint16_t Shares[2];
			umint nShares = 0;
			if (mp_pContext->f_GetSettings().m_Protocol != CSSLSettings::EProtocol_TLS_1_2)
				Shares[nShares++] = PostQuantumGroup;
			Shares[nShares++] = Group;

			ERR_clear_error();
			if (!SSL_set1_client_key_shares(f_GetSSL(), Shares, nShares))
				DMibErrorCryptography(fg_GetExceptionStr("Failed to configure the initial TLS client key share"));
		}

		if (_Hostname)
		{
			ERR_clear_error();
			if (!SSL_set_tlsext_host_name(mp_pSession->f_GetSSL(), _Hostname.f_GetStr()))
				DMibErrorCryptography(fg_GetExceptionStr("Failed to set hostname in SSL"));
		}
	}

	CSSLConnection::CInternal::~CInternal()
	{
		// The library's hold on the transport goes first: the BIO reaches into this object, and
		// freeing the session is what releases it
		mp_pSession.f_Clear();
	}

	SSL *CSSLConnection::CInternal::f_GetSSL()
	{
		return mp_pSession->f_GetSSL();
	}

	CSSLConnection::EState CSSLConnection::CInternal::f_GetState() const
	{
		return mp_State;
	}

	void CSSLConnection::CInternal::f_SetState(EState _State)
	{
		mp_State = _State;
	}

	// Returns whether the peer's close_notify has been opened or a mutual shutdown completed. Only then is an end of the TCP
	// stream an authenticated end of the TLS stream.
	bool CSSLConnection::CInternal::f_ReceivedShutdown() const
	{
		return mp_State == EState_ConnectionShutdown;
	}

	bool CSSLConnection::CInternal::f_Connected() const
	{
		return mp_bConnected;
	}

	void CSSLConnection::CInternal::f_SetExpectedConnectionResult(CSSLConnectionResult const &_ExpectedResult)
	{
		mp_bUsingTrustDecision = true;
		mp_ExpectedResultCallback = _ExpectedResult;
	}

	void CSSLConnection::CInternal::f_GiveSocket(CSocket *_pSocket)
	{
		mp_Transport.f_SetSocket(_pSocket);
	}

	bool CSSLConnection::CInternal::f_HasSocket() const
	{
		return mp_Transport.f_HasSocket();
	}

	// Batch only sends; library read and shutdown paths can wait on the peer without flushing.
	void CSSLConnection::CInternal::f_SetSendBatching(bool _bBatching)
	{
		mp_Transport.f_SetDeferFlush(_bBatching && fg_SendBatchingEnabled(mp_pIo));
	}

	bool CSSLConnection::CInternal::f_IsSendBufferFull() const
	{
		return mp_Transport.f_IsFull();
	}

	// Retry transport-held records after write readiness; the library will not offer them again.
	CSocketOperationResult CSSLConnection::CInternal::f_FlushPending()
	{
		CSocketOperationResult Result;

		if (!mp_Transport.f_GetPendingWrite())
			return Result;

		umint nSentBefore = mp_Transport.f_GetBytesSent();
		mp_Transport.f_Flush();
		Result.m_bSentNetwork = mp_Transport.f_GetBytesSent() != nSentBefore;

		fp_CheckTransportError(EState_WriteFailed);

		return Result;
	}

	NCryptography::CHashDigest_SHA256 CSSLConnection::CInternal::f_GetSessionKeyDigest()
	{
		DMibRequire(mp_bConnected);

		if (SSL_version(f_GetSSL()) >= TLS1_3_VERSION)
		{
			// TLS 1.3 session master keys are resumption secrets, not a shared channel binding.
			NContainer::CSecureByteVector KeyData;
			KeyData.f_SetLen(32);
			constexpr char c_Label[] = "EXPORTER-Malterlib-SessionKeyDigest";

			ERR_clear_error();
			if (!SSL_export_keying_material(f_GetSSL(), KeyData.f_GetArray(), KeyData.f_GetLen(), c_Label, sizeof(c_Label) - 1, nullptr, 0, 0))
				DMibErrorCryptography(fg_GetExceptionStr("Failed to export TLS channel binding"));

			return NCryptography::CHash_SHA256::fs_DigestFromData(KeyData.f_GetArray(), KeyData.f_GetLen());
		}

		auto pSession = SSL_get_session(f_GetSSL());
		DMibRequire(pSession);

		auto KeyLength = SSL_SESSION_get_master_key(pSession, nullptr, 0);
		NContainer::CSecureByteVector KeyData;
		KeyData.f_SetLen(KeyLength);
		SSL_SESSION_get_master_key(pSession, KeyData.f_GetArray(), KeyLength);

		return NCryptography::CHash_SHA256::fs_DigestFromData(KeyData.f_GetArray(), KeyLength);
	}

	uint16 CSSLConnection::CInternal::f_GetCipherStrength()
	{
		auto *pCipher = SSL_get_current_cipher(f_GetSSL());

		return pCipher ? uint16(SSL_CIPHER_get_bits(pCipher, nullptr)) : 0;
	}

	uint16 CSSLConnection::CInternal::f_GetKeyExchangeStrength()
	{
		switch (SSL_get_group_id(f_GetSSL()))
		{
		case SSL_GROUP_MLKEM1024:
		case SSL_GROUP_SECP521R1:
			return 256;
		case SSL_GROUP_X25519_MLKEM768:
		case SSL_GROUP_SECP384R1:
			return 192;
		case SSL_GROUP_SECP256R1:
		case SSL_GROUP_X25519:
			return 128;
		default: return 0;
		}
	}

	bool CSSLConnection::CInternal::f_UsedHelloRetryRequest()
	{
		return SSL_used_hello_retry_request(f_GetSSL()) != 0;
	}

	NStr::CStr CSSLConnection::CInternal::f_GetProtocolVersion()
	{
		return mp_bConnected ? NStr::CStr(SSL_get_version(f_GetSSL())) : NStr::CStr{};
	}

	bool CSSLConnection::CInternal::f_Connect()
	{
		return fp_Process(false);
	}

	bool CSSLConnection::CInternal::f_Accept()
	{
		return fp_Process(true);
	}

	bool CSSLConnection::CInternal::f_Shutdown()
	{
		ERR_clear_error();
		auto Ret = SSL_shutdown(f_GetSSL());

		// The library does not flush warning close_notify alerts. Flush explicitly before waiting for the peer,
		// or let the completion-send drain carry the alert when it is the sole writer.
		if (!mp_Transport.f_IsCompletionSend())
			mp_Transport.f_Flush();

		if (Ret == 1)
			return true;
		else if (Ret == -1)
		{
			int Error = SSL_get_error(f_GetSSL(), Ret);
			if (Error == SSL_ERROR_ZERO_RETURN)
				f_SetState(EState_ConnectionShutdown);
			else if (Error == SSL_ERROR_SYSCALL)
			{
				if (fp_CheckTransportError(EState_ShutdownFailed))
					DMibErrorNet((NStr::CStr::CFormat("Could not shut down SSL: {}") << mp_LastError).f_GetStr());

				DMibErrorNet("SSL_shutdown: End of file encountered");
			}
			else if (Error != SSL_ERROR_WANT_READ && Error != SSL_ERROR_WANT_WRITE)
			{
				mp_LastError = fg_GetErrors();
				f_SetState(EState_ShutdownFailed);
			}
		}
		return false;
	}

	bool CSSLConnection::CInternal::f_BeginSend(void const * &o_pData, umint &o_nBytes, umint &o_iBuffer)
	{
		return mp_Transport.f_BeginSend(o_pData, o_nBytes, o_iBuffer);
	}

	bool CSSLConnection::CInternal::f_IsSendPinned() const
	{
		return mp_Transport.f_IsSendPinned();
	}

	bool CSSLConnection::CInternal::f_CanBeginSend() const
	{
		return mp_Transport.f_CanBeginSend();
	}

	void CSSLConnection::CInternal::f_ConsiderSendWindowGrowth()
	{
		mp_Transport.f_ConsiderSendWindowGrowth();
	}

	smint CSSLConnection::CInternal::f_NextBeginSend() const
	{
		return mp_Transport.f_NextBeginSend();
	}

	umint CSSLConnection::CInternal::f_GetPendingSend() const
	{
		return mp_Transport.f_GetPendingWrite();
	}

	umint CSSLConnection::CInternal::f_GetPendingSendUnpinned() const
	{
		return mp_Transport.f_GetPendingWriteUnpinned();
	}

	// Sealed records that cannot be sent leave the connection with a gap in its record numbering, which the peer cannot
	// recover from, so it is failed rather than continued.
	void CSSLConnection::CInternal::f_FailSend(NStr::CStr &&_Error)
	{
		mp_LastError = fg_Move(_Error);
		f_SetState(EState_WriteFailed);
	}

	void CSSLConnection::CInternal::f_FailReceive(NStr::CStr &&_Error)
	{
		mp_LastError = fg_Move(_Error);
		f_SetState(EState_ReadFailed);
	}

	umint CSSLConnection::CInternal::f_GetSendDepth() const
	{
		return mp_Transport.f_GetSendDepth();
	}

	void CSSLConnection::CInternal::f_SetSendDepth(umint _nDepth)
	{
		mp_Transport.f_SetSendDepth(_nDepth);
	}

	void CSSLConnection::CInternal::f_SetSendWindow(umint _nBytes)
	{
		mp_Transport.f_SetSendWindow(_nBytes);
	}

	NStorage::TCSharedPointer<NContainer::CByteVector> CSSLConnection::CInternal::f_GetPinnedKeepAlive(umint _iBuffer) const
	{
		return mp_Transport.f_GetPinnedKeepAlive(_iBuffer);
	}

	void CSSLConnection::CInternal::f_SetCompletionSend(bool _bCompletionSend)
	{
		mp_Transport.f_SetCompletionSend(_bCompletionSend);
	}

	bool CSSLConnection::CInternal::f_IsCompletionSend() const
	{
		return mp_Transport.f_IsCompletionSend();
	}

	void CSSLConnection::CInternal::f_SetCompletionReceive(bool _bCompletionReceive)
	{
		mp_Transport.f_SetCompletionReceive(_bCompletionReceive);
	}

	void CSSLConnection::CInternal::f_AbortSend(umint _iBuffer)
	{
		mp_Transport.f_AbortSend(_iBuffer);
	}

	void CSSLConnection::CInternal::f_SendCompleted(umint _iBuffer, umint _nBytes)
	{
		mp_Transport.f_SendCompleted(_iBuffer, _nBytes);
	}

	umint CSSLConnection::CInternal::f_GetFillBuffer() const
	{
		return mp_Transport.f_GetFillBuffer();
	}

	void CSSLConnection::CInternal::f_ReleaseSendBuffer(umint _iBuffer)
	{
		mp_Transport.f_ReleaseSendBuffer(_iBuffer);
	}

	void CSSLConnection::CInternal::f_AppendCipherSegment(void const *_pData, umint _nBytes, NStorage::TCSharedPointer<CVirtualDestroyBase const> &&_pOwner)
	{
		mp_Transport.f_AppendCipherSegment(_pData, _nBytes, fg_Move(_pOwner));
	}

	void CSSLConnection::CInternal::f_ClearCipherQueue()
	{
		mp_Transport.f_ClearCipherQueue();
	}

	void CSSLConnection::CInternal::f_CompactCipherIfStalled()
	{
		mp_Transport.f_CompactCipherIfStalled();
	}

	umint CSSLConnection::CInternal::f_GetInboundBufferSize() const
	{
		return fg_Max(mp_nTransferSizeHint, CSSLTransport::mc_nInboundBufferSize);
	}

	void CSSLConnection::CInternal::f_SetTransferSizeHint(umint _nBytes)
	{
		mp_nTransferSizeHint = _nBytes;
		mp_Transport.f_SetOutboundCap(_nBytes);
		mp_Transport.f_SetInboundSize(_nBytes);
	}

	// Seals gathered plaintext into transport-owned ciphertext. False means unchanged state and permits fallback; only post-handshake steady state supports it.
	bool CSSLConnection::CInternal::f_TrySealVectored(NSys::CIoSpan const *_pSpans, umint _nSpans, CSocketOperationResult &o_Result)
	{
		DMibRequire(mp_bConnected);
		DMibRequire(!mp_bHandshakeInProgress);
		DMibRequire(mp_State == EState_None);

		if (!fg_ZeroCopyEnabled(mp_pIo))
			return false;

		// The spans as fragments. Zero length ones are dropped so they cannot spend a record's
		// fragment budget
		CRYPTO_IVEC Fragments[NSys::gc_IoLoopMaxSubmitSpans];
		umint nFragments = 0;
		umint nPlaintext = 0;

		for (umint iSpan = 0; iSpan < _nSpans && nFragments < fg_ArraySize(Fragments); ++iSpan)
		{
			if (!_pSpans[iSpan].m_nBytes)
				continue;

			Fragments[nFragments].in = (uint8 const *)_pSpans[iSpan].m_pData;
			Fragments[nFragments].len = _pSpans[iSpan].m_nBytes;
			++nFragments;
			nPlaintext += _pSpans[iSpan].m_nBytes;
		}

		if (!nFragments)
			return true;

		ERR_clear_error();
		auto pSSL = f_GetSSL();

		// Room for the plaintext and one record's framing for each record it will take, plus a record's worth of slack for post handshake output that goes out ahead of it
		umint nRecords = nPlaintext / SSL3_RT_MAX_PLAIN_LENGTH + 1;
		umint nWanted = nPlaintext + (nRecords + 1) * SSL_max_seal_overhead(pSSL) + SSL3_RT_MAX_PLAIN_LENGTH;

		umint nRoom = 0;
		uint8 *pOut = mp_Transport.f_BeginSeal(nWanted, nRoom);

		size_t nWritten = 0;
		size_t nConsumed = 0;
		auto Ret = SSL_seal_app_datav(pSSL, pOut, &nWritten, nRoom, Fragments, nFragments, &nConsumed);

		// Refusal permits fallback; failure may already have consumed control output or sequence numbers, so retain produced records and fail the connection.
		if (Ret == ssl_seal_v_refused)
		{
			ERR_clear_error();
			return false;
		}

		mp_Transport.f_CommitSeal(nWritten);
		o_Result.m_nBytes += nConsumed;

		if (Ret == ssl_seal_v_error)
		{
			mp_LastError = fg_GetErrors();
			f_SetState(EState_WriteFailed);
		}

		return true;
	}

	CSocketOperationResult CSSLConnection::CInternal::f_Send(void const *_pData, umint _nLen)
	{
		DMibRequire(_nLen > 0);
		DMibRequire(mp_bConnected);
		DMibRequire(!mp_bHandshakeInProgress);
		DMibRequire(mp_State == EState_None);

		CSocketOperationResult Result;
		ERR_clear_error();
		auto pSSL = f_GetSSL();
		umint nReceivedBefore = mp_Transport.f_GetBytesReceived();
		umint nSentBefore = mp_Transport.f_GetBytesSent();
		int Ret = SSL_write(pSSL, _pData, (int)_nLen);
		Result.m_bReceivedNetwork = mp_Transport.f_GetBytesReceived() != nReceivedBefore;
		Result.m_bSentNetwork = mp_Transport.f_GetBytesSent() != nSentBefore;
		if (Ret <= 0)
		{
			// Write did not succeed.
			int Error = SSL_get_error(pSSL, Ret);
			DMibLog(DebugVerbose3, " **** SSL error {}", Error);
			if (Error == SSL_ERROR_ZERO_RETURN)
				f_SetState(EState_ConnectionShutdown);
			else if (Error == SSL_ERROR_SYSCALL)
			{
				if (fp_CheckTransportError(EState_WriteFailed))
					DMibErrorNet((NStr::CStr::CFormat("Could not write to socket (SSL): {}") << mp_LastError).f_GetStr());

				DMibErrorNet("send (write to SSL socket): End of file encountered");
			}
			else if (Error != SSL_ERROR_WANT_READ && Error != SSL_ERROR_WANT_WRITE)
			{
				mp_LastError = fg_GetErrors();
				f_SetState(EState_WriteFailed);
			}
		}
		else
		{
			DMibLog(DebugVerbose3, " **** SSL wrote {}", Ret);
			// Write succeeded, return the number of bytes written.
			Result.m_nBytes = (umint)Ret;
		}

		return Result;
	}

	// Opens directly into caller storage; false permits fallback without consuming input.
	bool CSSLConnection::CInternal::f_TryOpenInto(void *_pData, umint _nLen, CSocketOperationResult &o_Result)
	{
		DMibRequire(mp_bConnected);
		DMibRequire(!mp_bHandshakeInProgress);
		DMibRequire(mp_State == EState_None);

		if (!fg_ZeroCopyEnabled(mp_pIo))
			return false;

		ERR_clear_error();
		auto pSSL = f_GetSSL();

		if (mp_Transport.f_GetHeld())
		{
			o_Result.m_nBytes += mp_Transport.f_TakeHeld(_pData, _nLen);

			// The close alert or failure that came in behind the held record takes effect
			// once the hold has drained
			if (!mp_Transport.f_GetHeld())
			{
				if (mp_bShutdownAfterHeld)
				{
					mp_bShutdownAfterHeld = false;
					f_SetState(EState_ConnectionShutdown);
				}
				else if (mp_bReadFailedAfterHeld)
				{
					mp_bReadFailedAfterHeld = false;
					f_SetState(EState_ReadFailed);
				}
			}

			return true;
		}

		CRYPTO_IOVEC Destination{(uint8 *)_pData, nullptr, _nLen};

		// Capture the thread-local error now, but deliver authenticated held plaintext before entering failed state.
		auto fReadFailed = [&]
			{
				if (fp_CheckTransportError(EState_ReadFailed))
					DMibErrorNet((NStr::CStr::CFormat("Could not read from socket (SSL): {}") << mp_LastError).f_GetStr());

				mp_LastError = fg_GetErrors();
				if (mp_Transport.f_GetHeld())
					mp_bReadFailedAfterHeld = true;
				else
					f_SetState(EState_ReadFailed);
			}
		;

		// Remember close_notify after its ciphertext is consumed, but enter shutdown only after held plaintext drains.
		auto fShutdown = [&]
			{
				if (mp_Transport.f_GetHeld())
					mp_bShutdownAfterHeld = true;
				else
					f_SetState(EState_ConnectionShutdown);
			}
		;

		// BoringSSL rejects fragment lists longer than SSL_IOVEC_MAX.
		static_assert(CSSLTransport::mc_nMaxCipherFragments <= SSL_IOVEC_MAX);
		// The hold buffer must cover any output size BoringSSL can derive from a record header.
		static_assert(CSSLTransport::mc_nPlainHoldSize >= SSL3_RT_MAX_ENCRYPTED_LENGTH);

		for (;;)
		{
			CRYPTO_IVEC Fragments[CSSLTransport::mc_nMaxCipherFragments];
			umint nFragments = mp_Transport.f_GetCipherFragments(Fragments);

			if (nFragments)
			{
				size_t nProduced = 0;
				size_t nConsumed = 0;
				auto Ret = SSL_open_app_datav(pSSL, &Destination, 1, &nProduced, &nConsumed, Fragments, nFragments);

				mp_Transport.f_ConsumeCipher(nConsumed);

				if (Ret == ssl_open_v_refused)
				{
					// Refusal consumed no input; clear errors before fallback.
					ERR_clear_error();
					return false;
				}

				// Deliver opened plaintext even on a later error; its record sequence numbers cannot be replayed.
				if (nProduced)
				{
					o_Result.m_nBytes += nProduced;
					o_Result.m_bReceivedNetwork = true;
				}

				if (Ret == ssl_open_v_error)
				{
					fReadFailed();
					return true;
				}

				if (Ret == ssl_open_v_close_notify)
				{
					fShutdown();
					return true;
				}

				if (nProduced)
					return true;

				if (nConsumed)
					continue;

				// BoringSSL requests more output only once the full record is buffered.
				if (Ret == ssl_open_v_need_output)
				{
					umint nRoom = 0;
					uint8 *pHold = mp_Transport.f_BeginHold(nRoom);

					CRYPTO_IOVEC Held{pHold, nullptr, nRoom};
					size_t nHeld = 0;
					size_t nHeldConsumed = 0;
					auto HeldRet = SSL_open_app_datav(pSSL, &Held, 1, &nHeld, &nHeldConsumed, Fragments, nFragments);

					mp_Transport.f_ConsumeCipher(nHeldConsumed);

					if (nHeld)
					{
						mp_Transport.f_CommitHold(nHeld);
						o_Result.m_nBytes += mp_Transport.f_TakeHeld(_pData, _nLen);
						o_Result.m_bReceivedNetwork = true;
					}

					if (HeldRet == ssl_open_v_error)
					{
						fReadFailed();
						return true;
					}

					if (HeldRet == ssl_open_v_close_notify)
					{
						fShutdown();
						return true;
					}

					// A second request for output space would leave the read stuck on this record.
					if (HeldRet == ssl_open_v_need_output)
					{
						fReadFailed();
						return true;
					}

					if (nHeld)
						return true;

					if (nHeldConsumed)
						continue;
				}
			}

			// Only synchronous mode may fill ciphertext here; completion mode has a standing kernel reader.
			auto Fill = mp_Transport.f_FillCipher();

			if (Fill == CSSLTransport::ETransferResult::mc_Data)
			{
				o_Result.m_bReceivedNetwork = true;
				continue;
			}

			if (Fill == CSSLTransport::ETransferResult::mc_EndOfStream)
			{
				// Transport EOF without close_notify is unauthenticated truncation.
				if (fp_CheckTransportError(EState_ReadFailed))
					DMibErrorNet((NStr::CStr::CFormat("Could not read from socket (SSL): {}") << mp_LastError).f_GetStr());

				DMibErrorNet("recv (read from SSL socket): End of file encountered");
			}

			if (Fill == CSSLTransport::ETransferResult::mc_Failed)
			{
				if (fp_CheckTransportError(EState_ReadFailed))
					DMibErrorNet((NStr::CStr::CFormat("Could not read from socket (SSL): {}") << mp_LastError).f_GetStr());

				return true;
			}

			return true;
		}
	}

	CSocketOperationResult CSSLConnection::CInternal::f_Receive(void *_pData, umint _nLen)
	{
		DMibRequire(_nLen > 0);
		DMibRequire(mp_bConnected);
		DMibRequire(!mp_bHandshakeInProgress);
		DMibRequire(mp_State == EState_None);

		CSocketOperationResult Result;
		ERR_clear_error();
		auto pSSL = f_GetSSL();
		umint nReceivedBefore = mp_Transport.f_GetBytesReceived();
		umint nSentBefore = mp_Transport.f_GetBytesSent();

		// Flush transport-generated output before reads wait on the peer. Include it in activity counters so a drain cannot mistake progress for idle.
		mp_Transport.f_Flush();

		int Ret = SSL_read(pSSL, _pData, _nLen);
		Result.m_bReceivedNetwork = mp_Transport.f_GetBytesReceived() != nReceivedBefore;
		Result.m_bSentNetwork = mp_Transport.f_GetBytesSent() != nSentBefore;

		if (Ret <= 0)
		{
			int Error = SSL_get_error(pSSL, Ret);
			if (Error == SSL_ERROR_ZERO_RETURN)
				f_SetState(EState_ConnectionShutdown);
			else if (Error == SSL_ERROR_SYSCALL)
			{
				if (fp_CheckTransportError(EState_ReadFailed))
					DMibErrorNet((NStr::CStr::CFormat("Could not read from socket (SSL): {}") << mp_LastError).f_GetStr());

				DMibErrorNet("recv (read from SSL socket): End of file encountered");
			}
			else if (Error != SSL_ERROR_WANT_READ && Error != SSL_ERROR_WANT_WRITE)
			{
				mp_LastError = fg_GetErrors();
				DMibLog(DebugVerbose3, " **** Read failed: {} {}", Error, mp_LastError);
				f_SetState(EState_ReadFailed);
			}
		}
		else
			Result.m_nBytes = (umint)Ret;

		return Result;
	}

	bool CSSLConnection::CInternal::f_GetHandshakeInProgress() const
	{
		return mp_bHandshakeInProgress;
	}

	void CSSLConnection::CInternal::f_SetHostname(NStr::CStr const &_Hostname)
	{
		mp_Hostname = _Hostname;
	}

	NStr::CStr CSSLConnection::CInternal::f_GetHostname() const
	{
		return mp_Hostname;
	}

	NStr::CStr CSSLConnection::CInternal::f_GetLastError() const
	{
		return mp_LastError;
	}

	CSSLSettings::EVerificationFlag CSSLConnection::CInternal::f_GetVerificationFlags() const
	{
		return mp_pContext->f_GetVerificationFlags();
	}

	NMib::NSys::CIoSubSystem *CSSLConnection::CInternal::f_GetIo() const
	{
		return mp_pIo;
	}

	void CSSLConnection::CInternal::fp_AttachTransport()
	{
		BIO *pBio = BIO_new(g_SSLTransportBioMethod->m_pMethod);
		if (!pBio)
			DMibErrorCryptography(fg_GetExceptionStr("Failed to create the TLS transport"));

		BIO_set_data(pBio, &mp_Transport);
		BIO_set_init(pBio, 1);

		// Both directions are the same transport, and each side takes a reference of its own
		BIO_up_ref(pBio);
		SSL_set0_rbio(f_GetSSL(), pBio);
		SSL_set0_wbio(f_GetSSL(), pBio);

		// Retries can use a newly gathered address. Keep partial writes disabled or a short success could wait for a nonexistent would-block edge.
		SSL_set_mode(f_GetSSL(), SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
	}

	// Carry transport failures out of library frames through return values; throw only after the library call returns.
	bool CSSLConnection::CInternal::fp_CheckTransportError(EState _State)
	{
		if (!mp_Transport.f_GetTransportError())
			return false;

		mp_LastError = mp_Transport.f_GetTransportError();
		f_SetState(_State);

		return true;
	}

	bool CSSLConnection::CInternal::fp_Process(bool _bAccept)
	{
		mp_bHandshakeInProgress = true;

		EAuthenticationResult ResultForCallback = EAuthenticationResult_SocketNotReady;

		if (!mp_pContext->f_IsValid())
		{
			ResultForCallback = EAuthenticationResult_Failure;
			mp_State = EState_InvalidContext;
			mp_pContext->f_ReportInvalidContext(mp_pSSL->f_GetConnectionResult());
		}
		else
		{
			SSL_set_ex_data(f_GetSSL(), fg_ExDataIndex(), mp_pSSL);

			ERR_clear_error();
			int Ret = _bAccept ? SSL_accept(f_GetSSL()) : SSL_connect(f_GetSSL());

			fp_ProcessConnection(Ret, !_bAccept, ResultForCallback);
		}

		if (mp_fAuthenticationResultCallback)
			mp_fAuthenticationResultCallback(ResultForCallback, mp_pSSL->f_GetConnectionResult());
		mp_bHandshakeInProgress = ResultForCallback == EAuthenticationResult_SocketNotReady;

#if 0
		if (ResultForCallback == EAuthenticationResult_Success)
		{
			auto pChipher = SSL_get_current_cipher(f_GetSSL());
			auto pVerson = SSL_get_version(f_GetSSL());
			DMibConOut("Negotiated: {}   {}\n", pVerson, SSL_CIPHER_get_name(pChipher));
		}
#endif
		return ResultForCallback == EAuthenticationResult_Success;
	}

	void CSSLConnection::CInternal::fp_ProcessConnection(int _Ret, bool _bConnect, EAuthenticationResult &_ResultForCallback)
	{
		// OpenSSL has established a connection but we will fail it here if the CSSLConnectionResult does
		// not satisfy our demands
		if (_Ret == 1)
		{
			CSSLConnectionResult &Result = mp_pSSL->f_GetConnectionResult();
			_ResultForCallback = EAuthenticationResult_Failure;

			bool bCallTrustCallback = false;
			bool bCanManageTrust = mp_pContext->f_GetSettings().f_UserCanIgnoreTrustFailures();
			bool bCanManageVerification = mp_pContext->f_GetSettings().f_UserCanIgnoreVerificationFailures();

			bool bTrustErrors = Result.f_ContainsTrustErrors();
			bool bVerificationErrors = Result.f_ContainsVerificationErrors();

			if (bVerificationErrors && (f_GetVerificationFlags() & CSSLSettings::EVerificationFlag_IgnoreVerificationFailures))
				bVerificationErrors = false;
			if (bTrustErrors && (f_GetVerificationFlags() & CSSLSettings::EVerificationFlag_IgnoreTrustFailures))
				bTrustErrors = false;

			// We can only accept one specific peer certificate
			if (f_GetVerificationFlags() & CSSLSettings::EVerificationFlag_UseSpecificPeerCertificate)
			{
				if (!Result.f_ContainsVerificationErrors())
				{
					if (Result.f_PeerCertificatesMatchesSpecificCertificate(mp_pContext->f_GetSettings().m_CACertificateData))
						_ResultForCallback = EAuthenticationResult_Success;
					else
						Result.f_LogMiscError(CSSLConnectionResult::EMiscError_MismatchingSpecificCertificate);
				}
			}
			// This was a connection based on user trust/verification decision, ensure connection results match up.
			else if (mp_bUsingTrustDecision)
			{
				if (mp_ExpectedResultCallback == mp_pSSL->f_GetConnectionResult())
					_ResultForCallback = EAuthenticationResult_Success;
			}
			// The peer certificate matches a remembered certificate and does not contain any verification errors.
			else if (!bVerificationErrors && bTrustErrors && Result.f_PeerCertificateMatchesRememberedCertificates(mp_pContext->f_GetSettings().m_LocalCertificateStore))
				_ResultForCallback = EAuthenticationResult_Success;
			// No errors were reported.
			else if (!bTrustErrors && !bVerificationErrors)
				_ResultForCallback = EAuthenticationResult_Success;
			// User can manage certificates but cannot ignore verification failures
			else if (bCanManageTrust && !bCanManageVerification)
			{
				if (bTrustErrors && !bVerificationErrors)
					bCallTrustCallback = true;
			}
			// User cannot manage both
			else if (bCanManageTrust && bCanManageVerification)
			{
				if (bTrustErrors || bVerificationErrors)
					bCallTrustCallback = true;
			}
			// User can only manage verification failures.
			else if (!bCanManageTrust && bCanManageVerification)
			{
				if (!bTrustErrors && bVerificationErrors)
					bCallTrustCallback = true;
			}

			if (_ResultForCallback == EAuthenticationResult_Success)
				mp_bConnected = true;
			else
			{
				f_SetState(EState_ConnectionFailed);
				if (bCallTrustCallback)
				{
					f_SetState(EState_RequiresUserDecisionOnTrust);
					if (mp_fUserTrustCallback)
						mp_fUserTrustCallback(mp_pSSL->f_GetConnectionResult());
				}
			}
		}
		else
		{
			NStr::CStr SystemErrors;
			bool bConnectionRefused = false;
			if (fp_GenerateSystemErrors(_Ret, _ResultForCallback, SystemErrors, bConnectionRefused))
			{
				CSSLConnectionResult &Result = mp_pSSL->f_GetConnectionResult();
				Result.f_AddSSLError(SystemErrors);

				if (bConnectionRefused)
					Result.f_SetConnectionRefused();
				f_SetState(EState_ConnectionFailed);
			}
		}
	}

	NStr::CStr CSSLConnection::CInternal::fsp_GetErrorString(uint32_t _Error)
	{
		uint32_t const Lib = ERR_GET_LIB(_Error);
		uint32_t const Reason = ERR_GET_REASON(_Error);

		if (Lib == ERR_LIB_SYS)
		{
			if (Reason < 127)
				return NStr::CStr::CFormat("{cc}") << NMib::NPlatform::fg_ErrnoString<NStr::CStr>(Reason);
		}

		return NStr::CStr::CFormat("{cc}") << ERR_reason_error_string(_Error);
	}

	bool CSSLConnection::CInternal::fp_GenerateSystemErrors(int _Ret, EAuthenticationResult &_Result, NStr::CStr &_SystemErrors, bool &_bConnectionRefused)
	{
		uint32_t SysError;
		NStr::CStr AllErrors;

		if ((SysError = ERR_peek_error()) != 0)
		{
			char const *pFile;
			int Line;
			while ((SysError = ERR_get_error_line(&pFile, &Line)))
				NStr::fg_AddStrSep(AllErrors, fsp_GetErrorString(SysError), "\n");

			_Result = EAuthenticationResult_Failure;
			_SystemErrors = AllErrors;
			_bConnectionRefused = true;
			return true;
		}
		else
		{
			int Error = SSL_get_error(f_GetSSL(), _Ret);
			if (Error == SSL_ERROR_SYSCALL)
			{
				_Result = EAuthenticationResult_Failure;

				// The transport reports its own failure; a handshake that ends without one ended because the peer stopped talking
				_SystemErrors = mp_Transport.f_GetTransportError();
				if (!_SystemErrors)
					_SystemErrors = "End of file encountered";

				return true;
			}
			else if (Error != SSL_ERROR_WANT_WRITE && Error != SSL_ERROR_WANT_READ)
			{
				_Result = EAuthenticationResult_Failure;
				_bConnectionRefused = true;
				_SystemErrors = fsp_GetErrorString(SysError);
				return true;
			}
		}

		return false;
	}

	CSSLConnection::CSendBatch::CSendBatch(CSSLConnection &_Connection)
		: mp_Connection(_Connection)
	{
		mp_Connection.f_SetSendBatching(true);
	}

	CSSLConnection::CSendBatch::~CSendBatch()
	{
		mp_Connection.f_SetSendBatching(false);
	}

	CSSLConnection::CSSLConnection
		(
			NStorage::TCSharedPointer<CSSLContext> const &_pContext
			, FAuthenticationResultCallback &&_fAuthenticationResultCallback
			, FUserTrustDecisionCallback &&_fUserTrustDecisionCallback
			, NStr::CStr const &_Hostname
		)
		: mp_pInternal(nullptr)
	{
		fg_RunProtectRegisters
			(
				[&]() -> decltype(auto)
				{
					mp_pInternal = fg_Construct(this, _pContext, fg_Move(_fAuthenticationResultCallback), fg_Move(_fUserTrustDecisionCallback), _Hostname);
				}
			)
		;
	}

	CSSLConnection::~CSSLConnection()
	{
		fg_RunProtectRegisters
			(
				[&]() -> decltype(auto)
				{
					mp_pInternal.f_Clear();
				}
			)
		;
	}

	bool CSSLConnection::f_BrokenState() const
	{
		return fg_RunProtectRegisters
			(
				[&]() -> decltype(auto)
				{
					if (mp_pInternal->f_GetState() != EState_None)
					{
						DMibLog(DebugVerbose3, " **** SSL broken: {}", mp_pInternal->f_GetState());
						return true;
					}
					return false;
				}
			)
		;
	}

	bool CSSLConnection::f_ReceivedShutdown() const
	{
		return mp_pInternal->f_ReceivedShutdown();
	}

	NStr::CStr CSSLConnection::f_GetLastError() const
	{
		return fg_RunProtectRegisters
			(
				[&]() -> decltype(auto)
				{
					return mp_pInternal->f_GetLastError();
				}
			)
		;
	}

	void CSSLConnection::f_SetExpectedConnectionResult(CSSLConnectionResult const &_ExpectedResult)
	{
		fg_RunProtectRegisters
			(
				[&]() -> decltype(auto)
				{
					mp_pInternal->f_SetExpectedConnectionResult(_ExpectedResult);
				}
			)
		;
	}

	bool CSSLConnection::f_Connected() const
	{
		return fg_RunProtectRegisters
			(
				[&]() -> decltype(auto)
				{
					return mp_pInternal->f_Connected();
				}
			)
		;
	}

	bool CSSLConnection::f_HandshakeInProgress() const
	{
		return fg_RunProtectRegisters
			(
				[&]() -> decltype(auto)
				{
					return mp_pInternal->f_GetHandshakeInProgress();
				}
			)
		;
	}

	// The caller owns the transport socket and must keep it alive until the connection releases it.
	void CSSLConnection::f_GiveSocket(CSocket *_pSocket)
	{
		fg_RunProtectRegisters
			(
				[&]() -> decltype(auto)
				{
					mp_pInternal->f_GiveSocket(_pSocket);
				}
			)
		;
	}

	// Batch sends only; finish with f_FlushPending because the library considers held records delivered.
	void CSSLConnection::f_SetSendBatching(bool _bBatching)
	{
		fg_RunProtectRegisters
			(
				[&]() -> decltype(auto)
				{
					mp_pInternal->f_SetSendBatching(_bBatching);
				}
			)
		;
	}

	void CSSLConnection::f_SetTransferSizeHint(umint _nBytes)
	{
		fg_RunProtectRegisters
			(
				[&]() -> decltype(auto)
				{
					mp_pInternal->f_SetTransferSizeHint(_nBytes);
				}
			)
		;
	}

	// False permits fallback without consuming plaintext.
	bool CSSLConnection::f_TrySealVectored(NSys::CIoSpan const *_pSpans, umint _nSpans, CSocketOperationResult &o_Result)
	{
		return fg_RunProtectRegisters
			(
				[&]() -> decltype(auto)
				{
					return mp_pInternal->f_TrySealVectored(_pSpans, _nSpans, o_Result);
				}
			)
		;
	}

	// False permits fallback without consuming ciphertext.
	bool CSSLConnection::f_TryOpenInto(void *_pData, umint _nLen, CSocketOperationResult &o_Result)
	{
		return fg_RunProtectRegisters
			(
				[&]() -> decltype(auto)
				{
					return mp_pInternal->f_TryOpenInto(_pData, _nLen, o_Result);
				}
			)
		;
	}

	bool CSSLConnection::f_SupportsZeroCopy() const
	{
		return fg_ZeroCopyEnabled(mp_pInternal->f_GetIo());
	}

	umint CSSLConnection::f_GetSendDepth() const
	{
		return mp_pInternal->f_GetSendDepth();
	}

	void CSSLConnection::f_SetSendDepth(umint _nDepth)
	{
		mp_pInternal->f_SetSendDepth(_nDepth);
	}

	// Bounds ciphertext retained by late-release sends and sizes the generation ring.
	void CSSLConnection::f_SetSendWindow(umint _nBytes)
	{
		mp_pInternal->f_SetSendWindow(_nBytes);
	}

	bool CSSLConnection::f_SupportsCompletionIoSend() const
	{
		return fg_ZeroCopyEnabled(mp_pInternal->f_GetIo()) && fg_CompletionIoSendEnabled(mp_pInternal->f_GetIo());
	}

	bool CSSLConnection::f_SupportsCompletionIoReceive() const
	{
		return fg_ZeroCopyEnabled(mp_pInternal->f_GetIo()) && fg_CompletionIoReceiveEnabled(mp_pInternal->f_GetIo());
	}

	bool CSSLConnection::f_BeginSend(void const * &o_pData, umint &o_nBytes, umint &o_iBuffer)
	{
		return fg_RunProtectRegisters
			(
				[&]() -> decltype(auto)
				{
					return mp_pInternal->f_BeginSend(o_pData, o_nBytes, o_iBuffer);
				}
			)
		;
	}

	// False while buffer-release notifications block every generation.
	bool CSSLConnection::f_CanBeginSend() const
	{
		return mp_pInternal->f_CanBeginSend();
	}

	// Ask on a full staging window with more data pending; growth follows measured path capacity.
	void CSSLConnection::f_ConsiderSendWindowGrowth()
	{
		mp_pInternal->f_ConsiderSendWindowGrowth();
	}

	smint CSSLConnection::f_NextBeginSend() const
	{
		return mp_pInternal->f_NextBeginSend();
	}

	bool CSSLConnection::f_IsSendPinned() const
	{
		return fg_RunProtectRegisters
			(
				[&]() -> decltype(auto)
				{
					return mp_pInternal->f_IsSendPinned();
				}
			)
		;
	}

	umint CSSLConnection::f_GetPendingSendUnpinned() const
	{
		return fg_RunProtectRegisters
			(
				[&]() -> decltype(auto)
				{
					return mp_pInternal->f_GetPendingSendUnpinned();
				}
			)
		;
	}

	umint CSSLConnection::f_GetPendingSend() const
	{
		return fg_RunProtectRegisters
			(
				[&]() -> decltype(auto)
				{
					return mp_pInternal->f_GetPendingSend();
				}
			)
		;
	}

	// Return an unaccepted send buffer without consuming its bytes.
	void CSSLConnection::f_AbortSend(umint _iBuffer)
	{
		fg_RunProtectRegisters
			(
				[&]() -> decltype(auto)
				{
					mp_pInternal->f_AbortSend(_iBuffer);
				}
			)
		;
	}

	// Release only after kernel references end; the generation may then be filled again.
	void CSSLConnection::f_ReleaseSendBuffer(umint _iBuffer)
	{
		fg_RunProtectRegisters
			(
				[&]() -> decltype(auto)
				{
					mp_pInternal->f_ReleaseSendBuffer(_iBuffer);
				}
			)
		;
	}

	void CSSLConnection::f_SendCompleted(umint _iBuffer, umint _nBytes)
	{
		fg_RunProtectRegisters
			(
				[&]() -> decltype(auto)
				{
					mp_pInternal->f_SendCompleted(_iBuffer, _nBytes);
				}
			)
		;
	}

	umint CSSLConnection::f_GetFillBuffer() const
	{
		return fg_RunProtectRegisters
			(
				[&]() -> decltype(auto)
				{
					return mp_pInternal->f_GetFillBuffer();
				}
			)
		;
	}

	// Append in stream order, retaining the supplied owner until consumption.
	void CSSLConnection::f_AppendCipherSegment(void const *_pData, umint _nBytes, NStorage::TCSharedPointer<CVirtualDestroyBase const> &&_pOwner)
	{
		fg_RunProtectRegisters
			(
				[&]() -> decltype(auto)
				{
					mp_pInternal->f_AppendCipherSegment(_pData, _nBytes, fg_Move(_pOwner));
				}
			)
		;
	}

	void CSSLConnection::f_ClearCipherQueue()
	{
		fg_RunProtectRegisters
			(
				[&]() -> decltype(auto)
				{
					mp_pInternal->f_ClearCipherQueue();
				}
			)
		;
	}

	// Copy stalled partial records out of charged stream buffers so backpressure can admit their remaining bytes.
	void CSSLConnection::f_CompactCipherIfStalled()
	{
		fg_RunProtectRegisters
			(
				[&]() -> decltype(auto)
				{
					mp_pInternal->f_CompactCipherIfStalled();
				}
			)
		;
	}

	// Completion reads depend on direct record opening. They run after the handshake with zero-copy enabled and renegotiation
	// disabled. The ciphertext queue stays within BoringSSL's fragment limit, and plaintext goes into separate buffers.
	bool CSSLConnection::f_OpenHeld(void *_pData, umint _nLen, CSocketOperationResult &o_Result)
	{
		return fg_RunProtectRegisters
			(
				[&]() -> decltype(auto)
				{
					bool const bOpened = mp_pInternal->f_TryOpenInto(_pData, _nLen, o_Result);
					DMibFastCheck(bOpened);
					return bOpened;
				}
			)
		;
	}

	// Retains kernel-referenced memory independently of the socket, which can die before completion.
	NStorage::TCSharedPointer<NContainer::CByteVector> CSSLConnection::f_GetPinnedKeepAlive(umint _iBuffer) const
	{
		return mp_pInternal->f_GetPinnedKeepAlive(_iBuffer);
	}

	umint CSSLConnection::f_GetInboundBufferSize() const
	{
		return mp_pInternal->f_GetInboundBufferSize();
	}

	// Once active, submitted sends are the sole writer; synchronous transport flushing must stop.
	void CSSLConnection::f_SetCompletionSend(bool _bCompletionSend)
	{
		mp_pInternal->f_SetCompletionSend(_bCompletionSend);
	}

	bool CSSLConnection::f_IsCompletionSend() const
	{
		return mp_pInternal->f_IsCompletionSend();
	}

	// Once active, the standing receive stream is the sole reader; synchronous fills must stop.
	void CSSLConnection::f_SetCompletionReceive(bool _bCompletionReceive)
	{
		mp_pInternal->f_SetCompletionReceive(_bCompletionReceive);
	}

	void CSSLConnection::f_FailReceive(NStr::CStr &&_Error)
	{
		fg_RunProtectRegisters
			(
				[&]() -> decltype(auto)
				{
					mp_pInternal->f_FailReceive(fg_Move(_Error));
				}
			)
		;
	}

	void CSSLConnection::f_FailSend(NStr::CStr &&_Error)
	{
		fg_RunProtectRegisters
			(
				[&]() -> decltype(auto)
				{
					mp_pInternal->f_FailSend(fg_Move(_Error));
				}
			)
		;
	}

	bool CSSLConnection::f_IsSendBufferFull() const
	{
		return fg_RunProtectRegisters
			(
				[&]() -> decltype(auto)
				{
					return mp_pInternal->f_IsSendBufferFull();
				}
			)
		;
	}

	// Flush records retained after a stalled send; the library will not offer them again.
	CSocketOperationResult CSSLConnection::f_FlushPending()
	{
		return fg_RunProtectRegisters
			(
				[&]() -> decltype(auto)
				{
					return mp_pInternal->f_FlushPending();
				}
			)
		;
	}

	bool CSSLConnection::f_HasSocket() const
	{
		return fg_RunProtectRegisters
			(
				[&]() -> decltype(auto)
				{
					return mp_pInternal->f_HasSocket();
				}
			)
		;
	}

	void CSSLConnection::f_SetHostname(NStr::CStr const &_Hostname)
	{
		fg_RunProtectRegisters
			(
				[&]() -> decltype(auto)
				{
					mp_pInternal->f_SetHostname(_Hostname);
				}
			)
		;
	}

	NStr::CStr CSSLConnection::f_GetHostname() const
	{
		return fg_RunProtectRegisters
			(
				[&]() -> decltype(auto)
				{
					return mp_pInternal->f_GetHostname();
				}
			)
		;
	}

	CSSLSettings::EVerificationFlag CSSLConnection::f_GetVerificationFlags() const
	{
		return fg_RunProtectRegisters
			(
				[&]() -> decltype(auto)
				{
					return mp_pInternal->f_GetVerificationFlags();
				}
			)
		;
	}

	CSSLConnectionResult &CSSLConnection::f_GetConnectionResult()
	{
		return mp_Result;
	}

	CSSLConnectionResult const &CSSLConnection::f_GetConnectionResult() const
	{
		return mp_Result;
	}

	bool CSSLConnection::f_Connect()
	{
		return fg_RunProtectRegisters
			(
				[&]() -> decltype(auto)
				{
					return mp_pInternal->f_Connect();
				}
			)
		;
	}

	bool CSSLConnection::f_Accept()
	{
		return fg_RunProtectRegisters
			(
				[&]() -> decltype(auto)
				{
					return mp_pInternal->f_Accept();
				}
			)
		;
	}

	bool CSSLConnection::f_Shutdown()
	{
		return fg_RunProtectRegisters
			(
				[&]() -> decltype(auto)
				{
					return mp_pInternal->f_Shutdown();
				}
			)
		;
	}

	CSocketOperationResult CSSLConnection::f_Send(void const *_pData, umint _nLen)
	{
		return fg_RunProtectRegisters
			(
				[&]() -> decltype(auto)
				{
					return mp_pInternal->f_Send(_pData, _nLen);
				}
			)
		;
	}

	CSocketOperationResult CSSLConnection::f_Receive(void *_pData, umint _nLen)
	{
		return fg_RunProtectRegisters
			(
				[&]() -> decltype(auto)
				{
					return mp_pInternal->f_Receive(_pData, _nLen);
				}
			)
		;
	}

	uint16 CSSLConnection::f_GetCipherStrength() const
	{
		return mp_pInternal->f_GetCipherStrength();
	}

	uint16 CSSLConnection::f_GetKeyExchangeStrength() const
	{
		return mp_pInternal->f_GetKeyExchangeStrength();
	}

	bool CSSLConnection::f_UsedHelloRetryRequest() const
	{
		return mp_pInternal->f_UsedHelloRetryRequest();
	}

	NStr::CStr CSSLConnection::f_GetProtocolVersion() const
	{
		return mp_pInternal->f_GetProtocolVersion();
	}

	NCryptography::CHashDigest_SHA256 CSSLConnection::f_GetSessionKeyDigest() const
	{
		return fg_RunProtectRegisters
			(
				[&]() -> decltype(auto)
				{
					return mp_pInternal->f_GetSessionKeyDigest();
				}
			)
		;
	}

	bool CSSLSettings::operator == (CSSLSettings const &_Other) const noexcept
	{
		return m_PublicCertificateData == _Other.m_PublicCertificateData
			&& m_PrivateKeyData == _Other.m_PrivateKeyData
			&& m_CRLData == _Other.m_CRLData
			&& m_CACertificateData == _Other.m_CACertificateData
			&& m_CAStoreLocation == _Other.m_CAStoreLocation
			&& m_PathToCRLs == _Other.m_PathToCRLs
			&& m_VerificationFlags == _Other.m_VerificationFlags
			&& m_VerificationDepth == _Other.m_VerificationDepth
			&& m_LocalCertificateStore == _Other.m_LocalCertificateStore
			&& m_Protocol == _Other.m_Protocol
			&& m_MinimumCryptoStrength == _Other.m_MinimumCryptoStrength
		;
	}

	bool CSSLSettings::f_IsPeerCertificateVerified() const
	{
		return !m_CACertificateData.f_IsEmpty() || !m_CAStoreLocation.f_IsEmpty();
	}

	bool CSSLSettings::f_UserCanManageCertificates() const
	{
		return (m_VerificationFlags & EVerificationFlag_RememberTrustedCertificates) && (m_VerificationFlags & EVerificationFlag_UserCanAcceptUntrusted);
	}

	bool CSSLSettings::f_UserCanIgnoreTrustFailures() const
	{
		return m_VerificationFlags & EVerificationFlag_UserCanAcceptUntrusted;
	}

	bool CSSLSettings::f_UserCanIgnoreVerificationFailures() const
	{
		return m_VerificationFlags & EVerificationFlag_UserCanIgnoreVerificationFailures;
	}

	bool CSSLSettings::f_CanConnectToInsecureSSL() const
	{
		return m_VerificationFlags & EVerificationFlag_AllowInsecureSSL;
	}

	// CSSLConnectionResult

	bool CSSLConnectionResult::CResultCertificate::operator == (CResultCertificate const &_Other) const noexcept
	{
		return m_Data == _Other.m_Data && m_Errors == _Other.m_Errors;
	}

	bool CSSLConnectionResult::operator == (CSSLConnectionResult const &_Other) const noexcept
	{
		return
			(
				mp_Certificates == _Other.mp_Certificates
				&& mp_bTrustErrorsOccured == _Other.mp_bTrustErrorsOccured
				&& mp_bVerificationErrorsOccured == _Other.mp_bVerificationErrorsOccured
				&& mp_MiscErrors == _Other.mp_MiscErrors
				&& mp_SSLErrors == _Other.mp_SSLErrors
			)
		;
	}

	CSSLConnectionResult::CSSLConnectionResult()
		: mp_bTrustErrorsOccured(false)
		, mp_bVerificationErrorsOccured(false)
		, mp_bConnectionRefused(false)
	{
	}

	CSSLConnectionResult::~CSSLConnectionResult()
	{
	}

	void CSSLConnectionResult::f_LogError(umint _Depth, int _Error)
	{
		auto MapResult = mp_Certificates(_Depth);
		CResultCertificate &Certificate = *MapResult;
		DMibSafeCheck(!MapResult.f_WasCreated(), "Cert chain should have been logged before error logging.");

		auto ErrorMapResult = Certificate.m_Errors(_Error);
		int &Error = *ErrorMapResult;
		if (ErrorMapResult.f_WasCreated())
			Error = 0;
		++Error;

		if (fsp_IsTrustError(_Error))
			mp_bTrustErrorsOccured = true;
		else
			mp_bVerificationErrorsOccured = true;
	}

	void CSSLConnectionResult::f_LogMiscError(EMiscError _Error)
	{
		auto MapResult = mp_MiscErrors(_Error);
		int &Error = *MapResult;
		if (MapResult.f_WasCreated())
			Error = 0;

		++Error;

		if (_Error == EMiscError_HostnameMisMatch)
			mp_bVerificationErrorsOccured = true;
	}

	bool CSSLConnectionResult::f_HasLoggedCertificateChain() const
	{
		return !mp_Certificates.f_IsEmpty();
	}

	void CSSLConnectionResult::f_LogCertificate(umint _Depth, NContainer::CByteVector const &_Certificate)
	{
		CResultCertificate &Certificate = mp_Certificates[_Depth];
		Certificate.m_Data = _Certificate;
	}

	bool CSSLConnectionResult::f_ContainsTrustErrors() const
	{
		return mp_bTrustErrorsOccured;
	}

	bool CSSLConnectionResult::f_ContainsVerificationErrors() const
	{
		return mp_bVerificationErrorsOccured;
	}

	bool CSSLConnectionResult::f_ConnectionRefused() const
	{
		return mp_bConnectionRefused;
	}

	void CSSLConnectionResult::f_SetConnectionRefused()
	{
		mp_bConnectionRefused = true;
	}

	bool CSSLConnectionResult::f_ContainsInvalidContextErrors() const
	{
		for (auto iMiscError = mp_MiscErrors.f_GetIterator(); iMiscError; ++iMiscError)
		{
			if
			(
				iMiscError.f_GetKey() == EMiscError_InvalidCertificateAuthorityLocation
				|| iMiscError.f_GetKey() == EMiscError_InvalidPublicCertificate
				|| iMiscError.f_GetKey() == EMiscError_InvalidPrivateKey
				|| iMiscError.f_GetKey() == EMiscError_CertificatePrivateKeyMisMatch
				|| iMiscError.f_GetKey() == EMiscError_InvalidCRLData
				|| iMiscError.f_GetKey() == EMiscError_InvalidCRLPath
				|| iMiscError.f_GetKey() == EMiscError_InvalidCertificateAuthorityData
				|| iMiscError.f_GetKey() == EMiscError_InternalError
				|| iMiscError.f_GetKey() == EMiscError_MismatchingSpecificCertificate
			)
			{
				return true;
			}
		}

		return false;
	}

	void CSSLConnectionResult::f_AddSSLError(NStr::CStr const &_SSLError)
	{
		mp_SSLErrors = _SSLError;
	}

	bool CSSLConnectionResult::f_PeerCertificateMatchesRememberedCertificates(NContainer::TCVector<NContainer::CByteVector> const &_LocalStore) const
	{
		if (mp_Certificates.f_IsEmpty())
			return false;

		auto fVerifyAgainstLocalTrust = [=, this](NContainer::CByteVector const &_Certificate) -> bool
			{
				if (_Certificate.f_IsEmpty())
					return false;

				return (mp_Certificates[umint(0)].m_Data == _Certificate);
			}
		;

		for (auto iCertificate = _LocalStore.f_GetIterator(); iCertificate; ++iCertificate)
		{
			if (fVerifyAgainstLocalTrust(*iCertificate))
				return true;
		}

		return false;
	}

	bool CSSLConnectionResult::f_PeerCertificatesMatchesSpecificCertificate(NContainer::CByteVector const &_SpecificCertificate) const
	{
		if (_SpecificCertificate.f_IsEmpty())
			return false;

		if (mp_Certificates.f_IsEmpty())
			return false;

		X509 *pPeerCertificate = fg_LoadCertificate(_SpecificCertificate);
		auto Cleanup0 = g_OnScopeExit / [&]
			{
				X509_free(pPeerCertificate);
			}
		;

		NContainer::CByteVector ConvertedCert = fg_ConvertX509ToBinary(pPeerCertificate);

		bool bMatches = (mp_Certificates[umint(0)].m_Data == ConvertedCert);
		return bMatches;
	}

	NStr::CStr CSSLConnectionResult::f_GetErrorMessage(EFormat _Format) const
	{
		NStr::CStr ErrorMessage;

		auto fAppendError = [&](NStr::CStr const &_Error)
			{
				if (_Format == EFormat_CommaSeperated)
				{
					if (!ErrorMessage.f_IsEmpty())
						ErrorMessage += NStr::CStr::CFormat(", {}") << _Error;
					else
						ErrorMessage = _Error;
				}
				else if (_Format == EFormat_Html)
				{
					if (!ErrorMessage.f_IsEmpty())
						ErrorMessage += NStr::CStr::CFormat("<li>{}</li>") << _Error;
					else
						ErrorMessage = NStr::CStr::CFormat("<ul><li>{}</li>") << _Error;
				}
			}
		;

		// Add errors generated for each level of certificate chain.
		for (auto iCertificate = mp_Certificates.f_GetIterator(); iCertificate; ++iCertificate)
		{
			CResultCertificate const &Certificate = (*iCertificate);
			for (auto iError = Certificate.m_Errors.f_GetIterator(); iError; ++iError)
				fAppendError(fp_StringForError(iError.f_GetKey()));
		}

		// Add misc errors.
		for (auto iMiscError = mp_MiscErrors.f_GetIterator(); iMiscError; ++iMiscError)
			fAppendError(fp_StringForError(iMiscError.f_GetKey()));

		// Add system errors.
		if (!mp_SSLErrors.f_IsEmpty())
			fAppendError(mp_SSLErrors);

		if (_Format == EFormat_Html)
			ErrorMessage += "</ul>";

		return ErrorMessage;
	}

	NStr::CStr CSSLConnectionResult::f_GetPeerCertificateDescription() const
	{
		if (mp_Certificates.f_IsEmpty())
			return NStr::CStr();

		return CCertificate::fs_GetCertificateDescription(mp_Certificates[umint(0)].m_Data);
	}

	NStr::CStr CSSLConnectionResult::f_GetPeerCertificateInformation() const
	{
		if (mp_Certificates.f_IsEmpty())
			return NStr::CStr();

		return CCertificate::fs_GetCertificateInformation(mp_Certificates[umint(0)].m_Data);
	}

	NContainer::CByteVector CSSLConnectionResult::f_GetPeerCertificate() const
	{
		if (!mp_Certificates.f_IsEmpty())
			return mp_Certificates[umint(0)].m_Data;

		return NContainer::CByteVector();
	}

	NContainer::TCVector<NContainer::CByteVector> CSSLConnectionResult::f_GetCertificateChain() const
	{
		NContainer::TCVector<NContainer::CByteVector> CertificateChain;
		for (auto &Certificate : mp_Certificates)
			CertificateChain.f_Insert(Certificate.m_Data);

		return CertificateChain;
	}

	NStr::CStr CSSLConnectionResult::f_GetPeerCertificateName() const
	{
		if (mp_Certificates.f_IsEmpty())
			return NStr::CStr();

		return CCertificate::fs_GetCertificateName(mp_Certificates[umint(0)].m_Data);
	}

	NStr::CStr CSSLConnectionResult::f_GetPeerCertificateDistinguishedName_RFC2253() const
	{
		if (mp_Certificates.f_IsEmpty())
			return NStr::CStr();

		return CCertificate::fs_GetCertificateDistinguishedName_RFC2253(mp_Certificates[umint(0)].m_Data);
	}

	NStr::CStr CSSLConnectionResult::f_GetPeerCertificateFingerprint() const
	{
		if (mp_Certificates.f_IsEmpty())
			return NStr::CStr();

		return CCertificate::fs_GetCertificateFingerprint(mp_Certificates[umint(0)].m_Data);
	}

	NStr::CStr CSSLConnectionResult::fp_GetLibraryStringForError(int _Error) const
	{
		using namespace NStr;

		return fg_RunProtectRegisters
			(
				[&]() -> NStr::CStr
				{
					if (_Error == EMiscError_HostnameMisMatch)
						return "Hostname mismatch (valid hostnames in certificate: {})"_f << CCertificate::fs_GetCertificateHostnamesStr(f_GetPeerCertificate());
					else
						return NStr::CStr(X509_verify_cert_error_string(_Error));
				}
			)
		;
	}

	NStr::CStr CSSLConnectionResult::fp_StringForError(int _Error) const
	{
		switch (_Error)
		{
		case X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT: return "Unable to get issuer certificate";
		case X509_V_ERR_UNABLE_TO_GET_CRL: return "Unable to get CRL";
		case X509_V_ERR_UNABLE_TO_DECRYPT_CERT_SIGNATURE: return "Unable to decrypt certificate signature";
		case X509_V_ERR_UNABLE_TO_DECRYPT_CRL_SIGNATURE: return "Unable to decrypt CRL signature";
		case X509_V_ERR_UNABLE_TO_DECODE_ISSUER_PUBLIC_KEY: return "Unable to decode issuer public key";
		case X509_V_ERR_CERT_SIGNATURE_FAILURE: return "Certificate signature failure";
		case X509_V_ERR_CRL_SIGNATURE_FAILURE: return "CRL signature failure";
		case X509_V_ERR_CERT_NOT_YET_VALID: return "Certificate is not yet valid (notBefore date is after current time)";
		case X509_V_ERR_CERT_HAS_EXPIRED: return "Certificate has expired (notAfter date is before the current time)";
		case X509_V_ERR_CRL_NOT_YET_VALID: return "CRL not yet valid";
		case X509_V_ERR_CRL_HAS_EXPIRED: return "CRL has expired";
		case X509_V_ERR_ERROR_IN_CERT_NOT_BEFORE_FIELD: return "Format error in certificate notBefore field";
		case X509_V_ERR_ERROR_IN_CERT_NOT_AFTER_FIELD: return "Format error in certificate notAfter field";
		case X509_V_ERR_ERROR_IN_CRL_LAST_UPDATE_FIELD: return "Format error in CRL lastUpdate field";
		case X509_V_ERR_ERROR_IN_CRL_NEXT_UPDATE_FIELD: return "Format error in CRL nextUpdate field";
		case X509_V_ERR_OUT_OF_MEM: return "Out of memory";
		case X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT: return "The certificate is self signed and cannot be found in the list of trusted certificates";
		case X509_V_ERR_SELF_SIGNED_CERT_IN_CHAIN: return "Self signed certificate in chain";
		case X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY: return "Unable to get issuer certificate locally";
		case X509_V_ERR_UNABLE_TO_VERIFY_LEAF_SIGNATURE: return "Unable to verify leaf signature (the chain contains only one certificate and it is not self signed)";
		case X509_V_ERR_CERT_CHAIN_TOO_LONG: return "Certificate chain too long";
		case X509_V_ERR_CERT_REVOKED: return "Certificate is revoked";
		case X509_V_ERR_INVALID_CA: return "Invalid certificate authority";
		case X509_V_ERR_PATH_LENGTH_EXCEEDED: return "Path length exceeded";
		case X509_V_ERR_INVALID_PURPOSE: return "Unsupported certificate purpose";
		case X509_V_ERR_CERT_UNTRUSTED: return "Certificate untrusted (the root CA is not marked as trusted for the specified purpose)";
		case X509_V_ERR_CERT_REJECTED: return "Certificate rejected (the root CA is marked to reject the specified purpose)";
		case X509_V_ERR_SUBJECT_ISSUER_MISMATCH: return "Subject issuer mismatch";
		case X509_V_ERR_AKID_SKID_MISMATCH: return "Authority and subject key identifier mismatch";
		case X509_V_ERR_AKID_ISSUER_SERIAL_MISMATCH: return "Authority and issuer serial number mismatch";
		case X509_V_ERR_KEYUSAGE_NO_CERTSIGN: return "Key usage does not include certificate signing";
		case X509_V_ERR_UNABLE_TO_GET_CRL_ISSUER: return "Key usage does not include certificate signing";
		case X509_V_ERR_UNHANDLED_CRITICAL_EXTENSION: return "Key usage does not include certificate signing";
		case X509_V_ERR_KEYUSAGE_NO_CRL_SIGN: return "No CRL signature";
		case X509_V_ERR_UNHANDLED_CRITICAL_CRL_EXTENSION: return "Unhandled critical CRL extension";
		case X509_V_ERR_INVALID_NON_CA: return "Invalid non certificate authority";
		case X509_V_ERR_PROXY_PATH_LENGTH_EXCEEDED: return "Proxy path length exceeded";
		case X509_V_ERR_KEYUSAGE_NO_DIGITAL_SIGNATURE: return "Key usage - no digital signature";
		case X509_V_ERR_PROXY_CERTIFICATES_NOT_ALLOWED: return "Proxy certificate are not allowed";
		case X509_V_ERR_INVALID_EXTENSION: return "Invalid or inconsistent certificate extension";
		case X509_V_ERR_INVALID_POLICY_EXTENSION: return "Invalid or inconsistent certificate policy extension";
		case X509_V_ERR_NO_EXPLICIT_POLICY: return "The verification flags were set to require an explicit policy but none was present";
		case X509_V_ERR_DIFFERENT_CRL_SCOPE: return "Different CRL scope";
		case X509_V_ERR_UNSUPPORTED_EXTENSION_FEATURE: return "Unsupported extension feature";
		case X509_V_ERR_UNNESTED_RESOURCE: return "Unnested resource";
		case X509_V_ERR_PERMITTED_VIOLATION: return "Permitted subtree violation";
		case X509_V_ERR_EXCLUDED_VIOLATION: return "Excluded subtree violation";
		case X509_V_ERR_SUBTREE_MINMAX: return "Name constraints minimum and maximum not supported";
		case X509_V_ERR_UNSUPPORTED_CONSTRAINT_TYPE: return "Unsupported or invalid name constraint type";
		case X509_V_ERR_UNSUPPORTED_CONSTRAINT_SYNTAX: return "Unsupported or invalid name constraint type";
		case X509_V_ERR_UNSUPPORTED_NAME_SYNTAX: return "Unsupported or invalid name constraint type";
		case X509_V_ERR_CRL_PATH_VALIDATION_ERROR: return "CRL path validation error";
		case EMiscError_HostnameMisMatch:
			return NStr::CStr::CFormat("Hostname mismatch (valid hostnames in certificate: {0})") << CCertificate::fs_GetCertificateHostnamesStr(f_GetPeerCertificate());
		case EMiscError_InvalidCertificateAuthorityLocation: return "Invalid certificate authority certificate location";
		case EMiscError_InvalidPublicCertificate: return "Invalid public certificate";
		case EMiscError_InvalidPrivateKey: return "Invalid private key";
		case EMiscError_CertificatePrivateKeyMisMatch: return "Public & Private key mismatch error.";
		case EMiscError_InvalidCRLData: return "Invalid certificate revocation list";
		case EMiscError_InvalidCRLPath: return "Invalid certificate revocation list path";
		case EMiscError_InvalidCertificateAuthorityData: return "Invalid certificate authority certificate";
		case EMiscError_InternalError: return "Internal error";
		case EMiscError_MismatchingSpecificCertificate: return "Mismatching specific certificate";
		}

		return NStr::CStr::CFormat("Unknown error: {}") << _Error;
	}

	bool CSSLConnectionResult::fsp_IsTrustError(int _Error)
	{
		if
		(
			_Error == X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY
			|| _Error == X509_V_ERR_UNABLE_TO_VERIFY_LEAF_SIGNATURE
			|| _Error == X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT
			|| _Error == X509_V_ERR_CERT_UNTRUSTED
			|| _Error == X509_V_ERR_UNABLE_TO_GET_CRL
		)
		{
			return true;
		}

		return false;
	}
}
