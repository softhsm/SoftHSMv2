/*
 * Copyright (c) 2010 .SE (The Internet Infrastructure Foundation)
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS OR
 * IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
 * WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY
 * DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE
 * GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER
 * IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR
 * OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN
 * IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

/*****************************************************************************
 Session.h

 This class represents a single session
 *****************************************************************************/

#ifndef _SOFTHSM_V2_SESSION_H
#define _SOFTHSM_V2_SESSION_H

#include <atomic>
#include "Slot.h"
#include "FindOperation.h"
#include "HashAlgorithm.h"
#include "MacAlgorithm.h"
#include "AsymmetricAlgorithm.h"
#include "SymmetricAlgorithm.h"
#include "MechanismParam.h"
#include "Token.h"
#include "MutexFactory.h"
#include "cryptoki.h"

#define SESSION_OP_NONE			0x0
#define SESSION_OP_FIND			0x1
#define SESSION_OP_ENCRYPT		0x2
#define SESSION_OP_DECRYPT		0x3
#define SESSION_OP_DIGEST		0x4
#define SESSION_OP_SIGN			0x5
#define SESSION_OP_VERIFY		0x6
#define SESSION_OP_DIGEST_ENCRYPT	0x7
#define SESSION_OP_DECRYPT_DIGEST	0x8
#define SESSION_OP_SIGN_ENCRYPT		0x9
#define SESSION_OP_DECRYPT_VERIFY	0x10

class Session
{
public:
	Session(Slot* inSlot, bool inIsReadWrite, CK_VOID_PTR inPApplication, CK_NOTIFY inNotify);

	// Destructor
	virtual ~Session();

	// Slot and token
	Slot* getSlot();
	Token* getToken();

	// Session properties
	CK_RV getInfo(CK_SESSION_INFO_PTR pInfo);
	bool isRW();
	CK_STATE getState();
	void setHandle(CK_SESSION_HANDLE inHSession);
	CK_SESSION_HANDLE getHandle();

	// Operations
	int getOpType();
	void setOpType(int inOperation);
	void resetOp();

	// Mark the current operation as using a private object. It is reset by
	// getOpType() once the token's logout count differs from logoutCount.
	void setPrivateOp(unsigned long logoutCount);

	// Serialises the calls that use the operation state of this session (find, digest,
	// sign, verify, encrypt, decrypt). The state is not thread safe, and an application
	// that overlaps two calls on one session, e.g. when it abandons a call that timed
	// out and starts the next one, would otherwise corrupt it. Hold it with a MutexLocker
	// for the whole C_ function, after the SessionRef.
	//
	// The PKCS #11 specification leaves the use of one session by several threads at the
	// same time undefined (3.2, section 5.1.2, the note for CKR_SESSION_CLOSED). This is
	// hardening, so that such an application gets errors instead of a crash.
	//
	// The mutex is NOT recursive: a function that holds it must not call another one
	// that takes it, or it deadlocks.
	Mutex* getOpMutex() { return opMutex; }

	// Find
	void setFindOp(FindOperation *inFindOp);
	FindOperation *getFindOp();

	// Digest
	void setDigestOp(HashAlgorithm* inDigestOp);
	HashAlgorithm* getDigestOp();
	void setHashAlgo(HashAlgo::Type inHashAlgo);
	HashAlgo::Type getHashAlgo();

	// Mac
	void setMacOp(MacAlgorithm* inMacOp);
	MacAlgorithm* getMacOp();

	// Asymmetric Crypto
	void setAsymmetricCryptoOp(AsymmetricAlgorithm* inAsymmetricCryptoOp);
	AsymmetricAlgorithm* getAsymmetricCryptoOp();

	// Symmetric Crypto
	void setSymmetricCryptoOp(SymmetricAlgorithm* inSymmetricCryptoOp);
	SymmetricAlgorithm* getSymmetricCryptoOp();

	void setMechanism(AsymMech::Type inMechanism);
	AsymMech::Type getMechanism();

	void setParameters(void* inParam, size_t inParamLen);
	void* getParameters(size_t& inParamLen);

	void setMechanismParam(MechanismParam* mechanismParam);
	MechanismParam* getMechanismParam();

	void setReAuthentication(bool inReAuthentication);
	bool getReAuthentication();

	void setAllowMultiPartOp(bool inAllowMultiPartOp);
	bool getAllowMultiPartOp();

	void setAllowSinglePartOp(bool inAllowSinglePartOp);
	bool getAllowSinglePartOp();

	void setPublicKey(PublicKey* inPublicKey);
	PublicKey* getPublicKey();

	void setPrivateKey(PrivateKey* inPrivateKey);
	PrivateKey* getPrivateKey();

	void setSymmetricKey(SymmetricKey* inSymmetricKey);
	SymmetricKey* getSymmetricKey();

	// Reference counting. A new session holds one reference, owned by the session
	// manager. Everybody else that uses a session obtained from the session or handle
	// manager holds it with a SessionRef, so that a concurrent C_CloseSession or
	// C_CloseAllSessions cannot delete it under them.
	void acquire() noexcept
	{
		refCount.fetch_add(1, std::memory_order_relaxed);
	}

	void release() noexcept
	{
		if (refCount.fetch_sub(1, std::memory_order_acq_rel) == 1)
		{
			delete this;
		}
	}

private:
	// Constructor
	Session();

	// Slot and token
	Slot* slot;
	Token* token;

	// Application data (not in use)
	CK_VOID_PTR pApplication;
	CK_NOTIFY notify;

	// Session properties
	bool isReadWrite;
	CK_SESSION_HANDLE hSession;

	// Operations
	int operation;

	// The operation uses a private object, and the token logout count when it started
	bool privateOp;
	unsigned long privateOpLogoutCount;

	// Find
	FindOperation *findOp;

	// Digest
	HashAlgorithm* digestOp;
	HashAlgo::Type hashAlgo;

	// Mac
	MacAlgorithm* macOp;

	// Asymmetric Crypto
	AsymmetricAlgorithm* asymmetricCryptoOp;

	// Symmetric Crypto
	SymmetricAlgorithm* symmetricCryptoOp;

	AsymMech::Type mechanism;
	void* param;
	size_t paramLen;
	MechanismParam* mechanismParam;
	bool reAuthentication;
	bool allowMultiPartOp;
	bool allowSinglePartOp;
	PublicKey* publicKey;
	PrivateKey* privateKey;

	// Symmetric Crypto
	SymmetricKey* symmetricKey;

	// Reference count; the session manager owns the initial reference
	std::atomic<unsigned long> refCount{1};

	// Guards the operation state above, see getOpMutex()
	Mutex* opMutex;
};

// Owning reference to a Session, released on destruction. SessionManager::getSession()
// and HandleManager::getSession() return one. Keep it in a named variable for as long
// as the session is used.
class SessionRef
{
public:
	SessionRef() : session(nullptr) {}

	// Takes over a reference that has already been acquired for the caller.
	explicit SessionRef(Session* inSession) : session(inSession) {}

	SessionRef(SessionRef&& other) noexcept : session(other.session) { other.session = nullptr; }

	SessionRef& operator=(SessionRef&& other) noexcept
	{
		if (this != &other)
		{
			reset();
			session = other.session;
			other.session = nullptr;
		}
		return *this;
	}

	SessionRef(const SessionRef&) = delete;
	SessionRef& operator=(const SessionRef&) = delete;

	~SessionRef() { reset(); }

	// Converting a temporary would drop the reference at the end of the statement and
	// leave a dangling pointer, so only a named SessionRef converts. Use get() to
	// inspect a temporary within one expression.
	operator Session*() const & { return session; }
	operator Session*() const && = delete;
	Session* operator->() const { return session; }
	Session* get() const { return session; }

private:
	void reset()
	{
		if (session != nullptr)
		{
			session->release();
			session = nullptr;
		}
	}

	Session* session;
};

#endif // !_SOFTHSM_V2_SESSION_H
