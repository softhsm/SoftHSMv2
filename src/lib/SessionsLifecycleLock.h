/*
 * Copyright (c) 2026 SoftHSM contributors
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
 * WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
 * DISCLAIMED. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY DIRECT,
 * INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
 * (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
 * SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT,
 * STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING
 * IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */

/*****************************************************************************
 SessionsLifecycleLock.h

 Shared/exclusive lock between C_OpenSession (shared) and C_CloseAllSessions
 (exclusive). Opening sessions in parallel is fine, but none may be registered
 while all sessions of a slot are being closed.

 Built only from MutexFactory mutexes, so it works with the locking callbacks the
 application supplied to C_Initialize, including callbacks on user-level threads:
 a waiting thread blocks in the callback and never spins.

 The lock is striped. A shared locker takes one stripe, chosen per thread, so
 shared lockers on different threads rarely contend. The exclusive locker takes
 every stripe in order, which excludes all shared lockers.
 *****************************************************************************/

#ifndef _SOFTHSM_V2_SESSIONSLIFECYCLELOCK_H
#define _SOFTHSM_V2_SESSIONSLIFECYCLELOCK_H

#include "MutexFactory.h"

#include <atomic>
#include <cstddef>

// Not recursive. Create it after the MutexFactory has been configured.
class SessionsLifecycleLock
{
public:
	SessionsLifecycleLock()
	{
		for (size_t i = 0; i < STRIPES; i++)
			stripes[i] = MutexFactory::i()->getMutex();
	}

	~SessionsLifecycleLock()
	{
		for (size_t i = 0; i < STRIPES; i++)
			MutexFactory::i()->recycleMutex(stripes[i]);
	}

	SessionsLifecycleLock(const SessionsLifecycleLock&) = delete;
	SessionsLifecycleLock& operator=(const SessionsLifecycleLock&) = delete;

	class Shared
	{
	public:
		explicit Shared(SessionsLifecycleLock& l) : mutex(l.stripes[stripeOfThread()]) { mutex->lock(); }
		~Shared() { mutex->unlock(); }
		Shared(const Shared&) = delete;
		Shared& operator=(const Shared&) = delete;
	private:
		Mutex* mutex;
	};

	class Exclusive
	{
	public:
		explicit Exclusive(SessionsLifecycleLock& l) : lock(l)
		{
			for (size_t i = 0; i < STRIPES; i++)
				lock.stripes[i]->lock();
		}

		~Exclusive()
		{
			for (size_t i = STRIPES; i > 0; i--)
				lock.stripes[i - 1]->unlock();
		}

		Exclusive(const Exclusive&) = delete;
		Exclusive& operator=(const Exclusive&) = delete;
	private:
		SessionsLifecycleLock& lock;
	};

private:
	static const size_t STRIPES = 16;

	// Threads get consecutive stripes in the order they first open a session
	static size_t stripeOfThread()
	{
		static std::atomic<size_t> next(0);
		thread_local size_t stripe = next.fetch_add(1) % STRIPES;
		return stripe;
	}

	Mutex* stripes[STRIPES];
};

#endif // !_SOFTHSM_V2_SESSIONSLIFECYCLELOCK_H
