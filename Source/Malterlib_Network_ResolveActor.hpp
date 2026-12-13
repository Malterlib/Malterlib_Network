// Copyright © Unbroken AB
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception

#pragma once

namespace NMib::NNetwork
{
	// Releasing m_Cancel can set a cancellation error in the future. Destruction and move assignment
	// mark the result as discarded before releasing either member to avoid an unobserved exception.
	template <typename t_CResult>
	CResolveActor::TCLookup<t_CResult>::~TCLookup()
	{
		if (m_Result.f_IsValid())
			m_Result.f_DiscardResult();
	}

	template <typename t_CResult>
	auto CResolveActor::TCLookup<t_CResult>::operator = (TCLookup &&_Other) -> TCLookup &
	{
		if (m_Result.f_IsValid())
			m_Result.f_DiscardResult();

		m_Result = fg_Move(_Other.m_Result);
		m_Cancel = fg_Move(_Other.m_Cancel);

		return *this;
	}
}
