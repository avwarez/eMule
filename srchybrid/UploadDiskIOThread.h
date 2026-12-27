//this file is part of eMule
//Copyright (C)2002-2026 Merkur ( strEmail.Format("%s@%s", "devteam", "emule-project.net") / https://www.emule-project.net )
//
//This program is free software; you can redistribute it and/or
//modify it under the terms of the GNU General Public License
//as published by the Free Software Foundation; either
//version 2 of the License, or (at your option) any later version.
//
//This program is distributed in the hope that it will be useful,
//but WITHOUT ANY WARRANTY; without even the implied warranty of
//MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
//GNU General Public License for more details.
//
//You should have received a copy of the GNU General Public License
//along with this program; if not, write to the Free Software
//Foundation, Inc., 675 Mass Ave, Cambridge, MA 02139, USA.
#pragma once
#include <atomic>
#include "MapKey.h"

class Packet;
class CUpDownClient;
typedef CTypedPtrList<CPtrList, Packet*> CPacketList;

struct UploadingToClient_Struct;

struct OverlappedRead_Struct
{
	OVERLAPPED				oOverlap; // must be the first member
	CKnownFile				*pFile;
	UploadingToClient_Struct *pUploadClientStruct;
	uint64					uStartOffset;
	uint64					uEndOffset;
	BYTE					*pBuffer;
	POSITION				pos; // in m_listPendingIO, NULL if the read failed at once
	ULONGLONG				ullStart; // 97p: when the read was started, in 100 ns without the time the PC slept (97zk)
};

class CUploadDiskIOThread : public CWinThread
{
	DECLARE_DYNCREATE(CUploadDiskIOThread)
public:
	CUploadDiskIOThread();
	~CUploadDiskIOThread();
	CUploadDiskIOThread(const CUploadDiskIOThread&) = delete;
	CUploadDiskIOThread& operator=(const CUploadDiskIOThread&) = delete;

	void		EndThread();	//completionkey == 0
	void		WakeUpCall();	//completionkey == WAKEUP
	static void	DissociateFile(CKnownFile *pFile);
	void		LowerPriorityOfTroubledFiles(); // 97p: main thread only

private:
	static UINT AFX_CDECL RunProc(LPVOID pParam);
	UINT		RunInternal();
	BOOL		GetNextCompletion(DWORD &dwRead, ULONG_PTR &completionKey, OverlappedRead_Struct *&pCurIO, DWORD dwWait);
	void		ReportReadError(const OverlappedRead_Struct &OverlappedRead, DWORD dwError);
	void		ReportTroubledFile(const CKnownFile *pFile);
	void		FreeFailedIO();

	bool		AssociateFile(CKnownFile *pFile);
	static bool ShouldCompressBasedOnFilename(const CString &strFileName);
	void		StartCreateNextBlockPackage(UploadingToClient_Struct *pUploadClientStruct);
	void		ReadCompletionRoutine(DWORD dwRead, const OverlappedRead_Struct *pOvRead);

	static void CreatePackedPackets(const OverlappedRead_Struct &OverlappedRead, CPacketList &rOutPacketList);
	static void CreateStandardPackets(const OverlappedRead_Struct &OverlappedRead, CPacketList &rOutPacketList);

	CEvent		m_eventThreadEnded;
	CTypedPtrList<CPtrList, OverlappedRead_Struct*>	m_listPendingIO;
	// 97zn: reads that failed at once. Windows sends no packet for them, Wine does, and the packet
	// points to the structure: it is deleted only once the port has been emptied
	CTypedPtrList<CPtrList, OverlappedRead_Struct*>	m_listFailedIO;
	// 97p: files a read failed or was slow on, for LowerPriorityOfTroubledFiles()
	CMap<CSKey, const CSKey&, bool, bool> m_mapTroubledFiles;
	CCriticalSection m_csTroubledFiles;

	HANDLE		m_hPort;
#ifdef _DEBUG
	uint64		dbgDataReadPending;
#endif
	std::atomic<char> m_Run; //0 - not running; 1 - idle; 2 - processing
	std::atomic<char> m_bNewData;
	bool		m_bSignalThrottler;
};