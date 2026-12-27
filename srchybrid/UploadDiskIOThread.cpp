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
#include "StdAfx.h"
#include <timeapi.h>
#include "updownclient.h"
#include "uploaddiskiothread.h"
#include "emule.h"
#include "UploadQueue.h"
#include "sharedfilelist.h"
#include "partfile.h"
#include "log.h"
#include "preferences.h"
#include "emuledlg.h"
#include "SharedFilesWnd.h"
#include "safefile.h"
#include "listensocket.h"
#include "packets.h"
#include "Statistics.h"
#include "UploadBandwidthThrottler.h"
#include "zlib/zlib.h"

#ifdef _DEBUG
#define new DEBUG_NEW
#undef THIS_FILE
static char THIS_FILE[] = __FILE__;
#endif

#define SLOT_COMPRESSION_DATARATE		(1000 * 1024)	// Data rate for a single client from which we start to check if we need to disable compression
#define BIGBUFFER_MINDATARATE			(75 * 1024)

#define RUN_STOP	0
#define RUN_IDLE	1
#define RUN_WORK	2
#define WAKEUP		((ULONG_PTR)(~0))

// 97p: a read that takes this long is logged and lowers the file's priority, see ReadCompletionRoutine()
#define SLOW_READ_MS	SEC2MS(20)

// 97p: GetQueuedCompletionStatus() also returns FALSE when the packet it hands over is a read
// that failed. That read is handed on as one that read nothing, so that ReadCompletionRoutine()
// drops the upload it was for and the thread goes on; FALSE is returned only when nothing was
// dequeued (the drain is over, or the port itself failed).
BOOL CUploadDiskIOThread::GetNextCompletion(DWORD &dwRead, ULONG_PTR &completionKey, OverlappedRead_Struct *&pCurIO, DWORD dwWait)
{
	pCurIO = NULL;
	const BOOL bRead = ::GetQueuedCompletionStatus(m_hPort, &dwRead, &completionKey, (LPOVERLAPPED*)&pCurIO, dwWait);
	if (pCurIO != NULL && pCurIO->pos == NULL) {
		// 97zn: the packet of a read that failed at once, which was dealt with there (see m_listFailedIO)
		pCurIO = NULL;
		completionKey = WAKEUP;
		return TRUE;
	}
	if (bRead)
		return TRUE;
	const DWORD dwError = ::GetLastError();
	if (pCurIO != NULL) {
		ReportReadError(*pCurIO, dwError);
		dwRead = 0;
		return TRUE;
	}
	if (dwError != WAIT_TIMEOUT)
		theApp.QueueLogLineEx(LOG_ERROR, _T("Upload disk I/O: waiting for disk reads failed, error %lu: %s - no upload gets data until eMule restarts")
			, dwError, (LPCTSTR)GetErrorMessage(dwError, 1));
	::SetLastError(dwError);
	return FALSE;
}

// 97zo: a read may also fail at once, as most do under Wine: that is reported in the same way
void CUploadDiskIOThread::ReportReadError(const OverlappedRead_Struct &OverlappedRead, DWORD dwError)
{
	const CKnownFile *pFile = OverlappedRead.pFile;
	// a read that eMule cancelled itself, by closing the file under it (DissociateFile()), says nothing about the disk
	if (dwError == ERROR_OPERATION_ABORTED || pFile->m_hRead == INVALID_HANDLE_VALUE)
		theApp.QueueDebugLogLineEx(LOG_INFO, _T("Upload disk I/O: reading \"%s\" at %I64u-%I64u was cancelled, error %lu")
			, (LPCTSTR)pFile->GetFileName(), OverlappedRead.uStartOffset, OverlappedRead.uEndOffset, dwError);
	else {
		theApp.QueueLogLineEx(LOG_ERROR, _T("Upload disk I/O: reading \"%s\" at %I64u-%I64u failed, error %lu: %s - the upload it was for is stopped, the others go on")
			, (LPCTSTR)pFile->GetFileName(), OverlappedRead.uStartOffset, OverlappedRead.uEndOffset, dwError, (LPCTSTR)GetErrorMessage(dwError, 1));
		ReportTroubledFile(pFile);
	}
}

void CUploadDiskIOThread::ReportTroubledFile(const CKnownFile *pFile)
{
	CSingleLock lock(&m_csTroubledFiles, TRUE);
	m_mapTroubledFiles[CSKey(pFile->GetFileHash())] = true;
}

// 97p: a file that cannot be read from its disk, or only very slowly, gets fewer upload slots from
// then on, and the user is told, so that the disk can be looked at; the priority stays until set again
void CUploadDiskIOThread::LowerPriorityOfTroubledFiles()
{
	CList<CSKey> listFiles;
	m_csTroubledFiles.Lock();
	for (POSITION pos = m_mapTroubledFiles.GetStartPosition(); pos != NULL;) {
		CSKey key;
		bool bDummy;
		m_mapTroubledFiles.GetNextAssoc(pos, key, bDummy);
		listFiles.AddTail(key);
	}
	m_mapTroubledFiles.RemoveAll();
	m_csTroubledFiles.Unlock();

	while (!listFiles.IsEmpty()) {
		const CSKey key(listFiles.RemoveHead());
		CKnownFile *pFile = theApp.sharedfiles->GetFileByID(key.m_key);
		if (pFile == NULL || (pFile->GetUpPriority() == PR_VERYLOW && !pFile->IsAutoUpPriority()))
			continue;
		const CString strBefore(pFile->GetUpPriorityDisplayString());
		pFile->SetAutoUpPriority(false);
		pFile->SetUpPriority(PR_VERYLOW);
		LogWarning(_T("Upload disk I/O: \"%s\" cannot be read reliably from its disk (see above) - its upload priority goes from %s to %s until you set it again")
			, (LPCTSTR)pFile->GetFileName(), (LPCTSTR)strBefore, (LPCTSTR)pFile->GetUpPriorityDisplayString());
		if (theApp.emuledlg->sharedfileswnd->m_hWnd)
			theApp.emuledlg->sharedfileswnd->sharedfilesctrl.UpdateFile(pFile);
	}
}

IMPLEMENT_DYNCREATE(CUploadDiskIOThread, CWinThread)

CUploadDiskIOThread::CUploadDiskIOThread()
	: m_eventThreadEnded(FALSE, TRUE)
	, m_hPort()
#ifdef _DEBUG
	, dbgDataReadPending()
#endif
	, m_Run(RUN_STOP)
	, m_bNewData()
	, m_bSignalThrottler()
{
	ASSERT(theApp.uploadqueue != NULL);
	AfxBeginThread(RunProc, (LPVOID)this);
}

CUploadDiskIOThread::~CUploadDiskIOThread()
{
	ASSERT(!m_hPort && !m_Run);
}

UINT AFX_CDECL CUploadDiskIOThread::RunProc(LPVOID pParam)
{
	DbgSetThreadName("UploadDiskIOThread");
	InitThreadLocale();
	return pParam ? static_cast<CUploadDiskIOThread*>(pParam)->RunInternal() : 1;
}

void CUploadDiskIOThread::EndThread()
{
	m_Run = RUN_STOP;
	PostQueuedCompletionStatus(m_hPort, 0, 0, NULL);
	m_eventThreadEnded.Lock();
}

UINT CUploadDiskIOThread::RunInternal()
{
	m_hPort = ::CreateIoCompletionPort(INVALID_HANDLE_VALUE, 0, 0, 1);
	if (!m_hPort)
		return ::GetLastError();

	DWORD dwRead = 0;
	ULONG_PTR completionKey = 0;
	OverlappedRead_Struct *pCurIO = NULL;
	m_Run = RUN_IDLE;
	while (m_Run
			&& GetNextCompletion(dwRead, completionKey, pCurIO, INFINITE)
			&& completionKey)
	{
		m_Run = RUN_WORK;
		//start new reads
		CCriticalSection *pcsUploadListRead = NULL;
		const CUploadingPtrList &rUploadList = theApp.uploadqueue->GetUploadListTS(&pcsUploadListRead);
		pcsUploadListRead->Lock();
		for (POSITION pos = rUploadList.GetHeadPosition(); pos != NULL;)
			StartCreateNextBlockPackage(rUploadList.GetNext(pos));
		m_bNewData.exchange(0);
		pcsUploadListRead->Unlock();

		//check completed I/O
		do {
			if (!completionKey)
				break;
			if (completionKey != WAKEUP) //ignore wakeups
				ReadCompletionRoutine(dwRead, pCurIO);
		} while (GetNextCompletion(dwRead, completionKey, pCurIO, 0));
		FreeFailedIO();

		if (!completionKey) //thread termination
			break;
		m_Run = RUN_IDLE;
		// if we have put a new data on any socket, tell the throttler
		if (m_bSignalThrottler && theApp.uploadBandwidthThrottler != NULL) {
			theApp.uploadBandwidthThrottler->NewUploadDataAvailable();
			m_bSignalThrottler = false;
		}
		// 97p: also with reads pending, as a slow one must not hold up the others
		if (m_bNewData.exchange(0))
			PostQueuedCompletionStatus(m_hPort, 0, WAKEUP, NULL);
	}
	m_Run = RUN_STOP;

	//Improper termination of asynchronous I/O follows...
	//close file handles to release the I/O completion port
	while (!m_listPendingIO.IsEmpty())
		ReadCompletionRoutine(0, m_listPendingIO.RemoveHead());

	::CloseHandle(m_hPort);
	m_hPort = 0;
	FreeFailedIO();

	m_eventThreadEnded.SetEvent();
	return 0;
}

// 97zn: the port has been emptied, so no packet refers to these any more
void CUploadDiskIOThread::FreeFailedIO()
{
	while (!m_listFailedIO.IsEmpty())
		delete m_listFailedIO.RemoveHead();
}

bool CUploadDiskIOThread::AssociateFile(CKnownFile *pFile)
{
	ASSERT(m_hPort && m_Run);
	if (pFile && pFile->m_hRead == INVALID_HANDLE_VALUE && !pFile->bNoNewReads) {
		CString fullname = (pFile->IsPartFile()
			? RemoveFileExtension(static_cast<const CPartFile*>(pFile)->GetFullName())
			: pFile->GetFilePath());
		pFile->m_hRead = ::CreateFile(fullname, GENERIC_READ, FILE_SHARE_WRITE | FILE_SHARE_READ | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
		if (pFile->m_hRead == INVALID_HANDLE_VALUE) {
			const DWORD dwError = ::GetLastError();
			theApp.QueueLogLineEx(LOG_ERROR, _T("Upload disk I/O: opening \"%s\" failed, error %lu: %s - the upload it was for is stopped, the others go on")
				, (LPCTSTR)fullname, dwError, (LPCTSTR)GetErrorMessage(dwError, 1));
			// 97zo: a file that is gone, or that another program keeps for itself, says nothing about the disk
			if (dwError != ERROR_FILE_NOT_FOUND && dwError != ERROR_PATH_NOT_FOUND && dwError != ERROR_ACCESS_DENIED && dwError != ERROR_SHARING_VIOLATION)
				ReportTroubledFile(pFile);
			return false;
		}
		if (m_hPort != ::CreateIoCompletionPort(pFile->m_hRead, m_hPort, (ULONG_PTR)pFile, 0)) {
			theApp.QueueDebugLogLineEx(LOG_ERROR, _T("Failed to associate \"%s\" with reading IOCP: %s"), (LPCTSTR)fullname, (LPCTSTR)GetErrorMessage(::GetLastError(), 1));
			DissociateFile(pFile);
			return false;
		}
		pFile->bCompress = ShouldCompressBasedOnFilename(fullname);
	}
	return true;
}

void CUploadDiskIOThread::DissociateFile(CKnownFile *pFile)
{
	ASSERT(pFile);
	if (pFile->m_hRead != INVALID_HANDLE_VALUE) {
		VERIFY(::CloseHandle(pFile->m_hRead));
		pFile->m_hRead = INVALID_HANDLE_VALUE;
	}
}

void CUploadDiskIOThread::StartCreateNextBlockPackage(UploadingToClient_Struct *pUploadClientStruct)
{
	if (pUploadClientStruct->m_bIOError || pUploadClientStruct->m_BlockRequests_queue.IsEmpty())
		return;
	// when calling this function we already have a lock on the uploadlist
	// (so pUploadClientStruct and its members are safe in terms of not getting deleted/changed)
	CUpDownClient *pClient = pUploadClientStruct->m_pClient;
	CClientReqSocket *pSock = pClient->socket;
	if (pSock == NULL || !pSock->IsConnected())
		return;

	// now also get a lock on the Block lists
	CSingleLock lockBlockLists(&pUploadClientStruct->m_csBlockListsLock, TRUE);
	// See if we can do an early return.
	// There may be no new blocks to load from disk and add to buffer, or buffer may be large enough already.

	uint64 nCurQueueSessionPayloadUp = pClient->GetQueueSessionPayloadUp();
	// GetQueueSessionPayloadUp is probably outdated so also add the value reported by the sockets as sent
	nCurQueueSessionPayloadUp += pSock->GetSentPayloadSinceLastCall(false);
	uint64 addedPayloadQueueSession = pClient->GetQueueSessionUploadAdded();
	// buffer at least 1 block (180KB) for normal uploads, and 5 blocks (~900KB) for fast uploads
	const uint32 nBufferLimit = (pClient->GetUploadDatarate() > BIGBUFFER_MINDATARATE) ? (5 * EMBLOCKSIZE + 1) : (EMBLOCKSIZE + 1);

	if (addedPayloadQueueSession > nCurQueueSessionPayloadUp && addedPayloadQueueSession - nCurQueueSessionPayloadUp >= nBufferLimit)
		return; // the buffered data is large enough already

	try {
		// Get more data if currently buffered was less than nBufferLimit Bytes
		while (!pUploadClientStruct->m_BlockRequests_queue.IsEmpty()
			&& (addedPayloadQueueSession <= nCurQueueSessionPayloadUp || addedPayloadQueueSession - nCurQueueSessionPayloadUp < nBufferLimit))
		{
			Requested_Block_Struct *currentblock = pUploadClientStruct->m_BlockRequests_queue.GetHead();
			if (!md4equ(currentblock->FileID, pClient->GetUploadFileID())) {
				// the UploadFileID differs. That's normally not a problem, we just switch it, but
				// we don't want to do so in this thread for synchronization issues. So return and wait
				// until the main thread which checks the block request periodically does so.
				// This should happen very rarely anyway so no problem performance wise
				theApp.QueueDebugLogLine(false, _T("CUploadDiskIOThread::StartCreateNextBlockPackage: Switched fileid, waiting for the main thread"));
				return;
			}

			CKnownFile *pFile = theApp.sharedfiles->GetFileByID(currentblock->FileID);
			if (pFile == NULL)
				throwCStr(_T("CUploadDiskIOThread::StartCreateNextBlockPackage: shared file not found"));
			CFileDiskUse fileUse; // 97zza: for this pass only, a read that is started counts its own
			fileUse.Set(pFile);
			if (pFile->bNoNewReads) //should be moving to incoming
				return;

			// we already have done all important sanity checks for the block request in the main thread when adding it; just redo some quick important ones
			if (currentblock->StartOffset >= currentblock->EndOffset || currentblock->EndOffset > pFile->GetFileSize())
				throwCStr(_T("Invalid Block Offsets"));
			uint64 uTogo = currentblock->EndOffset - currentblock->StartOffset;
			if (uTogo > EMBLOCKSIZE * 3)
				throw GetResString(IDS_ERR_LARGEREQBLOCK);

			if (!AssociateFile(pFile))
				throwCStr(_T("StartCreateNextBlockPackage: cannot open CKnownFile"));

			// initiate read
			OverlappedRead_Struct *pOverlappedRead = new OverlappedRead_Struct;
			pOverlappedRead->oOverlap.Internal = 0;
			pOverlappedRead->oOverlap.InternalHigh = 0;
			//pOverlappedRead->oOverlap.Offset = LODWORD(currentblock->StartOffset);
			//pOverlappedRead->oOverlap.OffsetHigh = HIDWORD(currentblock->StartOffset);
			*(uint64*)&pOverlappedRead->oOverlap.Offset = currentblock->StartOffset;
			pOverlappedRead->oOverlap.hEvent = 0;
			pOverlappedRead->pFile = pFile;
			pOverlappedRead->pUploadClientStruct = pUploadClientStruct;
			pOverlappedRead->uStartOffset = currentblock->StartOffset;
			pOverlappedRead->uEndOffset = currentblock->EndOffset;
			pOverlappedRead->pBuffer = new byte[(size_t)uTogo];
			pOverlappedRead->pos = NULL;
			VERIFY(::QueryUnbiasedInterruptTime(&pOverlappedRead->ullStart));

			if (!::ReadFile(pFile->m_hRead, pOverlappedRead->pBuffer, (DWORD)uTogo, NULL, (LPOVERLAPPED)pOverlappedRead)) {
				DWORD dwError = ::GetLastError();
				if (dwError != ERROR_IO_PENDING) {
					delete[] pOverlappedRead->pBuffer;
					// 97zn: under Wine a read that fails at once is put on the port as well
					m_listFailedIO.AddTail(pOverlappedRead);

					if (dwError == ERROR_INVALID_USER_BUFFER || dwError == ERROR_NOT_ENOUGH_MEMORY || dwError == ERROR_NOT_ENOUGH_QUOTA) {
						theApp.QueueDebugLogLineEx(LOG_WARNING, _T("ReadFile failed, possibly too many pending requests, trying again later"));
						return; // make this a recoverable error, as it might just be that we have too many requests in which case we just need to wait
					}
					ReportReadError(*pOverlappedRead, dwError);
					throw _T("ReadFile Error: ") + GetErrorMessage(dwError);
				}
			}
			++pFile->nInUse;
			pFile->AddDiskUse(); // 97zza: released by ReadCompletionRoutine()
			pOverlappedRead->pos = m_listPendingIO.AddTail(pOverlappedRead);
			DEBUG_ONLY(dbgDataReadPending += uTogo);

			addedPayloadQueueSession += uTogo;
			pClient->SetQueueSessionUploadAdded(addedPayloadQueueSession);
			pUploadClientStruct->m_DoneBlocks_list.AddHead(pUploadClientStruct->m_BlockRequests_queue.RemoveHead());
		}
		return; //no errors
	} catch (const CString &ex) {
		theApp.QueueDebugLogLineEx(LOG_ERROR, GetResString(IDS_ERR_CLIENTERRORED), pClient->GetUserName(), (LPCTSTR)ex);
	} catch (CFileException *ex) {
		theApp.QueueDebugLogLineEx(LOG_ERROR, _T("Failed to create upload package for %s%s"), pClient->GetUserName(), (LPCTSTR)CExceptionStrDash(*ex));
		ex->Delete();
	}
	pUploadClientStruct->m_bIOError = true; // will let remove this client from the list in the main thread
}

void CUploadDiskIOThread::ReadCompletionRoutine(DWORD dwRead, const OverlappedRead_Struct *pOvRead)
{
	if (pOvRead == NULL) {
		ASSERT(0);
		return;
	}
	ASSERT(pOvRead->pFile && pOvRead->pos);

	--pOvRead->pFile->nInUse;

	CKnownFile *pKnownFile = pOvRead->pFile;
	if (m_Run) {
		// 97p: a disk that is slow to answer, or about to fail, is worth knowing about
		ULONGLONG ullNow = 0;
		VERIFY(::QueryUnbiasedInterruptTime(&ullNow));
		const DWORD dwTook = (DWORD)((ullNow - pOvRead->ullStart) / 10000);
		if (dwTook >= SLOW_READ_MS) {
			theApp.QueueLogLineEx(LOG_WARNING, _T("Upload disk I/O: reading \"%s\" at %I64u-%I64u took %lu ms, %lu bytes read - the disk is slow to answer")
				, (LPCTSTR)pOvRead->pFile->GetFileName(), pOvRead->uStartOffset, pOvRead->uEndOffset, dwTook, dwRead);
			ReportTroubledFile(pOvRead->pFile);
		}
		m_listPendingIO.RemoveAt(pOvRead->pos);
		bool bReadError = !dwRead;
		if (bReadError)
			Debug(_T("  Completed read, dwRead=0\n"));
		else if (dwRead != pOvRead->uEndOffset - pOvRead->uStartOffset) {
			theApp.QueueDebugLogLineEx(LOG_ERROR, _T("ReadCompletionRoutine: Didn't read requested data count - wanted: %lu, read: %lu")
				, (DWORD)(pOvRead->uEndOffset - pOvRead->uStartOffset), dwRead);
			bReadError = true;
		}
		if (pKnownFile->m_hRead != INVALID_HANDLE_VALUE) { //discard data from closed files
			UploadingToClient_Struct *pStruct = pOvRead->pUploadClientStruct;
			DEBUG_ONLY(dbgDataReadPending -= pOvRead->uEndOffset - pOvRead->uStartOffset);
			// check if the client struct is still in the upload list (otherwise it is a deleted pointer)
			CCriticalSection *pcsUploadListRead = NULL;
			const CUploadingPtrList &rUploadList = theApp.uploadqueue->GetUploadListTS(&pcsUploadListRead);
			CSingleLock lockUploadListRead(pcsUploadListRead, TRUE);
			ASSERT(lockUploadListRead.IsLocked());
			bool bFound = (rUploadList.Find(pStruct) != NULL);

			// all important prechecks done, create the packets
			if (bFound && !bReadError) {
				// Keep the uploadlist locked while working with the client object.
				// Instead of sending the packets immediately, we store them
				// and send after we have released the uploadlist lock -
				// just to be sure there is no chance of a deadlock (now or in future version, also it doesn't cost us much)
				CPacketList packetsList;
				CUpDownClient *pClient = pStruct->m_pClient;
				CClientReqSocket *pSocket = pClient->socket;
				if (pSocket && pSocket->IsConnected()) {
					// Try to use compression whenever possible (see CreatePackedPackets notes)
					if (pKnownFile->bCompress && pOvRead->uEndOffset > pOvRead->uStartOffset + 31)
						CreatePackedPackets(*pOvRead, packetsList);
					else
						CreateStandardPackets(*pOvRead, packetsList);

					m_bSignalThrottler = true;
				} else
					theApp.QueueDebugLogLineEx(LOG_ERROR, _T("ReadCompletionRoutine: Client has no connected socket, %s"), (LPCTSTR)pClient->DbgGetClientInfo(true));

				lockUploadListRead.Unlock();

				// Send out all packets we have made. By default, our socket object is not safe
				// to use now either, because we have no lock on itself (to make sure it is not deleted).
				// However the way we handle sockets, they cannot get deleted directly (takes 10s),
				// so this isn't a problem in our case
				while (!packetsList.IsEmpty() && pSocket != NULL) {
					Packet *packet = packetsList.RemoveHead();
					pSocket->SendPacket(packet, false, packet->uStatsPayLoad);
				}
			} else { // bReadError is true
				if (bFound)
					pStruct->m_bIOError = true;
				else
					theApp.QueueDebugLogLineEx(LOG_WARNING, _T("ReadCompletionRoutine: Client not found in uploadlist when reading finished; discarding block"));
				lockUploadListRead.Unlock();
			}
		}
	} else if (pKnownFile)
		DissociateFile(pKnownFile);

	// cleanup
	delete[] pOvRead->pBuffer;
	delete pOvRead;
	pKnownFile->ReleaseDiskUse(); // 97zza: last, the main thread may delete the file from here on
}

bool CUploadDiskIOThread::ShouldCompressBasedOnFilename(const CString &strFileName)
{
	LPCTSTR const pDot = ::PathFindExtension(strFileName);
	if (!pDot[0] || !pDot[1])
		return true; //no extension
	CString strExt(&pDot[1]);
	strExt.MakeLower();
	if (strExt == _T("avi"))
		return !thePrefs.GetDontCompressAvi();

	static LPCTSTR const exts[] = { _T("zip"), _T("rar"), _T("7z"), _T("cbz"), _T("cbr"), _T("ogm"), _T("ace"), NULL };
	for (LPCTSTR ext = *exts; *ext; ++ext)
		if (strExt == ext)
			return false;
	return true;
}

void CUploadDiskIOThread::CreateStandardPackets(const OverlappedRead_Struct &OverlappedRead, CPacketList &rOutPacketList)
{
	const uchar *pucMD4FileHash = OverlappedRead.pFile->GetFileHash();
	bool bIsPartFile = OverlappedRead.pFile->IsPartFile();
	CString sDbgClientInfo;
	if (thePrefs.GetDebugClientTCPLevel() > 0)
		sDbgClientInfo = OverlappedRead.pUploadClientStruct->m_pClient->DbgGetClientInfo(true);

	uint32 togo = (uint32)(OverlappedRead.uEndOffset - OverlappedRead.uStartOffset);
	CMemFile memfile((BYTE*)OverlappedRead.pBuffer, togo);
	while (togo) {
		uint32 nPacketSize = (togo < 13000) ? togo : 10240u;
		togo -= nPacketSize;

		uint64 endpos = OverlappedRead.uEndOffset - togo;
		uint64 startpos = endpos - nPacketSize;

		LPCTSTR sOp;
		Packet *packet;
		if (endpos > _UI32_MAX) {
			packet = new Packet(OP_SENDINGPART_I64, nPacketSize + 32, OP_EMULEPROT, bIsPartFile);
			md4cpy(&packet->pBuffer[0], pucMD4FileHash);
			PokeUInt64(&packet->pBuffer[16], startpos);
			PokeUInt64(&packet->pBuffer[24], endpos);
			memfile.Read(&packet->pBuffer[32], nPacketSize);
			theStats.AddUpDataOverheadFileRequest(32);
			sOp = _T("OP_SendingPart_I64");
		} else {
			packet = new Packet(OP_SENDINGPART, nPacketSize + 24, OP_EDONKEYPROT, bIsPartFile);
			md4cpy(&packet->pBuffer[0], pucMD4FileHash);
			PokeUInt32(&packet->pBuffer[16], (uint32)startpos);
			PokeUInt32(&packet->pBuffer[20], (uint32)endpos);
			memfile.Read(&packet->pBuffer[24], nPacketSize);
			theStats.AddUpDataOverheadFileRequest(24);
			sOp = _T("OP_SendingPart");
		}
		if (thePrefs.GetDebugClientTCPLevel() > 0) {
			Debug(_T(">>> %-20s to   %s; %s\n"), sOp, (LPCTSTR)sDbgClientInfo, (LPCTSTR)md4str(pucMD4FileHash));
			Debug(_T("  Start=%I64u  End=%I64u  Size=%u\n"), startpos, endpos, nPacketSize);
		}
		packet->uStatsPayLoad = nPacketSize;
		rOutPacketList.AddTail(packet);
	}
}

void CUploadDiskIOThread::CreatePackedPackets(const OverlappedRead_Struct &OverlappedRead, CPacketList &rOutPacketList)
{
	const uint64 uStartOffset = OverlappedRead.uStartOffset;
	const uint64 uEndOffset = OverlappedRead.uEndOffset;
	const uchar *pucMD4FileHash = OverlappedRead.pFile->GetFileHash();
	bool bIsPartFile = OverlappedRead.pFile->IsPartFile();

	uint32 togo = (uint32)(uEndOffset - uStartOffset);
	uLongf newsize = togo - 1; //not interested in the same or larger sizes
	BYTE *output = new BYTE[newsize];

	// Use the lowest compression level 1 instead of the highest 9 because typically for 10240 blocks:
	// - compressed size difference is usually small enough (~4% for .exe, .avi, .pdf and 12% for .c text)
	// - time was 1.5-2.5 better
	// Of course, throughput of the deflate() routine depends on processor and data bytes,
	// but should not be the bottleneck because 50-70 MB/s rates were seen when using one CPU core.
	if (compress2(output, &newsize, OverlappedRead.pBuffer, togo, Z_BEST_SPEED) != Z_OK) {
		delete[] output;
		CreateStandardPackets(OverlappedRead, rOutPacketList);
		return;
	}
	CString sDbgClientInfo;
	if (thePrefs.GetDebugClientTCPLevel() > 0)
		sDbgClientInfo = OverlappedRead.pUploadClientStruct->m_pClient->DbgGetClientInfo(true);

	CMemFile memfile(output, newsize);
	uint32 oldSize = togo;
	togo = newsize;

	uint32 totalPayloadSize = 0;

	while (togo) {
		uint32 nPacketSize = (togo < 13000) ? togo : 10240u;
		togo -= nPacketSize;
		Packet *packet;
		LPCTSTR sOp;
		if (uEndOffset > UINT32_MAX) {
			packet = new Packet(OP_COMPRESSEDPART_I64, nPacketSize + 28, OP_EMULEPROT, bIsPartFile);
			md4cpy(&packet->pBuffer[0], pucMD4FileHash);
			PokeUInt64(&packet->pBuffer[16], uStartOffset);
			PokeUInt32(&packet->pBuffer[24], newsize);
			memfile.Read(&packet->pBuffer[28], nPacketSize);
			sOp = _T("OP_CompressedPart_I64");
		} else {
			packet = new Packet(OP_COMPRESSEDPART, nPacketSize + 24, OP_EMULEPROT, bIsPartFile);
			md4cpy(&packet->pBuffer[0], pucMD4FileHash);
			PokeUInt32(&packet->pBuffer[16], (uint32)uStartOffset);
			PokeUInt32(&packet->pBuffer[20], newsize);
			memfile.Read(&packet->pBuffer[24], nPacketSize);
			sOp = _T("OP_CompressedPart");
		}

		if (thePrefs.GetDebugClientTCPLevel() > 0) {
			Debug(_T(">>> %-20s to   %s; %s\n"), sOp, (LPCTSTR)sDbgClientInfo, (LPCTSTR)md4str(pucMD4FileHash));
			Debug(_T("  Start=%I64u  BlockSize=%u  Size=%u\n"), uStartOffset, newsize, nPacketSize);
		}
		// approximate payload size
		uint32 payloadSize = togo ? nPacketSize * oldSize / newsize : oldSize - totalPayloadSize;

		totalPayloadSize += payloadSize;

		theStats.AddUpDataOverheadFileRequest(24);
		packet->uStatsPayLoad = payloadSize;
		rOutPacketList.AddTail(packet);
	}
	memfile.Close();
	delete[] output;
}

void CUploadDiskIOThread::WakeUpCall()
{
	// 97p: pending I/O does not make posting unnecessary: a read that takes long
	// (a disk that does not answer) would hold up every other upload until it ends
	if (m_Run == RUN_IDLE)
		PostQueuedCompletionStatus(m_hPort, 0, WAKEUP, NULL);
	else
		m_bNewData.exchange(1);
}