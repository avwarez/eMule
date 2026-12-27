#include <stdafx.h>
#include <io.h>
#include <share.h>
#include "OtherFunctions.h"
#include "WebSocket.h"
#include "WebServer.h"
#include "Preferences.h"
#include "StringConversion.h"
#include "Log.h"

#include "mbedtls/net_sockets.h"
#include "mbedtls/ssl_cache.h"
#include "mbedtls/ssl_ticket.h"
#include "TLSthreading.h"

#ifdef _DEBUG
#define new DEBUG_NEW
#undef THIS_FILE
static char THIS_FILE[] = __FILE__;
#endif

static HANDLE s_hTerminate = NULL;
static CWinThread *s_pSocketThread = NULL;

// 97zg: every send of the web interface is an overlapped WSASend() waited on in the connection's
// own thread. Under Wine a plain send() that the socket takes only in part hands the rest to a
// queue of its own: on a socket that is not overlapped that rest never went out (97zf), and on
// ARM64 the end of it is written at a misaligned address, which ends the process. An overlapped
// send is carried out as a whole by the system, there as on Windows, so a send either takes all
// it was given or fails. One that has not ended after a minute, or when the web interface stops,
// is cancelled and its connection treated as broken. At most 64 KB go at a time and the callers
// send the rest, so the minute is for each piece and not for a whole page.
static int WebSend(SOCKET hSocket, const void *pData, DWORD dwSize)
{
	WSAOVERLAPPED ov = {};
	ov.hEvent = ::CreateEvent(NULL, TRUE, FALSE, NULL);
	if (!ov.hEvent)
		return SOCKET_ERROR;
	WSABUF buf;
	buf.len = min(dwSize, (DWORD)0x10000);
	buf.buf = (char*)pData;
	DWORD dwSent = 0;
	int nRes = ::WSASend(hSocket, &buf, 1, &dwSent, 0, &ov, NULL);
	if (nRes == SOCKET_ERROR && ::WSAGetLastError() == WSA_IO_PENDING) {
		HANDLE pWait[] = {ov.hEvent, s_hTerminate};
		if (::WaitForMultipleObjects(DWORD(_countof(pWait)), pWait, FALSE, 60000) != WAIT_OBJECT_0)
			::CancelIoEx((HANDLE)hSocket, &ov);
		// waited for in any case: the operation uses ov and the data until it ends
		DWORD dwFlags = 0;
		nRes = ::WSAGetOverlappedResult(hSocket, &ov, &dwSent, TRUE, &dwFlags) ? 0 : SOCKET_ERROR;
	}
	const int nErr = ::WSAGetLastError();
	VERIFY(::CloseHandle(ov.hEvent));
	::WSASetLastError(nErr); // the caller tells WSAEWOULDBLOCK from the other errors
	return nRes ? SOCKET_ERROR : (int)dwSent;
}

// the TLS layer's sends, through WebSend(); its receives stay mbedtls_net_recv()
static int WebNetSend(void *ctx, const unsigned char *buf, size_t len)
{
	const SOCKET hSocket = (SOCKET)(UINT_PTR)(unsigned)static_cast<mbedtls_net_context*>(ctx)->fd;
	const int nRes = WebSend(hSocket, buf, (DWORD)len);
	if (nRes > 0)
		return nRes;
	// 97zi: a connection closed by the other end is told apart, as mbedtls_net_send() does
	const int nErr = nRes ? ::WSAGetLastError() : 0;
	return nErr == WSAECONNRESET || nErr == WSAECONNABORTED ? MBEDTLS_ERR_NET_CONN_RESET : MBEDTLS_ERR_NET_SEND_FAILED;
}

mbedtls_ssl_config conf;
mbedtls_x509_crt srvcert;
mbedtls_pk_context pkey;
mbedtls_ssl_cache_context cache;
mbedtls_ssl_ticket_context ticket_ctx;

struct SocketData
{
	void	*pThis;
	SOCKET	hSocket;
	in_addr incomingaddr;
};

void CWebSocket::OnRequestReceived(const char *pHeader, DWORD dwHeaderLen, const char *pData, DWORD dwDataLen, const in_addr inad)
{
	CStringA sHeader(pHeader, dwHeaderLen);
	CStringA sURL;

	if (strncmp(sHeader, "GET", 3) == 0)
		sURL = sHeader.Trim();
	else if (strncmp(sHeader, "POST", 4) == 0) {
		CStringA sData(pData, dwDataLen);
		sURL = '?' + sData.Trim();	// '?' to imitate GET syntax for ParseURL
	}
	sURL.Delete(0, sURL.Find(' ') + 1);
	int i = sURL.Find(' ');
	if (i >= 0)
		sURL.Truncate(i);
	bool filereq = sURL.GetLength() >= 3 && sURL.Find("..") < 0; // prevent file access in the eMule's webserver folder
	if (filereq) {
		CStringA ext(sURL.Right(5).MakeLower());
		i = ext.ReverseFind('.') + 1;
		ext.Delete(0, i);
		filereq = (i > 0)
			&& ext.GetLength() > 1
			&& (ext == "gif" || ext == "jpg" || ext == "png" || ext == "ico"
				|| ext == "css" || ext == "bmp" || ext == "js" || ext == "jpeg");
	}
	ThreadData Data;
	Data.sURL = sURL;
	Data.pThis = (void*)m_pParent;
	Data.inadr = inad;
	Data.pSocket = this;

	if (filereq)
		m_pParent->_ProcessFileReq(Data);
	else {
		// 97y: the page is built in the main thread, and whatever it sends is only queued; it
		// goes out from here, in the connection's own thread, so that a connection that is slow
		// or stuck can only hold up itself and never eMule
		m_bQueueOnly = true;
		m_pParent->ProcessURL(Data);
		m_bQueueOnly = false;
		CChunk *pChunk = m_pHead;
		m_pHead = m_pTail = NULL;
		while (pChunk) {
			SendData(pChunk->m_pToSend, pChunk->m_dwSize);
			CChunk *pNext = pChunk->m_pNext;
			delete pChunk;
			pChunk = pNext;
		}
	}

	Disconnect();
}

void CWebSocket::OnReceived(const void *pData, DWORD dwSize, const in_addr inad)
{
	static const DWORD SIZE_PRESERVE = 0x1000u;

	if (m_dwBufSize < dwSize + m_dwRecv) {
		// reallocate
		char *pNewBuf;
		try {
			m_dwBufSize = dwSize + m_dwRecv + SIZE_PRESERVE;
			pNewBuf = new char[m_dwBufSize];
		} catch (...) {
			DebugLogCaughtException(__FUNCTION__);
			m_bValid = false; // internal problem
			return;
		}

		if (m_pBuf) {
			memcpy(pNewBuf, m_pBuf, m_dwRecv);
			delete[] m_pBuf;
		}

		m_pBuf = pNewBuf;
	}
	if (pData != NULL) {
		memcpy(&m_pBuf[m_dwRecv], pData, dwSize);
		m_dwRecv += dwSize;
	}
	// check if we have all that we want
	if (!m_dwHttpHeaderLen) {
		// try to find it
		bool bPrevEndl = false;
		for (DWORD dwPos = 0; dwPos < m_dwRecv; ++dwPos)
			if ('\n' == m_pBuf[dwPos]) {
				if (bPrevEndl) {
					// We just found the end of the http header
					// Now write the message's position into two first DWORDs of the buffer
					m_dwHttpHeaderLen = dwPos + 1;

					// try to find now the 'Content-Length' header
					for (dwPos = 0; dwPos < m_dwHttpHeaderLen;) {
						// Elandal: pPtr is actually a char*, not a void*
						const char *pPtr = (char*)memchr(&m_pBuf[dwPos], '\n', m_dwHttpHeaderLen - dwPos);
						if (!pPtr)
							break;
						// Elandal: And thus now the pointer subtraction works as it should
						DWORD dwNextPos = (DWORD)(pPtr - m_pBuf);

						// check this header
						static const char szMatch[] = "content-length";
						if (!_strnicmp(&m_pBuf[dwPos], szMatch, sizeof szMatch - 1)) {
							dwPos += sizeof szMatch - 1;
							pPtr = (char*)memchr(&m_pBuf[dwPos], ':', m_dwHttpHeaderLen - dwPos);
							if (pPtr)
								m_dwHttpContentLen = atol(&pPtr[1]);

							break;
						}
						dwPos = dwNextPos + 1;
					}

					break;
				}
				bPrevEndl = true;
			} else if ('\r' != m_pBuf[dwPos])
				bPrevEndl = false;

	}
	if (m_dwHttpHeaderLen && !m_bCanRecv && !m_dwHttpContentLen)
		m_dwHttpContentLen = m_dwRecv - m_dwHttpHeaderLen; // of course

	if (m_dwHttpHeaderLen && m_dwHttpContentLen < m_dwRecv && (!m_dwHttpContentLen || (m_dwHttpHeaderLen + m_dwHttpContentLen <= m_dwRecv))) {
		OnRequestReceived(m_pBuf, m_dwHttpHeaderLen, m_pBuf + m_dwHttpHeaderLen, m_dwHttpContentLen, inad);

		if (m_bCanRecv && (m_dwRecv > m_dwHttpHeaderLen + m_dwHttpContentLen)) {
			// move our data
			m_dwRecv -= m_dwHttpHeaderLen + m_dwHttpContentLen;
			memmove(m_pBuf, m_pBuf + m_dwHttpHeaderLen + m_dwHttpContentLen, m_dwRecv);
		} else
			m_dwRecv = 0;

		m_dwHttpHeaderLen = 0;
		m_dwHttpContentLen = 0;
	}
}

void CWebSocket::SendData(const void *pData, DWORD dwDataSize)
{
	ASSERT(pData);
	if (m_bValid && m_bCanSend) {
		// Try to send it directly. A send that takes only part of the data is not an error and
		// does not bring FD_WRITE back - only a send that finds the socket full does - so it
		// is repeated at once until the data is gone or the socket is full. Whatever is left
		// goes to our tails below, for FD_WRITE in WebSocketAcceptedFunc(); after
		// MBEDTLS_ERR_SSL_WANT_*, that rest has to be passed to mbedtls_ssl_write() again
		// exactly as it is, and it is. Any other error ends the connection.
		// 97y: not while the main thread builds a page: nothing goes to the network from there
		while (!m_bQueueOnly && !m_pHead && dwDataSize && m_bValid) {
			int nRes;
			if (thePrefs.GetWebUseHttps()) {
				nRes = mbedtls_ssl_write((mbedtls_ssl_context*)m_ssl, (unsigned char*)pData, dwDataSize);
				if (nRes == MBEDTLS_ERR_SSL_WANT_READ || nRes == MBEDTLS_ERR_SSL_WANT_WRITE)
					break;
			} else {
				nRes = WebSend(m_hSocket, pData, dwDataSize);
				if (nRes == SOCKET_ERROR && WSAGetLastError() == WSAEWOULDBLOCK)
					break;
			}
			if (nRes <= 0)
				m_bValid = false;
			else {
				reinterpret_cast<const char*&>(pData) += nRes;
				dwDataSize -= nRes;
			}
		}

		if (dwDataSize && m_bValid) {
			// push it to our tails
			CChunk *pChunk = NULL;
			try {
				pChunk = new CChunk;
			} catch (...) {
				DebugLogCaughtException(__FUNCTION__);
				return;
			}
			pChunk->m_pNext = NULL;
			pChunk->m_dwSize = dwDataSize;
			try {
				pChunk->m_pData = new char[dwDataSize];
			} catch (...) {
				DebugLogCaughtException(__FUNCTION__);
				delete pChunk; // oops, no memory (???)
				return;
			}
			//-- data should be copied into "pChunk->m_pData" anyhow
			//-- possible solution is simple:

			memcpy(pChunk->m_pData, pData, dwDataSize);

			// push it to the end of our queue
			pChunk->m_pToSend = pChunk->m_pData;
			if (m_pTail)
				m_pTail->m_pNext = pChunk;
			else
				m_pHead = pChunk;
			m_pTail = pChunk;
		}
	}
}

void CWebSocket::SendReply(LPCSTR szReply)
{
	CStringA sBuf;
	sBuf.Format("%s\r\n", szReply);
	if (!sBuf.IsEmpty())
		SendData(sBuf, sBuf.GetLength());
}

void CWebSocket::SendContent(LPCSTR szStdResponse, const void *pContent, DWORD dwContentSize)
{
	CStringA sBuf;
	sBuf.Format("HTTP/1.1 200 OK\r\n%sContent-Length: %lu\r\n\r\n", szStdResponse, dwContentSize);
	if (!sBuf.IsEmpty()) {
		SendData(sBuf, sBuf.GetLength());
		SendData(pContent, dwContentSize);
	}
}

void CWebSocket::SendContent(LPCSTR szStdResponse, const CString &rstr)
{
	CStringA strA(wc2utf8(rstr));
	SendContent(szStdResponse, strA, strA.GetLength());
}

void CWebSocket::Disconnect()
{
	if (m_bValid && m_bCanSend) {
		m_bCanSend = false;
		if (m_pTail)
			try {
				// push an empty chunk as the tail
				m_pTail->m_pNext = new CChunk();
			} catch (...) {
				DebugLogCaughtException(__FUNCTION__);
			}
		else if (shutdown(m_hSocket, SD_SEND))
			m_bValid = false;
	}
}

static const ULONGLONG HANDSHAKE_WAIT = 30000; // 97zm: the longest a TLS handshake may take, in ms

UINT AFX_CDECL WebSocketAcceptedFunc(LPVOID pD)
{
	DbgSetThreadName("WebSocketAccepted");
	InitThreadLocale();

	srand((unsigned)time(NULL));

	const SocketData *pData = static_cast<SocketData*>(pD);
	CWebServer *pThis = static_cast<CWebServer*>(pData->pThis);
	SOCKET hSocket = pData->hSocket;
	const in_addr ad(pData->incomingaddr); // 97zm: a copy, as pData is deleted below
	pThis->SetIP(ad.s_addr);
	delete pData;

	ASSERT(INVALID_SOCKET != hSocket);

	// The TLS layer used to get &hSocket as its mbedtls_net_context, but that
	// context holds an int fd while SOCKET is pointer-sized: on x64 and ARM64
	// mbedTLS read and wrote only the low half of the handle. A real context,
	// filled the way mbedtls_net_accept() fills its own, is what it expects.
	mbedtls_net_context netCtx;
	mbedtls_net_init(&netCtx);
	netCtx.fd = (int)hSocket;

	HANDLE hEvent = CreateEvent(NULL, FALSE, TRUE, NULL);
	if (hEvent) {
		if (!WSAEventSelect(hSocket, hEvent, FD_READ | FD_CLOSE | FD_WRITE)) {
			mbedtls_ssl_context ssl;
			CWebSocket stWebSocket;
			stWebSocket.SetParent(pThis);
			stWebSocket.m_pHead = NULL;
			stWebSocket.m_pTail = NULL;
			stWebSocket.m_bValid = true;
			stWebSocket.m_bCanRecv = true;
			stWebSocket.m_bCanSend = true;
			stWebSocket.m_hSocket = hSocket;
			stWebSocket.m_pBuf = NULL;
			stWebSocket.m_dwRecv = 0;
			stWebSocket.m_dwBufSize = 0;
			stWebSocket.m_dwHttpHeaderLen = 0;
			stWebSocket.m_dwHttpContentLen = 0;
			stWebSocket.m_ssl = &ssl;
			// declared before the "goto thread_exit"s below, which would otherwise jump over its initialization
			HANDLE pWait[] = {hEvent, s_hTerminate};

			if (thePrefs.GetWebUseHttps()) {
				mbedtls_ssl_init(&ssl);
				int ret = mbedtls_ssl_setup(&ssl, &conf);
				if (ret)
					goto thread_exit;
				mbedtls_ssl_set_bio(&ssl, &netCtx, WebNetSend, mbedtls_net_recv, NULL);
				const ULONGLONG ullStart = ::GetTickCount64();
				while ((ret = mbedtls_ssl_handshake(&ssl)) != 0) {
					if (ret != MBEDTLS_ERR_SSL_WANT_READ && ret != MBEDTLS_ERR_SSL_WANT_WRITE) {
						DebugLogWarning(_T("Web Interface handshake failed: %s"), (LPCTSTR)SSLerror(ret));
						goto thread_exit;
					}
					// 97zm: wait for the other end instead of asking again at once, which kept a core
					// busy for as long as it was silent. select() leaves hEvent and its network events
					// to the loop below; its timeout only bounds how late the end of the web interface
					// is noticed
					if (::GetTickCount64() - ullStart >= HANDSHAKE_WAIT) {
						DebugLogWarning(_T("Web Interface handshake failed: %s"), _T("timeout"));
						goto thread_exit;
					}
					fd_set stReady;
					FD_ZERO(&stReady);
					FD_SET(hSocket, &stReady);
					timeval stTimeout = {0, 250 * 1000};
					const bool bWrite = (ret == MBEDTLS_ERR_SSL_WANT_WRITE);
					if (select(0, bWrite ? NULL : &stReady, bWrite ? &stReady : NULL, NULL, &stTimeout) == SOCKET_ERROR
						|| ::WaitForSingleObject(s_hTerminate, 0) != WAIT_TIMEOUT)
					{
						goto thread_exit;
					}
				}
			}

			while (WAIT_OBJECT_0 == ::WaitForMultipleObjects(DWORD(_countof(pWait)), pWait, FALSE, INFINITE)) {
				while (stWebSocket.m_bValid) {
					WSANETWORKEVENTS stEvents;
					if (WSAEnumNetworkEvents(hSocket, NULL, &stEvents))
						stWebSocket.m_bValid = false;
					else {
						if (!stEvents.lNetworkEvents)
							break; //no more events till now

						if (FD_READ & stEvents.lNetworkEvents)
							for (;;) {
								char pBuf[0x1000];
								int nRes;
								if (thePrefs.GetWebUseHttps()) {
									nRes = mbedtls_ssl_read((mbedtls_ssl_context*)stWebSocket.m_ssl, (unsigned char*)pBuf, sizeof pBuf);
									if (nRes == MBEDTLS_ERR_SSL_WANT_READ || nRes == MBEDTLS_ERR_SSL_WANT_WRITE)
										break;
									// 97zm: the end of the data, like a recv() of 0
									if (nRes == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY)
										nRes = 0;
								} else
									nRes = recv(hSocket, pBuf, sizeof pBuf, 0);
								if (nRes <= 0) {
									if (!nRes) {
										stWebSocket.m_bCanRecv = false;
										stWebSocket.OnReceived(NULL, 0, ad);
									} else if (thePrefs.GetWebUseHttps() || WSAEWOULDBLOCK != WSAGetLastError())
										stWebSocket.m_bValid = false; // 97zm: WSAGetLastError() tells nothing about a TLS error
									break;
								}
								stWebSocket.OnReceived(pBuf, nRes, ad);
							}

						if (FD_CLOSE & stEvents.lNetworkEvents)
							stWebSocket.m_bCanRecv = false;

						if (FD_WRITE & stEvents.lNetworkEvents)
							// send what is left in our tails
							while (stWebSocket.m_pHead) {
								if (stWebSocket.m_pHead->m_pToSend) {
									// as in CWebSocket::SendData(): a partial send is repeated at once, a
									// full socket keeps the chunk for the next FD_WRITE - unchanged, as
									// mbedtls_ssl_write() needs it after MBEDTLS_ERR_SSL_WANT_* - and any
									// other error ends the connection
									int nRes;
									if (thePrefs.GetWebUseHttps()) {
										nRes = mbedtls_ssl_write((mbedtls_ssl_context*)stWebSocket.m_ssl, (unsigned char*)stWebSocket.m_pHead->m_pToSend, stWebSocket.m_pHead->m_dwSize);
										if (nRes == MBEDTLS_ERR_SSL_WANT_READ || nRes == MBEDTLS_ERR_SSL_WANT_WRITE)
											break;
									} else {
										nRes = WebSend(hSocket, stWebSocket.m_pHead->m_pToSend, stWebSocket.m_pHead->m_dwSize);
										if (nRes == SOCKET_ERROR && WSAGetLastError() == WSAEWOULDBLOCK)
											break;
									}
									if (nRes <= 0) {
										stWebSocket.m_bValid = false;
										break;
									}
									stWebSocket.m_pHead->m_pToSend += nRes;
									stWebSocket.m_pHead->m_dwSize -= nRes;
									if (stWebSocket.m_pHead->m_dwSize)
										continue;
								} else if (shutdown(hSocket, SD_SEND)) {
									stWebSocket.m_bValid = false;
									break;
								}

								// erase this chunk
								CWebSocket::CChunk *pNext = stWebSocket.m_pHead->m_pNext;
								delete stWebSocket.m_pHead;
								stWebSocket.m_pHead = pNext;
								if (stWebSocket.m_pHead == NULL)
									stWebSocket.m_pTail = NULL;
							}
					}
				}

				if (!stWebSocket.m_bValid || (!stWebSocket.m_bCanRecv && !stWebSocket.m_pHead))
					break;
			}
thread_exit:
			stWebSocket.m_bValid = false;
			while (stWebSocket.m_pHead) {
				CWebSocket::CChunk *pNext = stWebSocket.m_pHead->m_pNext;
				delete stWebSocket.m_pHead;
				stWebSocket.m_pHead = pNext;
			}
			delete[] stWebSocket.m_pBuf;
			if (thePrefs.GetWebUseHttps()) {
				int ret;
				while ((ret = mbedtls_ssl_close_notify((mbedtls_ssl_context*)stWebSocket.m_ssl)) < 0)
					if (ret != MBEDTLS_ERR_SSL_WANT_READ && ret != MBEDTLS_ERR_SSL_WANT_WRITE)
						break;
				mbedtls_ssl_free((mbedtls_ssl_context*)stWebSocket.m_ssl);
			}
		}
		VERIFY(::CloseHandle(hEvent));
	}
	if (thePrefs.GetWebUseHttps())
		mbedtls_net_free(&netCtx);
	else
		VERIFY(!closesocket(hSocket));
	return 0;
}

UINT AFX_CDECL WebSocketListeningFunc(LPVOID pThis)
{
	DbgSetThreadName("WebSocketListening");
	InitThreadLocale();

	srand((unsigned)time(NULL));

	// 97zf: overlapped, as socket() makes them, and so are the connections accepted on it. Wine
	// queues what a send could not take at once and, on a socket that is not overlapped, makes the
	// send wait for that rest, which it holds back while the send itself is still open: a page
	// larger than the send buffer stopped there for good, with its connection's thread.
	SOCKET hSocket = WSASocket(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, WSA_FLAG_OVERLAPPED);
	if (INVALID_SOCKET != hSocket) {
		SOCKADDR_IN stAddr;
		stAddr.sin_family = AF_INET;
		stAddr.sin_port = htons(thePrefs.GetWSPort());
		stAddr.sin_addr.s_addr = thePrefs.GetBindAddrA() ? inet_addr(thePrefs.GetBindAddrA()) : INADDR_ANY;

		if (!bind(hSocket, (LPSOCKADDR)&stAddr, sizeof stAddr) && !listen(hSocket, SOMAXCONN)) {
			// The listening socket is watched with select() instead of being armed
			// with WSAEventSelect(FD_ACCEPT) and waited on. Both report the same
			// thing, but not in the same way. FD_ACCEPT is an edge: it is delivered
			// once, delivery disables it, and only accept() enables it again. One
			// missed delivery therefore parks this thread in a wait that nothing can
			// end - not a timeout, because there was none, and not accept(), because
			// it is never reached - and the web interface stops answering for the
			// rest of the run while connections pile up in the backlog. Nothing
			// creates this thread a second time, so that state is permanent.
			// select() reports the socket's current state rather than a transition,
			// so there is no edge to miss and nothing to re-arm.
			//
			// One connection is taken per report, not a drain loop: when more are
			// queued select() says so again on the next pass. That also stops
			// accept() from being called with nothing waiting, which the drain loop
			// did on every single pass.
			// The last accept error reported and when, so that a condition which
			// lasts is written to the log once rather than four times a second.
			int iLastAcceptError = 0;
			DWORD dwLastAcceptErrorTick = 0;
			u_long ulNonBlock = 1;
			if (ioctlsocket(hSocket, FIONBIO, &ulNonBlock))
				LogError(_T("Web Interface: Cannot listen for connections - %s"), (LPCTSTR)GetErrorMessage(::WSAGetLastError(), 1));
			else
				for (;;) {
					if (::WaitForSingleObject(s_hTerminate, 0) != WAIT_TIMEOUT)
						break;

					fd_set stReadable;
					FD_ZERO(&stReadable);
					FD_SET(hSocket, &stReadable);
					// Bounded only so that termination is noticed without a second
					// waitable object to watch alongside the socket. The value sets
					// how quickly this thread reacts to shutdown, never whether an
					// incoming connection is seen.
					timeval stTimeout = {0, 250 * 1000};
					const int iReady = select(0, &stReadable, NULL, NULL, &stTimeout);
					if (iReady == SOCKET_ERROR) {
						// nothing starts this thread again: say why the web interface stopped
						LogError(_T("Web Interface: Stopped listening for connections - %s"), (LPCTSTR)GetErrorMessage(::WSAGetLastError(), 1));
						break;
					}
					if (iReady == 0)
						continue;

					SOCKADDR_IN their_addr;
					int sin_size = (int)sizeof(SOCKADDR_IN);

					SOCKET hAccepted = accept(hSocket, (LPSOCKADDR)&their_addr, &sin_size);
					if (INVALID_SOCKET == hAccepted) {
						// select() reported the socket readable, so an accept that takes
						// nothing is the ordinary race - another taker, or a peer that gave
						// up in between - and the next pass waits in select() as usual. Any
						// other error left the connection that made the socket readable where
						// it was: select() reports it again at once, so returning straight to
						// the top would spin this thread for as long as the condition lasts.
						// Running out of descriptors is the case that matters, and waiting is
						// the only useful answer to it - the same wait a pass with nothing to
						// accept costs anyway.
						const int iAcceptError = ::WSAGetLastError();
						if (iAcceptError != WSAEWOULDBLOCK) {
							const DWORD dwNow = ::GetTickCount();
							if (iAcceptError != iLastAcceptError || dwNow - dwLastAcceptErrorTick >= 60000) {
								iLastAcceptError = iAcceptError;
								dwLastAcceptErrorTick = dwNow;
								LogWarning(_T("Web Interface: Cannot accept a connection - %s"), (LPCTSTR)GetErrorMessage(iAcceptError, 1));
							}
							::Sleep(250);
						}
						continue;
					}
					// A connection was taken, so the next failure starts a new spell.
					iLastAcceptError = 0;

					bool bAllowedIP = thePrefs.GetAllowedRemoteAccessIPs().IsEmpty();
					if (!bAllowedIP) {
						for (INT_PTR i = thePrefs.GetAllowedRemoteAccessIPs().GetCount(); --i >= 0;)
							if (their_addr.sin_addr.s_addr == thePrefs.GetAllowedRemoteAccessIPs()[i]) {
								bAllowedIP = true;
								break;
							}

						if (!bAllowedIP) {
							LogWarning(_T("Web Interface: Rejected connection attempt from %s"), (LPCTSTR)ipstr(their_addr.sin_addr.s_addr));
							VERIFY(!closesocket(hAccepted));
							continue;
						}
					}

					if (thePrefs.GetWSIsEnabled()) {
						SocketData *pData = new SocketData;
						pData->pThis = pThis;
						pData->hSocket = hAccepted;
						pData->incomingaddr = their_addr.sin_addr;
						// - do NOT use Windows API 'CreateThread' to create a thread which uses MFC/CRT -> lot of mem leaks!
						// - 'AfxBeginThread' is excessive for our needs.
						CWinThread *pAcceptThread = new CWinThread(WebSocketAcceptedFunc, (LPVOID)pData);
						if (!pAcceptThread->CreateThread()) {
							delete pAcceptThread;
							VERIFY(!closesocket(hAccepted));
						}
					} else
						VERIFY(!closesocket(hAccepted));
				}
		}
		VERIFY(!closesocket(hSocket));
	}
	return 0;
}

// mbedtls_x509_crt_parse_file() and mbedtls_pk_parse_keyfile() open their path
// with fopen(), which reads a narrow path in the ANSI code page: a certificate or
// key in a folder whose name is outside that code page could not be opened, and
// a UTF-8 path fails on any non-ASCII name. The file is read here through the wide
// API instead and handed to mbedTLS in memory, prepared the way
// mbedtls_pk_load_file() prepares it: a terminating null byte, which counts in
// the length for PEM input only.
static int LoadTLSFile(LPCTSTR pszPath, CByteArray &raData)
{
	FILE *fp = _tfsopen(pszPath, _T("rb"), _SH_DENYWR);
	if (fp == NULL)
		return MBEDTLS_ERR_PK_FILE_IO_ERROR;
	// no stdio buffer, which could not be wiped, for the private key
	setvbuf(fp, NULL, _IONBF, 0);
	int ret = MBEDTLS_ERR_PK_FILE_IO_ERROR;
	const __int64 nSize = _filelengthi64(_fileno(fp));
	if (nSize >= 0 && nSize < INT_MAX) {
		raData.SetSize((INT_PTR)nSize + 1);
		if (fread(raData.GetData(), 1, (size_t)nSize, fp) == (size_t)nSize) {
			raData[(INT_PTR)nSize] = 0;
			if (strstr((const char*)raData.GetData(), "-----BEGIN ") == NULL)
				raData.SetSize((INT_PTR)nSize);
			ret = 0;
		}
	}
	fclose(fp);
	return ret;
}

int StartSSL()
{
	if (!thePrefs.GetWebUseHttps())
		return 0; //success
	mbedtls_threading_set_alt(threading_mutex_init_alt, threading_mutex_destroy_alt, threading_mutex_lock_alt, threading_mutex_unlock_alt
							, cond_init_alt, cond_destroy_alt, cond_signal_alt, cond_broadcast_alt, cond_wait_alt);
	mbedtls_ssl_config_init(&conf);
	mbedtls_x509_crt_init(&srvcert);
	mbedtls_pk_init(&pkey);
	mbedtls_ssl_cache_init(&cache);
	mbedtls_ssl_ticket_init(&ticket_ctx);
	int ret = (int)psa_crypto_init();
	if (!ret) { // PSA_SUCCESS is 0
		CByteArray aCert;
		ret = LoadTLSFile(thePrefs.GetWebCertPath(), aCert);
		if (!ret)
			ret = mbedtls_x509_crt_parse(&srvcert, aCert.GetData(), (size_t)aCert.GetSize());
		if (!ret) {
			CByteArray aKey;
			ret = LoadTLSFile(thePrefs.GetWebKeyPath(), aKey);
			if (!ret)
				ret = mbedtls_pk_parse_key(&pkey, aKey.GetData(), (size_t)aKey.GetSize(), NULL, 0);
			// the key is parsed, its file contents are not needed any more
			::SecureZeroMemory(aKey.GetData(), (size_t)aKey.GetSize());
			if (!ret) {
				ret = mbedtls_ssl_config_defaults(&conf, MBEDTLS_SSL_IS_SERVER, MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT);
				if (!ret) {
					mbedtls_ssl_conf_session_cache(&conf, &cache, mbedtls_ssl_cache_get, mbedtls_ssl_cache_set);
					ret = mbedtls_ssl_ticket_setup(&ticket_ctx, PSA_ALG_GCM, PSA_KEY_TYPE_AES, 256, 86400);
					if (!ret) {
						mbedtls_ssl_conf_session_tickets_cb(&conf, mbedtls_ssl_ticket_write, mbedtls_ssl_ticket_parse, &ticket_ctx);
						mbedtls_ssl_conf_new_session_tickets(&conf, 1);
						mbedtls_ssl_conf_tls13_key_exchange_modes(&conf, MBEDTLS_SSL_TLS1_3_KEY_EXCHANGE_MODE_ALL);
						ret = mbedtls_ssl_conf_own_cert(&conf, &srvcert, &pkey);
					}
				}
			}
		}
	}
	if (ret)
		DebugLogError(_T("Web Interface start failed: %s"), (LPCTSTR)SSLerror(ret));
	else {
		unsigned char fingerprint[PSA_HASH_LENGTH(PSA_ALG_SHA_1)];
		size_t fingerprint_len;
		// mbedtls_sha1() moved to a "private" (non-public) header in mbedTLS 4.0;
		// psa_hash_compute() is the maintained replacement, consistent with the
		// PSA calls already used above (psa_crypto_init, session tickets).
		if (psa_hash_compute(PSA_ALG_SHA_1, srvcert.raw.p, srvcert.raw.len, fingerprint, sizeof fingerprint, &fingerprint_len) == PSA_SUCCESS)
			DebugLog(_T("Loaded certificate: %s"), (LPCTSTR)GetCertHash(fingerprint, (int)(sizeof fingerprint)));
		else
			DebugLog(_T("Loaded certificate"));
	}
	return ret;
}

void StopSSL()
{
	if (thePrefs.GetWebUseHttps()) {
		mbedtls_ssl_config_free(&conf);
		mbedtls_ssl_cache_free(&cache);
		mbedtls_ssl_ticket_free(&ticket_ctx);
		mbedtls_x509_crt_free(&srvcert);
		mbedtls_pk_free(&pkey);
		mbedtls_psa_crypto_free();
		mbedtls_threading_free_alt();
	}
}

void StartSockets(CWebServer *pThis)
{
	ASSERT(s_hTerminate == NULL);
	ASSERT(s_pSocketThread == NULL);
	s_hTerminate = CreateEvent(NULL, TRUE, FALSE, NULL);
	if (s_hTerminate != NULL) {
		// - do NOT use Windows API 'CreateThread' to create a thread which uses MFC/CRT -> lot of mem leaks!
		// - because we want to wait on the thread handle,
		//   we have to disable 'CWinThread::m_AutoDelete' -> can't use 'AfxBeginThread'
		s_pSocketThread = new CWinThread(WebSocketListeningFunc, (LPVOID)pThis);
		s_pSocketThread->m_bAutoDelete = FALSE;
		if (!s_pSocketThread->CreateThread() || StartSSL())
			StopSockets();
	}
}

void StopSockets()
{
	StopSSL();
	if (s_pSocketThread) {
		VERIFY(::SetEvent(s_hTerminate));

		if (s_pSocketThread->m_hThread) {
			// because we want to wait on the thread handle we must not use 'CWinThread::m_AutoDelete'.
			// otherwise we may run into the situation that the CWinThread was already auto-deleted and
			// the CWinThread::m_hThread is invalid.
			ASSERT(!s_pSocketThread->m_bAutoDelete);

			DWORD dwWaitRes = ::WaitForSingleObject(s_pSocketThread->m_hThread, 1300);
			if (dwWaitRes == WAIT_TIMEOUT) {
				// The listening thread looks at s_hTerminate at least four times a second, so
				// it ends; it is never terminated, as a thread killed from outside can leave a
				// lock taken for good - the CRT heap's among them. (Terminating it also closed
				// m_hThread here, which the CWinThread destructor below then closed again.)
				DebugLogWarning(_T("Web Interface: the listening thread is still busy, waiting for it to finish..."));
				dwWaitRes = ::WaitForSingleObject(s_pSocketThread->m_hThread, INFINITE);
			}
			if (dwWaitRes == WAIT_FAILED) {
				TRACE("*** Failed to wait for websocket thread termination - Error %d\n", CAsyncSocket::GetLastError());
				ASSERT(0); // probably invalid thread handle
			}
		}
		delete s_pSocketThread;
		s_pSocketThread = NULL;
	}
	if (s_hTerminate) {
		VERIFY(::CloseHandle(s_hTerminate));
		s_hTerminate = NULL;
	}
}