package main

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	lru "github.com/hashicorp/golang-lru/v2"
	"github.com/sirupsen/logrus"
)

var (
	HTTP_METHOD = []string{
		"GET", "POST", "HEAD", "PUT", "DELETE", "OPTIONS", "TRACE", "CONNECT", "PATCH",
		"PROPFIND", "PROPPATCH", "MKCOL", "COPY", "MOVE", "LOCK", "UNLOCK",
		"REPORT", "SEARCH", "PURGE", "NOTIFY", "SUBSCRIBE", "UNSUBSCRIBE", "M-SEARCH",
	}
)

const (
	maxLeadingCRLF   = 4
	maxHTTPMethodLen = 11 // len("UNSUBSCRIBE")
)

type HTTPHandler struct {
	config    *Config
	stats     *Stats
	cache     *lru.Cache[string, string]
	fwManager *FirewallSetManager

	bufioReaderPool sync.Pool
	bufioWriterPool sync.Pool
	copyBufPool     sync.Pool
}

func NewHTTPHandler(config *Config, stats *Stats, cache *lru.Cache[string, string], fwManager *FirewallSetManager) *HTTPHandler {
	h := &HTTPHandler{
		config:    config,
		stats:     stats,
		cache:     cache,
		fwManager: fwManager,
	}

	h.bufioReaderPool = sync.Pool{
		New: func() any {
			return bufio.NewReaderSize(nil, config.BufferSize)
		},
	}

	h.bufioWriterPool = sync.Pool{
		New: func() any {
			return bufio.NewWriterSize(nil, config.BufferSize)
		},
	}

	h.copyBufPool = sync.Pool{
		New: func() any {
			b := make([]byte, config.BufferSize)
			return &b
		},
	}

	return h
}

func matchHTTPMethodToken(token string) (matched bool, canContinue bool) {
	for _, m := range HTTP_METHOD {
		if len(token) <= len(m) {
			if strings.HasPrefix(m, token) {
				canContinue = true
			}
		} else if len(token) == len(m)+1 && strings.HasPrefix(token, m) && token[len(m)] == ' ' {
			return true, false
		}
	}
	return false, canContinue
}

// sniffHTTP incrementally peeks bytes without blocking on short non-HTTP payloads,
// tolerates up to 4 leading CR/LF bytes (RFC 9112 §2.2), supports WebDAV/SSDP methods,
// and requires an explicit ASCII space after the HTTP method token.
func (h *HTTPHandler) sniffHTTP(reader *bufio.Reader) (bool, error) {
	lead := 0
	for {
		buf, err := reader.Peek(lead + 1)
		if err != nil {
			if len(buf) <= lead {
				if err != io.EOF && !strings.Contains(err.Error(), "use of closed network connection") {
					logrus.Debugf("[Handler] Peek error: %s", err.Error())
				}
				return false, err
			}
		}
		b := buf[lead]
		if b == '\r' || b == '\n' {
			lead++
			if lead > maxLeadingCRLF {
				return false, nil
			}
			continue
		}
		if b < 'A' || b > 'Z' {
			return false, nil
		}
		break
	}

	for n := 1; n <= maxHTTPMethodLen+1; n++ {
		buf, err := reader.Peek(lead + n)
		if err != nil && len(buf) < lead+n {
			if err != io.EOF && !strings.Contains(err.Error(), "use of closed network connection") {
				logrus.Debugf("[Handler] Peek error: %s", err.Error())
			}
			return false, err
		}
		token := string(buf[lead : lead+n])
		matched, canContinue := matchHTTPMethodToken(token)
		if matched {
			if lead > 0 {
				if _, derr := reader.Discard(lead); derr != nil {
					return false, derr
				}
			}
			return true, nil
		}
		if !canContinue {
			return false, nil
		}
	}
	return false, nil
}

// isHTTP kept as wrapper for compatibility
func (h *HTTPHandler) isHTTP(reader *bufio.Reader) (bool, error) {
	return h.sniffHTTP(reader)
}

func (h *HTTPHandler) buildNewUA(originUA string, replacementUA string, uaRegexp *regexp.Regexp, enablePartialReplace bool) string {
	if enablePartialReplace && uaRegexp != nil {
		return uaRegexp.ReplaceAllString(originUA, replacementUA)
	}
	return replacementUA
}

func isTunnelUpgradeRequest(req *http.Request) bool {
	if req.Method == http.MethodConnect {
		return true
	}
	if req.Header.Get("Upgrade") != "" {
		return true
	}
	connHdr := strings.ToLower(req.Header.Get("Connection"))
	return strings.Contains(connHdr, "upgrade")
}

func isFastNonHTTPPrefix(buf []byte) bool {
	if len(buf) >= 3 && buf[0] == 0x16 && buf[1] == 0x03 && buf[2] <= 0x04 {
		return true
	}
	if len(buf) >= 8 && buf[0] == 0x13 && string(buf[1:8]) == "BitTorr" {
		return true
	}
	if len(buf) >= 4 && string(buf[:4]) == "SSH-" {
		return true
	}
	if len(buf) >= 6 && string(buf[:6]) == "PRI * " {
		return true
	}
	return false
}

// ModifyAndForward modifies User-Agent on HTTP requests and transparently forwards non-HTTP or upgraded streams.
func (h *HTTPHandler) ModifyAndForward(dst net.Conn, src net.Conn, destAddrPort string, destIP string, destPort int) {
	h.ModifyAndForwardWithActivity(dst, src, destAddrPort, destIP, destPort, nil)
}

func (h *HTTPHandler) ModifyAndForwardWithActivity(dst net.Conn, src net.Conn, destAddrPort string, destIP string, destPort int, lastActive *atomic.Int64) {
	srcReader := h.bufioReaderPool.Get().(*bufio.Reader)
	srcReader.Reset(src)
	readerReleased := false
	defer func() {
		if !readerReleased {
			srcReader.Reset(nil)
			h.bufioReaderPool.Put(srcReader)
		}
	}()

	dstWriter := h.bufioWriterPool.Get().(*bufio.Writer)
	dstWriter.Reset(dst)
	writerReleased := false
	defer func() {
		if !writerReleased {
			if err := dstWriter.Flush(); err != nil {
				logrus.Debugf("[Handler] [%s] Final flush error on exit: %v", destAddrPort, err)
			}
			dstWriter.Reset(nil)
			h.bufioWriterPool.Put(dstWriter)
		}
	}()

	enterForwarding := func(label string) {
		if err := dstWriter.Flush(); err != nil {
			logrus.Debugf("[Handler] [%s] Flush error before fallback (%s): %v", destAddrPort, label, err)
		}
		dstWriter.Reset(nil)
		h.bufioWriterPool.Put(dstWriter)
		writerReleased = true

		if n := srcReader.Buffered(); n > 0 {
			buffered, _ := srcReader.Peek(n)
			for len(buffered) > 0 {
				nw, werr := dst.Write(buffered)
				if nw > 0 {
					if lastActive != nil {
						lastActive.Store(time.Now().UnixNano())
					}
					buffered = buffered[nw:]
				}
				if werr != nil {
					logrus.Debugf("[Handler] [%s] Buffered drain error (%s): %v", destAddrPort, label, werr)
					_, _ = srcReader.Discard(n)
					srcReader.Reset(nil)
					h.bufioReaderPool.Put(srcReader)
					readerReleased = true
					return
				}
			}
			_, _ = srcReader.Discard(n)
		}
		srcReader.Reset(nil)
		h.bufioReaderPool.Put(srcReader)
		readerReleased = true

		if _, err := forwardStream(dst, src, h.config.IdleTimeout, lastActive, &h.copyBufPool); err != nil && err != io.EOF {
			logrus.Debugf("[Handler] [%s] Fallback forward error (%s): %v", destAddrPort, label, err)
		}
	}

	logrus.Debugf("[Handler] [%s] connection established", destAddrPort)

	sawHTTPOnConn := false

	for {
		is_http, err := h.sniffHTTP(srcReader)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() && h.config.IdleTimeout > 0 && lastActive != nil {
				since := time.Since(time.Unix(0, lastActive.Load()))
				if since < h.config.IdleTimeout {
					_ = src.SetReadDeadline(time.Now().Add(h.config.IdleTimeout - since))
					continue
				}
				logrus.Debugf("[Handler] [%s] Idle timeout reached in sniff loop", destAddrPort)
				return
			}
			if err == io.EOF || strings.Contains(err.Error(), "use of closed network connection") {
				logrus.Debugf("[Handler] [%s] Connection closed (EOF or closed in loop)", destAddrPort)
			} else {
				logrus.Debugf("[Handler] [%s] isHTTP check in loop error: %v", destAddrPort, err)
			}

			enterForwarding("isHTTP err")
			return
		}

		if !is_http {
			logrus.Debugf("[Handler] [%s] non-HTTP traffic detected (sawHTTP=%v)", destAddrPort, sawHTTPOnConn)
			if h.config.EnableFirewallUABypass && !sawHTTPOnConn && h.fwManager != nil {
				avail := srcReader.Buffered()
				if avail > 20 {
					avail = 20
				}
				var peeked []byte
				if avail > 0 {
					peeked, _ = srcReader.Peek(avail)
				}
				if isFastNonHTTPPrefix(peeked) {
					h.fwManager.ReportFastNonHttpEvent(destIP, destPort)
				} else {
					h.fwManager.ReportNonHttpEvent(destIP, destPort)
				}
			}
			enterForwarding("non-HTTP")
			return
		}

		request, err := http.ReadRequest(srcReader)
		if err != nil {
			if err == io.EOF || strings.Contains(err.Error(), "use of closed network connection") {
				logrus.Debugf("[Handler] [%s] Connection closed (EOF or closed)", destAddrPort)
			} else if strings.Contains(err.Error(), "connection reset by peer") {
				logrus.Debugf("[Handler] [%s] Connection reset", destAddrPort)
			} else {
				logrus.Debugf("[Handler] [%s] HTTP read request error: %v", destAddrPort, err)
			}
			return
		}

		if lastActive != nil {
			lastActive.Store(time.Now().UnixNano())
		}
		sawHTTPOnConn = true
		if h.config.EnableFirewallUABypass && h.fwManager != nil {
			h.fwManager.ReportHttpEvent(destIP, destPort)
		}

		h.stats.IncHttpRequests()

		uaStr := request.Header.Get("User-Agent")
		if uaStr == "" {
			logrus.Debugf("[Handler] [%s] No User-Agent header, skip modification.", destAddrPort)
		} else {
			if finalUA, ok := h.cache.Get(uaStr); ok {
				request.Header.Set("User-Agent", finalUA)
				if finalUA != uaStr {
					h.stats.IncCacheHits()
					h.stats.IncModifiedRequests()
					logrus.Debugf("[Handler] [%s] UA modified (cached): %s -> %s", destAddrPort, uaStr, finalUA)
				} else {
					h.stats.IncCacheHitNoModify()
					logrus.Debugf("[Handler] [%s] UA not modified (cached): %s", destAddrPort, uaStr)
				}
			} else {
				var shouldReplace bool
				var matchReason string

				isFirewallWhitelisted := false
				if len(h.config.FirewallUAWhitelist) > 0 {
					for _, fw_keyword := range h.config.FirewallUAWhitelist {
						if strings.Contains(uaStr, fw_keyword) {
							isFirewallWhitelisted = true
							break
						}
					}
				}
				if isFirewallWhitelisted {
					logrus.Debugf("[Handler] [%s] Hit Firewall UA Whitelist: %s", destAddrPort, uaStr)
					h.fwManager.Add(destIP, destPort, h.config.FirewallIPSetName, h.config.FirewallType, 86400)
					if h.config.FirewallDropOnMatch {
						logrus.Debugf("[Handler] [%s] FirewallDropOnMatch enabled, dropping connection for protocol switch bypass.", destAddrPort)
						request.Body.Close()
						return
					}
					shouldReplace = false
					matchReason = "Hit Firewall UA Whitelist"
				} else {
					isInWhiteList := false
					for _, v := range h.config.Whitelist {
						if v == uaStr {
							isInWhiteList = true
							break
						}
					}

					if isInWhiteList {
						shouldReplace = false
						matchReason = "Hit User-Agent Whitelist"
					} else if h.config.ForceReplace {
						shouldReplace = true
						matchReason = "Force Replace Mode"
					} else if h.config.EnableRegex {
						if h.config.UARegexp != nil && h.config.UARegexp.MatchString(uaStr) {
							shouldReplace = true
							matchReason = "Hit User-Agent Pattern"
						} else {
							shouldReplace = false
							matchReason = "Not Hit User-Agent Pattern"
						}
					} else {
						shouldReplace = false
						matchReason = "Not Hit User-Agent Keywords"
						for _, keyword := range h.config.KeywordsList {
							if strings.Contains(uaStr, keyword) {
								shouldReplace = true
								matchReason = "Hit User-Agent Keyword"
								break
							}
						}
					}
				}

				if !shouldReplace {
					logrus.Debugf("[Handler] [%s] %s: %s. ", destAddrPort, matchReason, uaStr)
					if !isFirewallWhitelisted {
						h.cache.Add(uaStr, uaStr)
					}
				} else {
					logrus.Debugf("[Handler] [%s] %s: %s", destAddrPort, matchReason, uaStr)
					finalUA := h.buildNewUA(uaStr, h.config.UserAgent, h.config.UARegexp, h.config.EnablePartialReplace)
					request.Header.Set("User-Agent", finalUA)
					h.stats.IncModifiedRequests()
					if !isFirewallWhitelisted {
						h.cache.Add(uaStr, finalUA)
					}

					if h.config.ForceReplace {
						logrus.Debugf("[Handler] [%s] UA modified (forced): %s -> %s", destAddrPort, uaStr, finalUA)
					} else if h.config.EnablePartialReplace && finalUA != h.config.UserAgent {
						logrus.Debugf("[Handler] [%s] UA partially modified: %s -> %s", destAddrPort, uaStr, finalUA)
					} else {
						logrus.Debugf("[Handler] [%s] UA fully modified: %s -> %s", destAddrPort, uaStr, finalUA)
					}
				}
			}
		}

		isTunnel := isTunnelUpgradeRequest(request)

		if err := request.Write(dstWriter); err != nil {
			logrus.Debugf("[Handler] [%s] HTTP write request error: %v", destAddrPort, err)
			request.Body.Close()
			return
		}
		if err := dstWriter.Flush(); err != nil {
			logrus.Debugf("[Handler] [%s] Flush error after writing request: %v", destAddrPort, err)
			request.Body.Close()
			return
		}

		request.Body.Close()
		bodySize := request.ContentLength
		logrus.Debugf("[Handler] [%s] Request processed, body size: %d, tunnel: %v", destAddrPort, bodySize, isTunnel)

		if isTunnel {
			enterForwarding("tunnel")
			return
		}
	}
}
