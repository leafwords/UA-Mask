package main

import (
	"fmt"
	"os"
	"sync/atomic"
	"time"

	"github.com/sirupsen/logrus"
)

// Stats 封装了所有统计计数器
type Stats struct {
	ActiveConnections atomic.Uint64 // 当前活跃连接数
	HttpRequests      atomic.Uint64 // 已处理 HTTP 请求总数
	ModifiedRequests  atomic.Uint64 // 成功篡改总数
	CacheHits         atomic.Uint64 // 缓存命中(修改)
	CacheHitNoModify  atomic.Uint64 // 缓存命中(放行)
	l3Status          atomic.Value  // L3 TCX eBPF 状态
	l3StatusFn        func() string // L3 TCX eBPF 实时状态回调
	desyncStatusFn    func() string // TCP Desync 实时状态回调
}

// NewStats 创建一个新的 Stats 实例
func NewStats() *Stats {
	s := &Stats{}
	s.l3Status.Store("disabled")
	return s
}

func (s *Stats) SetDesyncStatusFn(fn func() string) {
	s.desyncStatusFn = fn
}

func (s *Stats) SetL3StatusFn(fn func() string) {
	s.l3StatusFn = fn
}

func (s *Stats) SetL3Status(status string) {
	if status == "" {
		status = "disabled"
	}
	s.l3Status.Store(status)
}

func (s *Stats) AddActiveConnections(val uint64) {
	s.ActiveConnections.Add(val)
}

func (s *Stats) IncHttpRequests() {
	s.HttpRequests.Add(1)
}

func (s *Stats) IncModifiedRequests() {
	s.ModifiedRequests.Add(1)
}

func (s *Stats) IncCacheHits() {
	s.CacheHits.Add(1)
}

func (s *Stats) IncCacheHitNoModify() {
	s.CacheHitNoModify.Add(1)
}

func (s *Stats) StartWriter(filePath string, interval time.Duration) {
	ticker := time.NewTicker(interval)

	var lastHttpRequests uint64
	lastCheckTime := time.Now()

	go func() {
		defer ticker.Stop()
		for range ticker.C {
			activeConn := s.ActiveConnections.Load()
			httpRequests := s.HttpRequests.Load()
			modified := s.ModifiedRequests.Load()
			cacheHitModify := s.CacheHits.Load()
			cacheHitPass := s.CacheHitNoModify.Load()
			l3Status, _ := s.l3Status.Load().(string)
			if s.l3StatusFn != nil {
				l3Status = s.l3StatusFn()
			}
			desyncStatus := "disabled"
			if s.desyncStatusFn != nil {
				desyncStatus = s.desyncStatusFn()
			}

			now := time.Now()
			intervalSeconds := now.Sub(lastCheckTime).Seconds()
			var rps float64
			if intervalSeconds > 0 {
				requestsSinceLast := httpRequests - lastHttpRequests
				rps = float64(requestsSinceLast) / intervalSeconds
			}
			lastHttpRequests = httpRequests
			lastCheckTime = now

			totalCacheHits := cacheHitModify + cacheHitPass

			var ruleProcessing uint64
			if httpRequests > totalCacheHits {
				ruleProcessing = httpRequests - totalCacheHits
			}

			var directPass uint64
			if httpRequests > modified {
				directPass = httpRequests - modified
			}

			var totalCacheRatio float64
			if httpRequests > 0 {
				totalCacheRatio = (float64(totalCacheHits) * 100) / float64(httpRequests)
			}

			content := fmt.Sprintf(
				"current_connections:%d\n"+
					"total_requests:%d\n"+
					"rps:%.2f\n"+
					"successful_modifications:%d\n"+
					"direct_passthrough:%d\n"+
					"rule_processing:%d\n"+
					"cache_hit_modify:%d\n"+
					"cache_hit_pass:%d\n"+
					"total_cache_ratio:%.2f\n"+
					"l3_status:%s\n"+
					"desync_status:%s\n",
				activeConn,
				httpRequests,
				rps,
				modified,
				directPass,
				ruleProcessing,
				cacheHitModify,
				cacheHitPass,
				totalCacheRatio,
				l3Status,
				desyncStatus,
			)

			err := os.WriteFile(filePath, []byte(content), 0644)
			if err != nil {
				logrus.Warnf("Failed to write stats file: %v", err)
			}
		}
	}()
}
