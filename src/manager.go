package main

import (
	"fmt"
	"net"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sirupsen/logrus"
)

var validSetNameRe = regexp.MustCompile(`^[a-zA-Z0-9_]+$`)

const maxPortProfiles = 4096

func isProtectedHTTPPort(port int) bool {
	return port == 80 || port == 8080 || port == 8081
}

type firewallAddItem struct {
	ip      string
	port    int
	isIPv6  bool
	setName string
	fwType  string
	timeout int
}

type portProfile struct {
	nonHttpScore    int
	httpLockExpires time.Time
	lastEvent       time.Time
	decisionTimer   *time.Timer
}

type reportEvent struct {
	ip   string
	port int
}

// FirewallSetManager manages batched nftables/ipset updates and per-destination offload scoring.
type FirewallSetManager struct {
	queue    chan firewallAddItem
	stopChan chan struct{}
	wg       sync.WaitGroup
	log      *logrus.Logger

	nonHttpEventChan chan reportEvent
	httpEventChan    chan reportEvent
	portProfiles     map[string]*portProfile
	profileLock      sync.Mutex

	nonHttpThreshold       int
	httpCooldownPeriod     time.Duration
	decisionDelay          time.Duration
	profileCleanupInterval time.Duration

	firewallIPSetName string
	firewallType      string
	defaultTimeout    int
	enableIPv6        bool

	maxBatchSize int
	maxBatchWait time.Duration
}

func NewFirewallSetManager(log *logrus.Logger, queueSize int, cfg *Config) *FirewallSetManager {
	return &FirewallSetManager{
		queue:    make(chan firewallAddItem, queueSize),
		stopChan: make(chan struct{}),
		log:      log,

		nonHttpEventChan: make(chan reportEvent, queueSize),
		httpEventChan:    make(chan reportEvent, queueSize),
		portProfiles:     make(map[string]*portProfile),

		nonHttpThreshold:       cfg.FirewallNonHttpThreshold,
		httpCooldownPeriod:     cfg.FirewallHttpCooldownPeriod,
		decisionDelay:          cfg.FirewallDecisionDelay,
		profileCleanupInterval: 2 * time.Minute,

		firewallIPSetName: cfg.FirewallIPSetName,
		firewallType:      cfg.FirewallType,
		defaultTimeout:    cfg.FirewallTimeout,
		enableIPv6:        cfg.EnableIPv6,

		maxBatchSize: 200,
		maxBatchWait: 100 * time.Millisecond,
	}
}

func normalizeTargetIP(raw string) (canonical string, isIPv6 bool, ok bool) {
	parsed := net.ParseIP(raw)
	if parsed == nil {
		return "", false, false
	}
	if v4 := parsed.To4(); v4 != nil {
		return v4.String(), false, true
	}
	return parsed.String(), true, true
}

func (m *FirewallSetManager) ReportHttpEvent(ip string, port int) {
	canon, is6, ok := normalizeTargetIP(ip)
	if !ok || (is6 && !m.enableIPv6) {
		return
	}
	select {
	case m.httpEventChan <- reportEvent{ip: canon, port: port}:
	default:
		m.log.Warnf("[Manager] HTTP event channel full, dropping event for %s", net.JoinHostPort(canon, strconv.Itoa(port)))
	}
}

func (m *FirewallSetManager) ReportNonHttpEvent(ip string, port int) {
	if isProtectedHTTPPort(port) {
		return
	}
	canon, is6, ok := normalizeTargetIP(ip)
	if !ok || (is6 && !m.enableIPv6) {
		return
	}
	select {
	case m.nonHttpEventChan <- reportEvent{ip: canon, port: port}:
	default:
		m.log.Warnf("[Manager] Non-HTTP event channel full, dropping event for %s", net.JoinHostPort(canon, strconv.Itoa(port)))
	}
}

func (m *FirewallSetManager) ReportFastNonHttpEvent(ip string, port int) {
	if m == nil || isProtectedHTTPPort(port) {
		return
	}
	canon, is6, ok := normalizeTargetIP(ip)
	if !ok || (is6 && !m.enableIPv6) {
		return
	}

	key := net.JoinHostPort(canon, strconv.Itoa(port))
	m.profileLock.Lock()
	if profile, ok := m.portProfiles[key]; ok {
		if time.Now().Before(profile.httpLockExpires) {
			m.profileLock.Unlock()
			return
		}
		if profile.decisionTimer != nil {
			profile.decisionTimer.Stop()
		}
		delete(m.portProfiles, key)
	}
	m.profileLock.Unlock()

	m.log.Infof("[Manager] Fast non-HTTP bypass for %s. Adding to firewall.", key)
	m.Add(canon, port, m.firewallIPSetName, m.firewallType, m.defaultTimeout)
}

func (m *FirewallSetManager) Add(ip string, port int, setName, fwType string, timeout int) {
	if ip == "" || setName == "" || isProtectedHTTPPort(port) {
		return
	}
	canon, is6, ok := normalizeTargetIP(ip)
	if !ok {
		m.log.Warnf("[Manager] Invalid IP address: %s", ip)
		return
	}
	if is6 && !m.enableIPv6 {
		return
	}
	if !validSetNameRe.MatchString(setName) {
		m.log.Warnf("[Manager] Invalid set name: %s", setName)
		return
	}

	targetSet := setName
	if is6 {
		targetSet = setName + "6"
	}

	item := firewallAddItem{
		ip:      canon,
		port:    port,
		isIPv6:  is6,
		setName: targetSet,
		fwType:  fwType,
		timeout: timeout,
	}

	select {
	case m.queue <- item:
	case <-time.After(50 * time.Millisecond):
		m.log.Warnf("[Manager] Firewall add queue is full. Dropping item for %s", canon)
	}
}

func (m *FirewallSetManager) Start() {
	m.wg.Add(1)
	go m.worker()
	m.log.Info("[Manager] FirewallSetManager worker started")
}

func (m *FirewallSetManager) Stop() {
	m.log.Info("[Manager] Stopping FirewallSetManager worker...")
	close(m.stopChan)
	m.wg.Wait()
	m.log.Info("[Manager] FirewallSetManager worker stopped")
}

func (m *FirewallSetManager) batchKey(item firewallAddItem) string {
	return fmt.Sprintf("%s:%s", item.fwType, item.setName)
}

func (m *FirewallSetManager) worker() {
	defer m.wg.Done()
	batches := make(map[string]map[string]firewallAddItem)

	batchTimer := time.NewTimer(m.maxBatchWait)
	if !batchTimer.Stop() {
		<-batchTimer.C
	}

	cleanupTicker := time.NewTicker(m.profileCleanupInterval)
	defer cleanupTicker.Stop()

	for {
		select {
		case <-m.stopChan:
			close(m.queue)
			m.executeBatches(batches)
			m.profileLock.Lock()
			for _, profile := range m.portProfiles {
				if profile.decisionTimer != nil {
					profile.decisionTimer.Stop()
				}
			}
			m.profileLock.Unlock()
			return

		case item := <-m.queue:
			key := m.batchKey(item)
			dedupKey := net.JoinHostPort(item.ip, strconv.Itoa(item.port))
			if _, ok := batches[key]; !ok {
				batches[key] = make(map[string]firewallAddItem)
			}
			batches[key][dedupKey] = item
			if len(batches) == 1 && len(batches[key]) == 1 {
				batchTimer.Reset(m.maxBatchWait)
			}
			if len(batches[key]) >= m.maxBatchSize {
				m.executeBatches(batches)
				batches = make(map[string]map[string]firewallAddItem)
				if !batchTimer.Stop() {
					select {
					case <-batchTimer.C:
					default:
					}
				}
			}

		case <-batchTimer.C:
			if len(batches) > 0 {
				m.executeBatches(batches)
				batches = make(map[string]map[string]firewallAddItem)
			}

		case event := <-m.httpEventChan:
			m.handleHttpEvent(event.ip, event.port)

		case event := <-m.nonHttpEventChan:
			m.handleNonHttpEvent(event.ip, event.port)

		case <-cleanupTicker.C:
			m.cleanupProfiles()
		}
	}
}

func (m *FirewallSetManager) executeBatches(batches map[string]map[string]firewallAddItem) {
	if len(batches) == 0 {
		return
	}

	m.log.Debugf("[Manager] Executing %d batches...", len(batches))

	for key, itemsMap := range batches {
		if len(itemsMap) == 0 {
			continue
		}

		items := make([]firewallAddItem, 0, len(itemsMap))
		var firstFwType, firstSetName string
		for _, item := range itemsMap {
			items = append(items, item)
			if firstFwType == "" {
				firstFwType = item.fwType
				firstSetName = item.setName
			}
		}

		fwType := firstFwType
		setName := firstSetName
		itemCount := len(items)

		var cmd *exec.Cmd

		if fwType == "nft" {
			args := []string{"add", "element", "inet", "fw4", setName, "{"}
			var elements []string
			for _, item := range items {
				elementStr := fmt.Sprintf("%s . %d", item.ip, item.port)
				if item.timeout > 0 {
					elementStr += fmt.Sprintf(" timeout %ds", item.timeout)
				}
				elements = append(elements, elementStr)
			}
			args = append(args, strings.Join(elements, ", "))
			args = append(args, "}")
			cmd = exec.Command("nft", args...)
		} else {
			cmd = exec.Command("ipset", "restore")
			var stdin strings.Builder
			for _, item := range items {
				if item.timeout > 0 {
					fmt.Fprintf(&stdin, "add %s %s,%d timeout %d -exist\n", setName, item.ip, item.port, item.timeout)
				} else {
					fmt.Fprintf(&stdin, "add %s %s,%d -exist\n", setName, item.ip, item.port)
				}
			}
			cmd.Stdin = strings.NewReader(stdin.String())
		}

		m.log.Debugf("[Manager] Executing [batch %s]: %s", key, cmd.String())

		errChan := make(chan error, 1)
		go func() {
			output, err := cmd.CombinedOutput()
			if err != nil {
				err = fmt.Errorf("error: %v, output: %s", err, string(output))
			}
			errChan <- err
		}()

		select {
		case err := <-errChan:
			if err != nil {
				m.log.Warnf("[Manager] Failed to execute batch for set %s (%s): %v",
					setName, fwType, err)
			} else {
				m.log.Debugf("[Manager] Successfully added %d unique IPs to firewall set %s (%s)",
					itemCount, setName, fwType)
			}
		case <-time.After(10 * time.Second):
			m.log.Warnf("[Manager] Timeout executing batch for set %s (%s) with %d unique items",
				setName, fwType, itemCount)
			if cmd.Process != nil {
				cmd.Process.Kill()
			}
		}
	}
}

func (m *FirewallSetManager) evictOldestProfileLocked() {
	for len(m.portProfiles) >= maxPortProfiles {
		var oldestNoTimerKey string
		var oldestNoTimerTime time.Time
		var oldestTimerKey string
		var oldestTimerTime time.Time

		for k, p := range m.portProfiles {
			if p.decisionTimer == nil {
				if oldestNoTimerKey == "" || p.lastEvent.Before(oldestNoTimerTime) {
					oldestNoTimerKey = k
					oldestNoTimerTime = p.lastEvent
				}
			} else {
				if oldestTimerKey == "" || p.lastEvent.Before(oldestTimerTime) {
					oldestTimerKey = k
					oldestTimerTime = p.lastEvent
				}
			}
		}

		if oldestNoTimerKey != "" {
			delete(m.portProfiles, oldestNoTimerKey)
		} else if oldestTimerKey != "" {
			if p := m.portProfiles[oldestTimerKey]; p != nil && p.decisionTimer != nil {
				p.decisionTimer.Stop()
			}
			delete(m.portProfiles, oldestTimerKey)
		} else {
			return
		}
	}
}

func (m *FirewallSetManager) handleHttpEvent(ip string, port int) {
	m.profileLock.Lock()
	defer m.profileLock.Unlock()

	key := net.JoinHostPort(ip, strconv.Itoa(port))
	profile, ok := m.portProfiles[key]
	if !ok {
		if len(m.portProfiles) >= maxPortProfiles {
			m.evictOldestProfileLocked()
		}
		profile = &portProfile{}
		m.portProfiles[key] = profile
	}

	if time.Now().Before(profile.httpLockExpires) {
		return
	}

	m.log.Debugf("[Manager] HTTP event for %s, resetting score and setting cooldown.", key)
	profile.nonHttpScore = 0
	profile.httpLockExpires = time.Now().Add(m.httpCooldownPeriod)
	profile.lastEvent = time.Now()

	if profile.decisionTimer != nil {
		profile.decisionTimer.Stop()
		profile.decisionTimer = nil
		m.log.Infof("[Manager] Cancelled firewall add for %s due to new HTTP activity.", key)
	}
}

func (m *FirewallSetManager) handleNonHttpEvent(ip string, port int) {
	m.profileLock.Lock()
	defer m.profileLock.Unlock()

	nkey := net.JoinHostPort(ip, strconv.Itoa(port))
	profile, ok := m.portProfiles[nkey]
	if !ok {
		if len(m.portProfiles) >= maxPortProfiles {
			m.evictOldestProfileLocked()
		}
		profile = &portProfile{}
		m.portProfiles[nkey] = profile
	}

	if time.Now().Before(profile.httpLockExpires) {
		m.log.Debugf("[Manager] Ignored non-HTTP event for %s during HTTP cooldown.", nkey)
		return
	}

	profile.nonHttpScore++
	profile.lastEvent = time.Now()
	m.log.Debugf("[Manager] Non-HTTP event for %s, score is now %d.", nkey, profile.nonHttpScore)

	if profile.nonHttpScore >= m.nonHttpThreshold {
		if profile.decisionTimer == nil {
			m.log.Infof("[Manager] Threshold reached for %s. Starting decision timer (%s).", nkey, m.decisionDelay)
			profile.decisionTimer = time.AfterFunc(m.decisionDelay, func() {
				m.finalizeDecision(ip, port)
			})
		}
	}
}

func (m *FirewallSetManager) finalizeDecision(ip string, port int) {
	m.profileLock.Lock()
	defer m.profileLock.Unlock()

	key := net.JoinHostPort(ip, strconv.Itoa(port))
	profile, ok := m.portProfiles[key]

	if !ok || profile.nonHttpScore < m.nonHttpThreshold || time.Now().Before(profile.httpLockExpires) {
		m.log.Infof("[Manager] Final decision for %s aborted (conditions no longer met).", key)
		if ok {
			profile.decisionTimer = nil
		}
		return
	}

	m.log.Infof("[Manager] Decision final for %s. Adding to firewall.", key)
	m.Add(ip, port, m.firewallIPSetName, m.firewallType, m.defaultTimeout)

	delete(m.portProfiles, key)
}

func (m *FirewallSetManager) cleanupProfiles() {
	m.profileLock.Lock()
	defer m.profileLock.Unlock()

	m.log.Debug("[Manager] Running port profile cleanup...")
	now := time.Now()
	cleanedCount := 0
	for key, profile := range m.portProfiles {
		if profile.decisionTimer != nil {
			continue
		}
		if !profile.httpLockExpires.IsZero() && now.Before(profile.httpLockExpires) {
			continue
		}
		if now.Sub(profile.lastEvent) > m.profileCleanupInterval {
			delete(m.portProfiles, key)
			cleanedCount++
		}
	}
	if cleanedCount > 0 {
		m.log.Debugf("[Manager] Cleaned up %d stale port profiles.", cleanedCount)
	}
}
