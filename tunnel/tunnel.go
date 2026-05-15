package tunnel

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/metacubex/mihomo/common/atomic"
	N "github.com/metacubex/mihomo/common/net"
	"github.com/metacubex/mihomo/common/utils"
	"github.com/metacubex/mihomo/component/dialer"
	"github.com/metacubex/mihomo/component/loopback"
	"github.com/metacubex/mihomo/component/nat"
	"github.com/metacubex/mihomo/component/process"
	"github.com/metacubex/mihomo/component/proxydialer"
	"github.com/metacubex/mihomo/component/resolver"
	"github.com/metacubex/mihomo/component/slowdown"
	"github.com/metacubex/mihomo/component/sniffer"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/constant/features"
	P "github.com/metacubex/mihomo/constant/provider"
	icontext "github.com/metacubex/mihomo/context"
	"github.com/metacubex/mihomo/log"
	"github.com/metacubex/mihomo/tunnel/statistic"

	"golang.org/x/exp/slices"
)

const (
	queueCapacity  = 64  // chan capacity tcpQueue and udpQueue
	senderCapacity = 128 // chan capacity of PacketSender
)

var (
	status        = atomic.NewInt32Enum(Suspend)
	udpInit       sync.Once
	udpQueues     []chan C.PacketAdapter
	natTable      = nat.New()
	rules         []C.Rule
	listeners     = make(map[string]C.InboundListener)
	subRules      map[string][]C.Rule
	proxies       = make(map[string]C.Proxy)
	providers     map[string]P.ProxyProvider
	ruleProviders map[string]P.RuleProvider
	configMux     sync.RWMutex

	// for compatibility, lazy init
	tcpQueue  chan C.ConnContext
	tcpInOnce sync.Once
	udpQueue  chan C.PacketAdapter
	udpInOnce sync.Once

	// Outbound Rule
	mode = Rule

	// default timeout for UDP session
	udpTimeout = 60 * time.Second

	findProcessMode = atomic.NewInt32Enum(process.FindProcessStrict)

	snifferDispatcher *sniffer.Dispatcher
	sniffingEnable    = false

	ruleUpdateCallback = utils.NewCallback[P.RuleProvider]()

	excludedProcessNames []string
	excludedProcessPaths []string
	excludedLoopBack     = loopback.NewDetector()
	excludedProcessCache = make(map[string]excludedProcessEntry)
	excludedProcessMu    sync.RWMutex
)

const excludedProcessCacheTTL = 2 * time.Minute

const (
	tcpRelayStallWarnAfter           = 90 * time.Second
	tcpRelayLowTrafficStallWarnAfter = 3 * time.Minute
	tcpRelayStallMinAge              = 20 * time.Second
	tcpRelayStallMaxAge              = 10 * time.Minute
	tcpRelayStallMinBytes            = int64(32 * 1024)
	tcpRelayStallBidirectionalBytes  = int64(4 * 1024)
)

type excludedProcessEntry struct {
	process string
	path    string
	expire  time.Time
}

type tunnel struct{}

var Tunnel = tunnel{}
var _ C.Tunnel = Tunnel
var _ P.Tunnel = Tunnel
var _ proxydialer.Tunnel = Tunnel

func (t tunnel) HandleTCPConn(conn net.Conn, metadata *C.Metadata) {
	connCtx := icontext.NewConnContext(conn, metadata)
	handleTCPConn(connCtx)
}

func initUDP() {
	numUDPWorkers := 4
	if num := runtime.GOMAXPROCS(0); num > numUDPWorkers {
		numUDPWorkers = num
	}

	udpQueues = make([]chan C.PacketAdapter, numUDPWorkers)
	for i := 0; i < numUDPWorkers; i++ {
		queue := make(chan C.PacketAdapter, queueCapacity)
		udpQueues[i] = queue
		go processUDP(queue)
	}
}

func (t tunnel) HandleUDPPacket(packet C.UDPPacket, metadata *C.Metadata) {
	udpInit.Do(initUDP)

	packetAdapter := C.NewPacketAdapter(packet, metadata)
	packetMetadata := packetAdapter.Metadata()
	key := packetAdapter.Key()

	excludedNames, excludedPaths, hasExcluded := snapshotExcludedProcesses()
	if hasExcluded && shouldShardExcludedUDPPacket(packetMetadata, excludedNames, excludedPaths) {
		key = excludedUDPKey(packetAdapter, packetMetadata)
	}

	hash := utils.MapHash(key)
	queueNo := uint(hash) % uint(len(udpQueues))

	select {
	case udpQueues[queueNo] <- packetAdapter:
	default:
		log.Warnln("[UDP] ingress queue full, drop packet: queue=%d, key=%s, %s --> %s, process=%s, host=%s", queueNo, key, packetMetadata.SourceDetail(), packetMetadata.RemoteAddress(), packetMetadata.Process, packetMetadata.Host)
		packet.Drop()
	}
}

func (t tunnel) NatTable() C.NatTable {
	return natTable
}

func (t tunnel) Proxies() map[string]C.Proxy {
	return proxies
}

func (t tunnel) Providers() map[string]P.ProxyProvider {
	return providers
}

func (t tunnel) RuleProviders() map[string]P.RuleProvider {
	return ruleProviders
}

func (t tunnel) RuleUpdateCallback() *utils.Callback[P.RuleProvider] {
	return ruleUpdateCallback
}

func OnSuspend() {
	status.Store(Suspend)
}

func OnInnerLoading() {
	status.Store(Inner)
}

func OnRunning() {
	status.Store(Running)
}

func Status() TunnelStatus {
	return status.Load()
}

func SetSniffing(b bool) {
	if snifferDispatcher.Enable() {
		configMux.Lock()
		sniffingEnable = b
		configMux.Unlock()
	}
}

func IsSniffing() bool {
	return sniffingEnable
}

// TCPIn return fan-in queue
// Deprecated: using Tunnel instead
func TCPIn() chan<- C.ConnContext {
	tcpInOnce.Do(func() {
		tcpQueue = make(chan C.ConnContext, queueCapacity)
		go func() {
			for connCtx := range tcpQueue {
				go handleTCPConn(connCtx)
			}
		}()
	})
	return tcpQueue
}

// UDPIn return fan-in udp queue
// Deprecated: using Tunnel instead
func UDPIn() chan<- C.PacketAdapter {
	udpInOnce.Do(func() {
		udpQueue = make(chan C.PacketAdapter, queueCapacity)
		go func() {
			for packet := range udpQueue {
				Tunnel.HandleUDPPacket(packet, packet.Metadata())
			}
		}()
	})
	return udpQueue
}

// NatTable return nat table
func NatTable() C.NatTable {
	return natTable
}

// Rules return all rules
func Rules() []C.Rule {
	return rules
}

func Listeners() map[string]C.InboundListener {
	return listeners
}

// UpdateRules handle update rules
func UpdateRules(newRules []C.Rule, newSubRule map[string][]C.Rule, newRuleProviders map[string]P.RuleProvider) (oldRules []C.Rule, oldSubRule map[string][]C.Rule, oldRuleProviders map[string]P.RuleProvider) {
	configMux.Lock()
	oldRules = rules
	oldSubRule = subRules
	oldRuleProviders = ruleProviders
	rules = newRules
	ruleProviders = newRuleProviders
	subRules = newSubRule
	configMux.Unlock()
	return
}

// Proxies return all proxies
func Proxies() map[string]C.Proxy {
	return proxies
}

// Providers return all compatible providers
func Providers() map[string]P.ProxyProvider {
	return providers
}

// RuleProviders return all loaded rule providers
func RuleProviders() map[string]P.RuleProvider {
	return ruleProviders
}

// UpdateProxies handle update proxies
func UpdateProxies(newProxies map[string]C.Proxy, newProviders map[string]P.ProxyProvider) (oldProxies map[string]C.Proxy, oldProviders map[string]P.ProxyProvider) {
	configMux.Lock()
	oldProxies = proxies
	oldProviders = providers
	proxies = newProxies
	providers = newProviders
	configMux.Unlock()
	return
}

func UpdateListeners(newListeners map[string]C.InboundListener) {
	configMux.Lock()
	defer configMux.Unlock()
	listeners = newListeners
}

func UpdateSniffer(dispatcher *sniffer.Dispatcher) {
	configMux.Lock()
	snifferDispatcher = dispatcher
	sniffingEnable = dispatcher.Enable()
	configMux.Unlock()
}

// Mode return current mode
func Mode() TunnelMode {
	return mode
}

// SetMode change the mode of tunnel
func SetMode(m TunnelMode) {
	mode = m
}

func FindProcessMode() process.FindProcessMode {
	return findProcessMode.Load()
}

// SetFindProcessMode replace SetAlwaysFindProcess
// always find process info if legacyAlways = true or mode.Always() = true, may be increase many memory
func SetFindProcessMode(mode process.FindProcessMode) {
	findProcessMode.Store(mode)
}

func normalizeExcludedProcessPath(path string) string {
	if path == "" {
		return ""
	}
	return strings.ToLower(filepath.Clean(path))
}

func excludedProcessCacheKey(metadata *C.Metadata) string {
	if metadata == nil || metadata.SrcPort == 0 {
		return ""
	}
	return metadata.NetWork.String() + "|" + metadata.SourceAddress()
}

func loadExcludedProcessCache(metadata *C.Metadata) bool {
	key := excludedProcessCacheKey(metadata)
	if key == "" {
		return false
	}

	now := time.Now()
	excludedProcessMu.RLock()
	entry, ok := excludedProcessCache[key]
	excludedProcessMu.RUnlock()
	if !ok {
		return false
	}
	if now.After(entry.expire) {
		excludedProcessMu.Lock()
		delete(excludedProcessCache, key)
		excludedProcessMu.Unlock()
		return false
	}
	if metadata.Process == "" {
		metadata.Process = entry.process
	}
	if metadata.ProcessPath == "" {
		metadata.ProcessPath = entry.path
	}
	return metadata.Process != "" || metadata.ProcessPath != ""
}

func storeExcludedProcessCache(metadata *C.Metadata) {
	key := excludedProcessCacheKey(metadata)
	if key == "" {
		return
	}
	processName := strings.TrimSpace(metadata.Process)
	processPath := normalizeExcludedProcessPath(strings.TrimSpace(metadata.ProcessPath))
	if processName == "" && processPath == "" {
		return
	}
	excludedProcessMu.Lock()
	excludedProcessCache[key] = excludedProcessEntry{
		process: processName,
		path:    processPath,
		expire:  time.Now().Add(excludedProcessCacheTTL),
	}
	excludedProcessMu.Unlock()
}

func SetExcludedProcesses(names, paths []string) {
	configMux.Lock()
	defer configMux.Unlock()

	excludedProcessNames = nil
	for _, name := range names {
		name = strings.ToLower(strings.TrimSpace(name))
		if name != "" {
			excludedProcessNames = append(excludedProcessNames, name)
		}
	}

	excludedProcessPaths = nil
	for _, path := range paths {
		path = normalizeExcludedProcessPath(strings.TrimSpace(path))
		if path != "" {
			excludedProcessPaths = append(excludedProcessPaths, path)
		}
	}

	excludedProcessMu.Lock()
	excludedProcessCache = make(map[string]excludedProcessEntry)
	excludedProcessMu.Unlock()
}

func snapshotExcludedProcesses() ([]string, []string, bool) {
	configMux.RLock()
	defer configMux.RUnlock()
	if len(excludedProcessNames) == 0 && len(excludedProcessPaths) == 0 {
		return nil, nil, false
	}
	return append([]string(nil), excludedProcessNames...), append([]string(nil), excludedProcessPaths...), true
}

func matchesExcludedProcess(metadata *C.Metadata, excludedNames, excludedPaths []string) bool {
	if metadata.Process != "" {
		processName := strings.ToLower(strings.TrimSpace(metadata.Process))
		for _, excludedName := range excludedNames {
			if processName == excludedName {
				return true
			}
		}
	}

	if metadata.ProcessPath != "" {
		processPath := normalizeExcludedProcessPath(strings.TrimSpace(metadata.ProcessPath))
		for _, excludedPath := range excludedPaths {
			if processPath == excludedPath {
				metadata.ProcessPath = processPath
				return true
			}
		}
	}

	return false
}

func shouldShardExcludedUDPPacket(metadata *C.Metadata, excludedNames, excludedPaths []string) bool {
	if metadata == nil {
		return false
	}
	if metadata.Process == "" && metadata.ProcessPath == "" {
		loadExcludedProcessCache(metadata)
	}
	if matchesExcludedProcess(metadata, excludedNames, excludedPaths) {
		storeExcludedProcessCache(metadata)
		return true
	}
	if metadata.SrcPort == 0 || !metadata.SrcIP.IsValid() {
		return false
	}
	_, processPath, err := process.FindProcessName(process.UDP, metadata.SrcIP, int(metadata.SrcPort))
	if err != nil || processPath == "" {
		return false
	}
	metadata.ProcessPath = processPath
	metadata.Process = filepath.Base(processPath)
	if matchesExcludedProcess(metadata, excludedNames, excludedPaths) {
		storeExcludedProcessCache(metadata)
		return true
	}
	return false
}

func isExcludedProcess(metadata *C.Metadata, helper *C.RuleMatchHelper) bool {
	excludedNames, excludedPaths, ok := snapshotExcludedProcesses()
	if !ok {
		return false
	}

	if metadata.Process == "" && metadata.ProcessPath == "" {
		loadExcludedProcessCache(metadata)
	}
	if matchesExcludedProcess(metadata, excludedNames, excludedPaths) {
		storeExcludedProcessCache(metadata)
		return true
	}

	if metadata.Process == "" && metadata.ProcessPath == "" && helper != nil && helper.FindProcess != nil {
		helper.FindProcess()
		helper.FindProcess = nil
	}

	if matchesExcludedProcess(metadata, excludedNames, excludedPaths) {
		storeExcludedProcessCache(metadata)
		return true
	}

	return false
}
func isHandle(t C.Type) bool {
	status := status.Load()
	return status == Running || (status == Inner && t == C.INNER)
}

func fixMetadata(metadata *C.Metadata) {
	// first unmap dstIP
	metadata.DstIP = metadata.DstIP.Unmap()
	// handle IP string on host
	if ip, err := netip.ParseAddr(metadata.Host); err == nil {
		metadata.DstIP = ip.Unmap()
		metadata.Host = ""
	}
}

func needLookupIP(metadata *C.Metadata) bool {
	return resolver.MappingEnabled() && metadata.Host == "" && metadata.DstIP.IsValid()
}

func applyMappedHost(metadata *C.Metadata, host string, originalDstIP netip.Addr) {
	metadata.Host = host
	metadata.DNSMode = C.DNSMapping
	if resolver.IsFakeIP(originalDstIP) {
		// only clear dstIP if it is confirmed to be a fake IP
		metadata.DstIP = netip.Addr{}
		metadata.DNSMode = C.DNSFakeIP
	} else if node, ok := resolver.DefaultHosts.Search(host, false); ok {
		// redir-host should lookup the hosts
		metadata.DstIP, _ = node.RandIP()
	} else if node != nil && node.IsDomain {
		metadata.Host = node.Domain
	}
}

func tryRecoverFakeIPMapping(metadata *C.Metadata) bool {
	if metadata == nil || !metadata.DstIP.IsValid() || !resolver.IsFakeIP(metadata.DstIP) {
		return false
	}

	originalDstIP := metadata.DstIP

	retryDelays := []time.Duration{80 * time.Millisecond, 200 * time.Millisecond, 400 * time.Millisecond}
	for _, delay := range retryDelays {
		time.Sleep(delay)
		host, exist := resolver.FindHostByIP(originalDstIP)
		if !exist {
			continue
		}
		resolver.InsertHostByIP(originalDstIP, host)
		applyMappedHost(metadata, host, originalDstIP)
		return true
	}

	return false
}

func preHandleMetadata(metadata *C.Metadata) error {
	// preprocess enhanced-mode metadata
	if needLookupIP(metadata) {
		originalDstIP := metadata.DstIP
		host, exist := resolver.FindHostByIP(originalDstIP)
		if exist {
			applyMappedHost(metadata, host, originalDstIP)
		} else if resolver.IsFakeIP(originalDstIP) {
			if tryRecoverFakeIPMapping(metadata) {
				return nil
			}
			return fmt.Errorf("fake DNS record %s missing", originalDstIP)
		}
	} else if node, ok := resolver.DefaultHosts.Search(metadata.Host, true); ok {
		// try use domain mapping
		metadata.Host = node.Domain
	}

	return nil
}

func newRuleMatchHelper(metadata *C.Metadata) C.RuleMatchHelper {
	var (
		resolved             bool
		attemptProcessLookup = metadata.Type != C.INNER
	)

	if node, ok := resolver.DefaultHosts.Search(metadata.Host, false); ok {
		metadata.DstIP, _ = node.RandIP()
		resolved = true
	}

	helper := C.RuleMatchHelper{
		ResolveIP: func() {
			if !resolved && metadata.Host != "" && !metadata.Resolved() {
				ctx, cancel := context.WithTimeout(context.Background(), resolver.DefaultDNSTimeout)
				defer cancel()
				ip, err := resolver.ResolveIP(ctx, metadata.Host)
				if err != nil {
					log.Debugln("[DNS] resolve %s error: %s", metadata.Host, err.Error())
				} else {
					log.Debugln("[DNS] %s --> %s", metadata.Host, ip.String())
					metadata.DstIP = ip
				}
				resolved = true
			}
		},
		FindProcess: func() {
			if attemptProcessLookup {
				attemptProcessLookup = false
				if !features.CMFA {
					// normal check for process
					uid, path, err := process.FindProcessName(metadata.NetWork.String(), metadata.SrcIP, int(metadata.SrcPort))
					if err != nil {
						log.Debugln("[Process] find process error for %s: %v", metadata.String(), err)
					} else {
						metadata.Process = filepath.Base(path)
						metadata.ProcessPath = path
						metadata.Uid = uid

						if pkg, err := process.FindPackageName(metadata); err == nil { // for android (not CMFA) package names
							metadata.Process = pkg
						}
					}
				} else {
					// check package names
					pkg, err := process.FindPackageName(metadata)
					if err != nil {
						log.Debugln("[Process] find process error for %s: %v", metadata.String(), err)
					} else {
						metadata.Process = pkg
					}
				}
			}
		},
		CheckPassRule: func(adapterName string) bool {
			adapter, ok := proxies[adapterName]
			if !ok {
				return false
			}
			for a := adapter; a != nil; a = a.Unwrap(metadata, false) {
				if a.Type() == C.PassRule {
					return true
				}
			}
			return false
		},
	}

	switch FindProcessMode() {
	case process.FindProcessAlways:
		helper.FindProcess()
		helper.FindProcess = nil
	case process.FindProcessOff:
		helper.FindProcess = nil
	}

	return helper
}

func excludedUDPKey(packet C.PacketAdapter, metadata *C.Metadata) string {
	return packet.Key() + "|" + metadata.RemoteAddress()
}

func isConfiguredExcludedFlow(metadata *C.Metadata) bool {
	if metadata == nil {
		return false
	}
	excludedNames, excludedPaths, ok := snapshotExcludedProcesses()
	if !ok {
		return false
	}
	return matchesExcludedProcess(metadata, excludedNames, excludedPaths)
}

func traceRuleLabel(rule C.Rule) string {
	if rule == nil {
		return "none"
	}
	if payload := rule.Payload(); payload != "" {
		return fmt.Sprintf("%s(%s)", rule.RuleType().String(), payload)
	}
	return rule.RuleType().String()
}

type excludedDirectConn struct {
	N.ExtendedConn
	chain C.Chain
	addr  string
}

func (c *excludedDirectConn) Chains() C.Chain                       { return c.chain }
func (c *excludedDirectConn) ProviderChains() C.Chain               { return nil }
func (c *excludedDirectConn) AppendToChains(adapter C.ProxyAdapter) {}
func (c *excludedDirectConn) RemoteDestination() string             { return c.addr }
func (c *excludedDirectConn) CloseWrite() error {
	if cw, ok := c.ExtendedConn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return c.ExtendedConn.Close()
}
func (c *excludedDirectConn) CloseRead() error {
	if cr, ok := c.ExtendedConn.(interface{ CloseRead() error }); ok {
		return cr.CloseRead()
	}
	return c.ExtendedConn.Close()
}

type excludedDirectPacketConn struct {
	N.EnhancePacketConn
	chain C.Chain
	addr  string
}

func (c *excludedDirectPacketConn) Chains() C.Chain                       { return c.chain }
func (c *excludedDirectPacketConn) ProviderChains() C.Chain               { return nil }
func (c *excludedDirectPacketConn) AppendToChains(adapter C.ProxyAdapter) {}
func (c *excludedDirectPacketConn) RemoteDestination() string             { return c.addr }
func (c *excludedDirectPacketConn) ResolveUDP(ctx context.Context, metadata *C.Metadata) error {
	return resolveExcludedUDPMetadata(ctx, metadata)
}

func resolveExcludedUDPMetadata(ctx context.Context, metadata *C.Metadata) error {
	if metadata.Host != "" {
		ip, err := resolver.ResolveIPWithResolver(ctx, metadata.Host, resolver.DirectHostResolver)
		if err != nil {
			return fmt.Errorf("can't resolve ip: %w", err)
		}
		metadata.DstIP = ip
	}
	if !metadata.DstIP.IsValid() {
		return resolver.ErrIPNotFound
	}
	return nil
}

func wrapExcludedTCPConn(conn net.Conn, metadata *C.Metadata) C.Conn {
	econn := N.NewExtendedConn(conn)
	wrapped := &excludedDirectConn{ExtendedConn: econn, chain: C.Chain{"DIRECT"}, addr: metadata.RemoteAddress()}
	return excludedLoopBack.NewConn(wrapped)
}

func wrapExcludedPacketConn(pc net.PacketConn, metadata *C.Metadata) C.PacketConn {
	epc := N.NewEnhancePacketConn(pc)
	wrapped := &excludedDirectPacketConn{EnhancePacketConn: epc, chain: C.Chain{"DIRECT"}, addr: metadata.RemoteAddress()}
	return excludedLoopBack.NewPacketConn(wrapped)
}

func dialExcludedTCP(ctx context.Context, metadata *C.Metadata) (C.Conn, error) {
	dialMetadata := metadata.Clone()
	if err := excludedLoopBack.CheckConn(dialMetadata); err != nil {
		return nil, err
	}
	conn, err := dialer.DialContext(ctx, "tcp", dialMetadata.RemoteAddress(), dialer.WithResolver(resolver.DirectHostResolver))
	if err != nil {
		return nil, err
	}
	return wrapExcludedTCPConn(conn, dialMetadata), nil
}

func listenExcludedUDP(ctx context.Context, metadata *C.Metadata) (C.PacketConn, *C.Metadata, error) {
	dialMetadata := metadata.Clone()
	if err := excludedLoopBack.CheckPacketConn(dialMetadata); err != nil {
		return nil, nil, err
	}
	if err := resolveExcludedUDPMetadata(ctx, dialMetadata); err != nil {
		return nil, nil, err
	}
	pc, err := dialer.ListenPacket(ctx, "udp", "", dialMetadata.AddrPort(), dialer.WithResolver(resolver.DirectHostResolver))
	if err != nil {
		return nil, nil, err
	}
	return wrapExcludedPacketConn(pc, dialMetadata), dialMetadata, nil
}

func logExcludedDirectErr(metadata *C.Metadata, err error) {
	log.Debugln("[ExcludeProcess] direct %s error: %s --> %s, process=%s, path=%s, host=%s, dst_ip=%s, err=%s", strings.ToUpper(metadata.NetWork.String()), metadata.SourceDetail(), metadata.RemoteAddress(), metadata.Process, metadata.ProcessPath, metadata.Host, metadata.DstIP, err.Error())
}

func resolveMetadata(metadata *C.Metadata) (proxy C.Proxy, rule C.Rule, err error) {
	if metadata.SpecialProxy != "" {
		var exist bool
		proxy, exist = proxies[metadata.SpecialProxy]
		if !exist {
			err = fmt.Errorf("proxy %s not found", metadata.SpecialProxy)
		}
		return
	}

	helper := newRuleMatchHelper(metadata)

	switch mode {
	case Direct:
		proxy = proxies["DIRECT"]
	case Global:
		proxy = proxies["GLOBAL"]
	// Rule
	default:
		proxy, rule, err = match(metadata, helper)
	}
	return
}

// processUDP starts a loop to handle udp packet
func processUDP(queue chan C.PacketAdapter) {
	for conn := range queue {
		handleUDPConn(conn)
	}
}

func handleUDPConn(packet C.PacketAdapter) {
	if !isHandle(packet.Metadata().Type) {
		packet.Drop()
		return
	}

	metadata := packet.Metadata()
	if !metadata.Valid() {
		packet.Drop()
		log.Warnln("[Metadata] not valid: %#v", metadata)
		return
	}
	fixMetadata(metadata) // fix some metadata not set via metadata.SetRemoteAddr or metadata.SetRemoteAddress

	if err := preHandleMetadata(metadata.Clone()); err != nil { // precheck without modify metadata
		packet.Drop()
		log.Warnln("[UDP] metadata pre-handle failed: %s (%s --> %s, process=%s, host=%s, dst_ip=%s)", err, metadata.SourceDetail(), metadata.RemoteAddress(), metadata.Process, metadata.Host, metadata.DstIP)
		return
	}

	helper := newRuleMatchHelper(metadata)
	excluded := isExcludedProcess(metadata, &helper)
	key := packet.Key()
	if excluded {
		key = excludedUDPKey(packet, metadata)
	}
	sender, loaded := natTable.GetOrCreate(key, func() C.PacketSender {
		sender := newPacketSender()
		if !excluded && sniffingEnable && snifferDispatcher.Enable() {
			return snifferDispatcher.UDPSniff(packet, sender)
		}
		return sender
	})
	if !loaded {
		dial := func() (C.PacketConn, C.WriteBackProxy, error) {
			originMetadata := metadata  // save origin metadata
			metadata = metadata.Clone() // don't modify PacketAdapter's metadata

			if !excluded {
				if err := sender.DoSniff(metadata); err != nil {
					log.Warnln("[UDP] DoSniff error: %s", err.Error())
					return nil, nil, err
				}
			}

			_ = preHandleMetadata(metadata) // error was pre-checked
			ctx, cancel := context.WithTimeout(context.Background(), C.DefaultUDPTimeout)
			defer cancel()

			if excluded {
				pc, dialMetadata, err := listenExcludedUDP(ctx, metadata)
				if err != nil {
					logExcludedDirectErr(metadata, err)
					return nil, nil, err
				}
				sender.AddMapping(originMetadata, dialMetadata)
				oAddrPort := dialMetadata.AddrPort()
				writeBackProxy := nat.NewWriteBackProxy(packet)

				go handleUDPToLocal(writeBackProxy, pc, sender, key, oAddrPort)
				return pc, writeBackProxy, nil
			}

			proxy, rule, err := resolveMetadata(metadata)
			if err != nil {
				log.Warnln("[UDP] Parse metadata failed: %s", err.Error())
				return nil, nil, err
			}

			dialMetadata := metadata.Pure()
			rawPc, err := retry(ctx, func(ctx context.Context) (C.PacketConn, error) {
				return proxy.ListenPacketContext(ctx, dialMetadata)
			}, func(err error) {
				logMetadataErr(metadata, rule, proxy, err)
			})
			if err != nil {
				return nil, nil, err
			}
			logMetadata(metadata, rule, rawPc)

			pc := statistic.NewUDPTracker(rawPc, statistic.DefaultManager, metadata, rule, 0, 0, true)

			sender.AddMapping(originMetadata, dialMetadata)
			oAddrPort := dialMetadata.AddrPort()
			writeBackProxy := nat.NewWriteBackProxy(packet)

			go handleUDPToLocal(writeBackProxy, pc, sender, key, oAddrPort)
			return pc, writeBackProxy, nil
		}

		go func() {
			pc, proxy, err := dial()
			if err != nil {
				sender.Close()
				natTable.Delete(key)
				return
			}
			sender.Process(pc, proxy)
		}()
	}
	sender.Send(packet) // nonblocking
}

func handleTCPConn(connCtx C.ConnContext) {
	if !isHandle(connCtx.Metadata().Type) {
		_ = connCtx.Conn().Close()
		return
	}

	defer func(conn net.Conn) {
		_ = conn.Close()
	}(connCtx.Conn())

	metadata := connCtx.Metadata()
	if !metadata.Valid() {
		log.Warnln("[Metadata] not valid: %#v", metadata)
		return
	}
	fixMetadata(metadata) // fix some metadata not set via metadata.SetRemoteAddr or metadata.SetRemoteAddress

	preHandleFailed := false
	if err := preHandleMetadata(metadata); err != nil {
		log.Debugln("[Metadata PreHandle] error: %s", err)
		preHandleFailed = true
	}

	conn := connCtx.Conn()
	conn.ResetPeeked() // reset before sniffer
	if sniffingEnable && snifferDispatcher.Enable() {
		// Try to sniff a domain when `preHandleMetadata` failed, this is usually
		// caused by a "Fake DNS record missing" error when enhanced-mode is fake-ip.
		if snifferDispatcher.TCPSniff(conn, metadata) {
			// we now have a domain name
			preHandleFailed = false
		}
	}

	// If both trials have failed, we can do nothing but give up
	if preHandleFailed {
		log.Warnln("[TCP] metadata pre-handle failed and sniff fallback missed: %s --> %s, process=%s, host=%s, dst_ip=%s", metadata.SourceDetail(), metadata.RemoteAddress(), metadata.Process, metadata.Host, metadata.DstIP)
		return
	}

	helper := newRuleMatchHelper(metadata)
	if isExcludedProcess(metadata, &helper) {
		ctx, cancel := context.WithTimeout(context.Background(), C.DefaultTCPTimeout)
		defer cancel()
		remoteConn, err := dialExcludedTCP(ctx, metadata)
		if err != nil {
			logExcludedDirectErr(metadata, err)
			return
		}
		defer func(remoteConn C.Conn) {
			_ = remoteConn.Close()
		}(remoteConn)
		relayResult := handleSocketTrace(conn, remoteConn, newTCPRelayWatchdog("excluded-relay", metadata, nil, nil, remoteConn))
		if shouldLogTCPRelayResult(relayResult) {
			logTraceTCPRelay("excluded-relay-done", metadata, nil, nil, remoteConn, relayResult)
		}
		return
	}

	peekMutex := sync.Mutex{}
	if !conn.Peeked() {
		peekMutex.Lock()
		go func() {
			defer peekMutex.Unlock()
			_ = conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
			_, _ = conn.Peek(1)
			_ = conn.SetReadDeadline(time.Time{})
		}()
	}

	proxy, rule, err := resolveMetadata(metadata)
	if err != nil {
		log.Warnln("[Metadata] parse failed: %s", err.Error())
		return
	}
	dialMetadata := metadata
	if len(metadata.Host) > 0 {
		if node, ok := resolver.DefaultHosts.Search(metadata.Host, false); ok {
			if dstIp, _ := node.RandIP(); !resolver.IsFakeIP(dstIp) {
				dialMetadata.DstIP = dstIp
				dialMetadata.DNSMode = C.DNSHosts
				dialMetadata = dialMetadata.Pure()
			}
		}
	}

	var peekBytes []byte
	var peekLen int

	ctx, cancel := context.WithTimeout(context.Background(), C.DefaultTCPTimeout)
	defer cancel()
	remoteConn, err := retry(ctx, func(ctx context.Context) (remoteConn C.Conn, err error) {
		remoteConn, err = proxy.DialContext(ctx, dialMetadata)
		if err != nil {
			return
		}

		if N.NeedHandshake(remoteConn) {
			defer func() {
				if err != nil {
					_ = remoteConn.Close()
					for _, chain := range remoteConn.Chains() {
						if chain == "REJECT" {
							err = nil
							return
						}
					}
					remoteConn = nil
				}
			}()
			peekMutex.Lock()
			defer peekMutex.Unlock()
			peekBytes, _ = conn.Peek(conn.Buffered())
			_, err = remoteConn.Write(peekBytes)
			if err != nil {
				return
			}
			if peekLen = len(peekBytes); peekLen > 0 {
				_, _ = conn.Discard(peekLen)
			}
		}
		return
	}, func(err error) {
		logMetadataErr(metadata, rule, proxy, err)
	})
	if err != nil {
		return
	}
	logMetadata(metadata, rule, remoteConn)

	remoteConn = statistic.NewTCPTracker(remoteConn, statistic.DefaultManager, metadata, rule, int64(peekLen), 0, true)
	defer func(remoteConn C.Conn) {
		_ = remoteConn.Close()
	}(remoteConn)

	_ = conn.SetReadDeadline(time.Now()) // stop unfinished peek
	peekMutex.Lock()
	defer peekMutex.Unlock()
	_ = conn.SetReadDeadline(time.Time{}) // reset
	relayResult := handleSocketTrace(conn, remoteConn, newTCPRelayWatchdog("relay", metadata, rule, proxy, remoteConn))
	if shouldLogTCPRelayResult(relayResult) {
		logTraceTCPRelay("relay-done", metadata, rule, proxy, remoteConn, relayResult)
	}
}

func newTCPRelayWatchdog(stage string, metadata *C.Metadata, rule C.Rule, proxy C.ProxyAdapter, remoteConn C.Conn) func(relayTraceSnapshot) {
	var warned bool
	return func(snapshot relayTraceSnapshot) {
		totalBytes := snapshot.uploadBytes + snapshot.downloadBytes
		if snapshot.age < tcpRelayStallMinAge || snapshot.age > tcpRelayStallMaxAge {
			return
		}

		warnAfter := tcpRelayStallWarnAfter
		if !relayTraceHasMeaningfulTraffic(snapshot, totalBytes) {
			warnAfter = tcpRelayLowTrafficStallWarnAfter
		}
		if snapshot.idleFor < warnAfter {
			warned = false
			return
		}
		if !warned {
			logTraceTCPRelayStall(stage+"-stall-warn", metadata, rule, proxy, remoteConn, snapshot)
			warned = true
		}
	}
}

func relayTraceHasMeaningfulTraffic(snapshot relayTraceSnapshot, totalBytes int64) bool {
	if totalBytes >= tcpRelayStallMinBytes {
		return true
	}
	return snapshot.uploadBytes >= tcpRelayStallBidirectionalBytes &&
		snapshot.downloadBytes >= tcpRelayStallBidirectionalBytes
}

func shouldLogTCPRelayResult(result relayTraceResult) bool {
	return relayTraceResultAbnormal(result)
}

func relayTraceResultAbnormal(result relayTraceResult) bool {
	return relayTraceHardError(result.upload.err) ||
		relayTraceHardError(result.upload.closeErr) ||
		relayTraceHardError(result.download.err) ||
		relayTraceHardError(result.download.closeErr)
}

func relayTraceHardError(err error) bool {
	if err == nil {
		return false
	}
	message := strings.ToLower(err.Error())
	if strings.Contains(message, "use of closed network connection") || strings.Contains(message, "closed pipe") || message == "eof" {
		return false
	}
	return strings.Contains(message, "wsarecv") ||
		strings.Contains(message, "i/o timeout") ||
		strings.Contains(message, "connection reset") ||
		strings.Contains(message, "forcibly closed") ||
		strings.Contains(message, "failed")
}

func logTraceTCPRelayStall(stage string, metadata *C.Metadata, rule C.Rule, proxy C.ProxyAdapter, remoteConn C.Connection, snapshot relayTraceSnapshot) {
	ruleText := ""
	if rule != nil {
		ruleText = rule.RuleType().String()
		if payload := rule.Payload(); payload != "" {
			ruleText += "/" + payload
		}
	}
	proxyName := ""
	if proxy != nil {
		proxyName = proxy.Name()
	}
	chains := ""
	if remoteConn != nil {
		chains = remoteConn.Chains().String()
	}
	totalBytes := snapshot.uploadBytes + snapshot.downloadBytes
	lastProgressSinceStart := snapshot.lastProgressAt.Sub(snapshot.startedAt)
	lastUploadSinceStart := snapshot.lastUploadAt.Sub(snapshot.startedAt)
	lastDownloadSinceStart := snapshot.lastDownloadAt.Sub(snapshot.startedAt)
	trafficClass := "low"
	if relayTraceHasMeaningfulTraffic(snapshot, totalBytes) {
		trafficClass = "meaningful"
	}
	log.Warnln("[TraceTCP] stage=%s trace_id=%d age=%s idle_for=%s upload_idle=%s download_idle=%s traffic_class=%s total_bytes=%d upload_bytes=%d download_bytes=%d last_progress=%s last_progress_at=%s last_progress_since_start=%s last_upload_at=%s last_upload_since_start=%s last_download_at=%s last_download_since_start=%s inbound_local=%s inbound_remote=%s outbound_local=%s outbound_remote=%s network=%s %s --> %s process=%s host=%s dst_ip=%s dns_mode=%s rule=%s proxy=%s chains=%s", stage, snapshot.traceID, snapshot.age.Round(time.Millisecond), snapshot.idleFor.Round(time.Millisecond), snapshot.uploadIdleFor.Round(time.Millisecond), snapshot.downloadIdleFor.Round(time.Millisecond), trafficClass, totalBytes, snapshot.uploadBytes, snapshot.downloadBytes, snapshot.lastProgressDirection, traceTimeString(snapshot.lastProgressAt), lastProgressSinceStart.Round(time.Millisecond), traceTimeString(snapshot.lastUploadAt), lastUploadSinceStart.Round(time.Millisecond), traceTimeString(snapshot.lastDownloadAt), lastDownloadSinceStart.Round(time.Millisecond), snapshot.inboundLocal, snapshot.inboundRemote, snapshot.outboundLocal, snapshot.outboundRemote, strings.ToUpper(metadata.NetWork.String()), metadata.SourceDetail(), metadata.RemoteAddress(), metadata.Process, metadata.Host, metadata.DstIP, metadata.DNSMode.String(), ruleText, proxyName, chains)
}

func logTraceTCPRelay(stage string, metadata *C.Metadata, rule C.Rule, proxy C.ProxyAdapter, remoteConn C.Connection, result relayTraceResult) {
	ruleText := ""
	if rule != nil {
		ruleText = rule.RuleType().String()
		if payload := rule.Payload(); payload != "" {
			ruleText += "/" + payload
		}
	}
	proxyName := ""
	if proxy != nil {
		proxyName = proxy.Name()
	}
	chains := ""
	connLocal, connRemote := traceConnEndpoints(remoteConn)
	if remoteConn != nil {
		chains = remoteConn.Chains().String()
	}
	log.Warnln("[TraceTCP] stage=%s trace_id=%d duration=%s idle_for=%s upload_idle=%s download_idle=%s first=%s forced_close=%t conn_local=%s conn_remote=%s inbound_local=%s inbound_remote=%s outbound_local=%s outbound_remote=%s upload_bytes=%d upload_read_bytes=%d upload_write_bytes=%d upload_err_source=%s upload_err=%v upload_read_err=%v upload_write_err=%v upload_close_action=%s upload_close_err=%v upload_duration=%s download_bytes=%d download_read_bytes=%d download_write_bytes=%d download_err_source=%s download_err=%v download_read_err=%v download_write_err=%v download_close_action=%s download_close_err=%v download_duration=%s network=%s %s --> %s process=%s host=%s dst_ip=%s dns_mode=%s rule=%s proxy=%s chains=%s", stage, result.finalSnapshot.traceID, result.duration.Round(time.Millisecond), result.finalSnapshot.idleFor.Round(time.Millisecond), result.finalSnapshot.uploadIdleFor.Round(time.Millisecond), result.finalSnapshot.downloadIdleFor.Round(time.Millisecond), result.firstDirection, result.forceClosedAfterErr, connLocal, connRemote, result.finalSnapshot.inboundLocal, result.finalSnapshot.inboundRemote, result.finalSnapshot.outboundLocal, result.finalSnapshot.outboundRemote, result.upload.bytes, result.upload.readBytes, result.upload.writeBytes, result.upload.errSource, result.upload.err, result.upload.readErr, result.upload.writeErr, result.upload.closeAction, result.upload.closeErr, result.upload.duration.Round(time.Millisecond), result.download.bytes, result.download.readBytes, result.download.writeBytes, result.download.errSource, result.download.err, result.download.readErr, result.download.writeErr, result.download.closeAction, result.download.closeErr, result.download.duration.Round(time.Millisecond), strings.ToUpper(metadata.NetWork.String()), metadata.SourceDetail(), metadata.RemoteAddress(), metadata.Process, metadata.Host, metadata.DstIP, metadata.DNSMode.String(), ruleText, proxyName, chains)
}

func traceTimeString(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.Format(time.RFC3339Nano)
}

func traceConnEndpoints(conn C.Connection) (local string, remote string) {
	if conn == nil {
		return "", ""
	}
	if netConn, ok := conn.(interface {
		LocalAddr() net.Addr
		RemoteAddr() net.Addr
	}); ok {
		local = traceNetAddrString(netConn.LocalAddr())
		remote = traceNetAddrString(netConn.RemoteAddr())
	}
	return
}

func traceNetAddrString(addr net.Addr) string {
	if addr == nil {
		return ""
	}
	return addr.String()
}

func logMetadataErr(metadata *C.Metadata, rule C.Rule, proxy C.ProxyAdapter, err error) {
	if rule == nil {
		log.Warnln("[%s] dial %s %s --> %s error: %s", strings.ToUpper(metadata.NetWork.String()), proxy.Name(), metadata.SourceDetail(), metadata.RemoteAddress(), err.Error())
	} else {
		log.Warnln("[%s] dial %s (match %s/%s) %s --> %s error: %s", strings.ToUpper(metadata.NetWork.String()), proxy.Name(), rule.RuleType().String(), rule.Payload(), metadata.SourceDetail(), metadata.RemoteAddress(), err.Error())
	}
}

func logMetadata(metadata *C.Metadata, rule C.Rule, remoteConn C.Connection) {
	switch {
	case metadata.SpecialProxy != "":
		log.Infoln("[%s] %s --> %s using %s", strings.ToUpper(metadata.NetWork.String()), metadata.SourceDetail(), metadata.RemoteAddress(), remoteConn.Chains().String())
	case rule != nil:
		if rule.Payload() != "" {
			log.Infoln("[%s] %s --> %s match %s using %s", strings.ToUpper(metadata.NetWork.String()), metadata.SourceDetail(), metadata.RemoteAddress(), fmt.Sprintf("%s(%s)", rule.RuleType().String(), rule.Payload()), remoteConn.Chains().String())
		} else {
			log.Infoln("[%s] %s --> %s match %s using %s", strings.ToUpper(metadata.NetWork.String()), metadata.SourceDetail(), metadata.RemoteAddress(), rule.RuleType().String(), remoteConn.Chains().String())
		}
	case mode == Global:
		log.Infoln("[%s] %s --> %s using GLOBAL", strings.ToUpper(metadata.NetWork.String()), metadata.SourceDetail(), metadata.RemoteAddress())
	case mode == Direct:
		log.Infoln("[%s] %s --> %s using DIRECT", strings.ToUpper(metadata.NetWork.String()), metadata.SourceDetail(), metadata.RemoteAddress())
	default:
		log.Infoln("[%s] %s --> %s doesn't match any rule using %s", strings.ToUpper(metadata.NetWork.String()), metadata.SourceDetail(), metadata.RemoteAddress(), remoteConn.Chains().String())
	}
}

func match(metadata *C.Metadata, helper C.RuleMatchHelper) (C.Proxy, C.Rule, error) {
	configMux.RLock()
	defer configMux.RUnlock()

	var rematchChain []string
	for {
		var rematchProxy C.Proxy
		var rematchRule C.Rule
	GetRules:
		for _, rule := range getRules(metadata) {
			if matched, ada := rule.Match(metadata, helper); matched {
				adapter, ok := proxies[ada]
				if !ok {
					continue
				}

				// parse multi-layer nesting
				for adapter := adapter; adapter != nil; adapter = adapter.Unwrap(metadata, false) {
					if adapter.Type() == C.Pass {
						log.Debugln("%s match Pass rule", adapter.Name())
						continue GetRules
					}
					if adapter.Type() == C.Rematch {
						log.Debugln("%s match Rematch rule", adapter.Name())
						rematchProxy = adapter
						rematchRule = rule
						break GetRules
					}
				}

				if metadata.NetWork == C.UDP && !adapter.SupportUDP() {
					log.Debugln("%s UDP is not supported", adapter.Name())
					continue
				}

				return adapter, rule, nil
			}
		}
		if rematchProxy != nil {
			if slices.Contains(rematchChain, rematchProxy.Name()) {
				log.Warnln("[Rule] rematch cycle detected on %s", rematchProxy.Name())
				return rematchProxy, rematchRule, nil
			}
			rematchChain = append(rematchChain, rematchProxy.Name())
			conn, err := rematchProxy.DialContext(context.Background(), metadata) // not a real connection, just for metadata update
			if conn != nil {
				_ = conn.Close()
			}
			if err != nil {
				log.Warnln("[Rule] rematch proxy %s failed to update metadata: %s", rematchProxy.Name(), err)
				return rematchProxy, rematchRule, nil
			}
			log.Debugln("[Rule] rematch proxy %s update metadata to rematch-name=%q sub-rule=%q", rematchProxy.Name(), metadata.InName, metadata.SpecialRules)
			continue
		}
		return proxies["DIRECT"], nil, nil
	}
}

func getRules(metadata *C.Metadata) []C.Rule {
	if sr, ok := subRules[metadata.SpecialRules]; ok {
		log.Debugln("[Rule] use %s rules", metadata.SpecialRules)
		return sr
	} else {
		log.Debugln("[Rule] use default rules")
		return rules
	}
}

func shouldStopRetry(err error) bool {
	if errors.Is(err, resolver.ErrIPNotFound) {
		return true
	}
	if errors.Is(err, resolver.ErrIPVersion) {
		return true
	}
	if errors.Is(err, resolver.ErrIPv6Disabled) {
		return true
	}
	if errors.Is(err, loopback.ErrReject) {
		return true
	}
	return false
}

func retry[T any](ctx context.Context, ft func(context.Context) (T, error), fe func(err error)) (t T, err error) {
	s := slowdown.New()
	for i := 0; i < 10; i++ {
		t, err = ft(ctx)
		if err != nil {
			if fe != nil {
				fe(err)
			}
			if shouldStopRetry(err) {
				return
			}
			if s.Wait(ctx) == nil {
				continue
			} else {
				return
			}
		} else {
			break
		}
	}
	return
}
