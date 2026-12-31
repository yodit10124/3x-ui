package xray

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/mhsanaei/3x-ui/v2/config"
	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/mhsanaei/3x-ui/v2/util/common"
	"github.com/mhsanaei/3x-ui/v2/util/random"
)

// GetBinaryName returns the Xray binary filename for the current OS and architecture.
func GetBinaryName() string {
	return fmt.Sprintf("xray-%s-%s", runtime.GOOS, runtime.GOARCH)
}

// GetBinaryPath returns the full path to the Xray binary executable.
func GetBinaryPath() string {
	return config.GetBinFolderPath() + "/" + GetBinaryName()
}

// GetConfigPath returns the path to the Xray configuration file in the binary folder.
func GetConfigPath() string {
	return config.GetBinFolderPath() + "/config.json"
}

// GetGeositePath returns the path to the geosite data file used by Xray.
func GetGeositePath() string {
	return config.GetBinFolderPath() + "/geosite.dat"
}

// GetGeoipPath returns the path to the geoip data file used by Xray.
func GetGeoipPath() string {
	return config.GetBinFolderPath() + "/geoip.dat"
}

// GetIPLimitLogPath returns the path to the IP limit log file.
func GetIPLimitLogPath() string {
	return config.GetLogFolder() + "/3xipl.log"
}

// GetIPLimitBannedLogPath returns the path to the banned IP log file.
func GetIPLimitBannedLogPath() string {
	return config.GetLogFolder() + "/3xipl-banned.log"
}

// GetIPLimitBannedPrevLogPath returns the path to the previous banned IP log file.
func GetIPLimitBannedPrevLogPath() string {
	return config.GetLogFolder() + "/3xipl-banned.prev.log"
}

// GetAccessPersistentLogPath returns the path to the persistent access log file.
func GetAccessPersistentLogPath() string {
	return config.GetLogFolder() + "/3xipl-ap.log"
}

// GetAccessPersistentPrevLogPath returns the path to the previous persistent access log file.
func GetAccessPersistentPrevLogPath() string {
	return config.GetLogFolder() + "/3xipl-ap.prev.log"
}

// GetAccessLogPath reads the Xray config and returns the access log file path.
func GetAccessLogPath() (string, error) {
	// NOTE: the local variable is named configData, not config, because the
	// config package is used below (config.ValidateXrayLogPath).
	configData, err := os.ReadFile(GetConfigPath())
	if err != nil {
		logger.Warningf("Failed to read configuration file: %s", err)
		return "", err
	}

	jsonConfig := map[string]any{}
	err = json.Unmarshal([]byte(configData), &jsonConfig)
	if err != nil {
		logger.Warningf("Failed to parse JSON configuration: %s", err)
		return "", err
	}

	if jsonConfig["log"] != nil {
		// H1 / L1: the type assertions here must be checked (an unchecked
		// assertion panics), and the returned path must be inside the panel
		// log folder.
		jsonLog, ok := jsonConfig["log"].(map[string]any)
		if !ok {
			return "", errors.New("invalid xray log config type")
		}
		if jsonLog["access"] != nil {
			accessLogPath, ok := jsonLog["access"].(string)
			if !ok {
				return "", errors.New("invalid xray log.access type")
			}
			if err := config.ValidateXrayLogPath(accessLogPath); err != nil {
				return "", err
			}
			return accessLogPath, nil
		}
	}
	return "", err
}

// stopProcess calls Stop on the given Process instance.
func stopProcess(p *Process) {
	p.Stop()
}

// Process wraps an Xray process instance and provides management methods.
type Process struct {
	*process
}

// NewProcess creates a new Xray process and sets up cleanup on garbage collection.
func NewProcess(xrayConfig *Config) *Process {
	p := &Process{newProcess(xrayConfig)}
	runtime.SetFinalizer(p, stopProcess)
	return p
}

// NewTestProcess creates a new Xray process that uses a specific config file path.
// Used for test runs (e.g. outbound test) so the main config.json is not overwritten.
// The config file at configPath is removed when the process is stopped.
func NewTestProcess(xrayConfig *Config, configPath string) *Process {
	p := &Process{newTestProcess(xrayConfig, configPath)}
	runtime.SetFinalizer(p, stopProcess)
	return p
}

type process struct {
	cmd *exec.Cmd

	// running tracks liveness atomically. IsRunning must not read the
	// exec.Cmd fields: cmd.Start() initialises them, and cmd.Wait()
	// writes ProcessState on exit, so any concurrent reader of
	// cmd.Process / cmd.ProcessState races with them. Only Start
	// (synchronous) and the Wait goroutine touch cmd internals now.
	running atomic.Bool

	version string
	apiPort int

	onlineClients []string

	config     *Config
	configPath string // if set, use this path instead of GetConfigPath() and remove on Stop
	logWriter  *LogWriter
	exitErr    error
	// errMu guards exitErr: the Wait goroutine writes it when the
	// process exits while GetErr/GetResult (and the readiness
	// check) read it from other goroutines.
	errMu sync.RWMutex
	// startMu serializes Start so two concurrent callers cannot both
	// pass the IsRunning check and launch competing processes.
	startMu   sync.Mutex
	startTime time.Time
}

// newProcess creates a new internal process struct for Xray.
func newProcess(config *Config) *process {
	return &process{
		version:   "Unknown",
		config:    config,
		logWriter: NewLogWriter(),
		startTime: time.Now(),
	}
}

// newTestProcess creates a process that writes and runs with a specific config path.
func newTestProcess(config *Config, configPath string) *process {
	p := newProcess(config)
	p.configPath = configPath
	return p
}

// IsRunning returns true if the Xray process is currently running.
// Liveness is tracked with an atomic flag, not the exec.Cmd fields
// (see the running field): reading cmd.ProcessState here used to race
// with cmd.Start()/cmd.Wait() running in another goroutine.
func (p *process) IsRunning() bool {
	return p.running.Load()
}

// setExitErr records the last process error.
func (p *process) setExitErr(err error) {
	p.errMu.Lock()
	defer p.errMu.Unlock()
	p.exitErr = err
}

// GetErr returns the last error encountered by the Xray process.
func (p *process) GetErr() error {
	p.errMu.RLock()
	defer p.errMu.RUnlock()
	return p.exitErr
}

// GetResult returns the last log line or error from the Xray process.
func (p *process) GetResult() string {
	if line := p.logWriter.LastLine(); line != "" {
		return line
	}
	if err := p.GetErr(); err != nil {
		return err.Error()
	}
	return ""
}

// GetVersion returns the version string of the Xray process.
func (p *process) GetVersion() string {
	return p.version
}

// GetAPIPort returns the API port used by the Xray process.
func (p *Process) GetAPIPort() int {
	return p.apiPort
}

// GetConfig returns the configuration used by the Xray process.
func (p *Process) GetConfig() *Config {
	return p.config
}

// GetOnlineClients returns the list of online clients for the Xray process.
func (p *Process) GetOnlineClients() []string {
	return p.onlineClients
}

// SetOnlineClients sets the list of online clients for the Xray process.
func (p *Process) SetOnlineClients(users []string) {
	p.onlineClients = users
}

// GetUptime returns the uptime of the Xray process in seconds.
func (p *Process) GetUptime() uint64 {
	return uint64(time.Since(p.startTime).Seconds())
}

// defaultTemplateAPIPort is the historical fixed api port shipped
// in the default template (127.0.0.1:62789). The per-start
// ephemeral port must never coincide with it — or with whatever
// port a customised template configures — or anything already
// pointing at the well-known address (a stale outbound, another
// tool, a local process that knows the old default) would reach
// this instance's unauthenticated gRPC API.
const defaultTemplateAPIPort = 62789

// maxAPIPortAllocationAttempts bounds the retry when the OS keeps
// handing back an excluded port.
const maxAPIPortAllocationAttempts = 16

// ephemeralLoopbackPort asks the OS for a free loopback TCP port by
// binding :0 and closing again. The returned port is a candidate,
// not a reservation: the small window before Xray binds it is safe
// in the failing direction — if another process grabs the port
// first, Xray fails to bind its api inbound and exits, and the
// readiness check sees a dead process instead of a foreign answer.
func ephemeralLoopbackPort() (int, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	addr, ok := ln.Addr().(*net.TCPAddr)
	if !ok {
		_ = ln.Close()
		return 0, errors.New("unexpected listener address type")
	}
	port := addr.Port
	if err := ln.Close(); err != nil {
		return 0, err
	}
	return port, nil
}

// selectAPIPort picks an ephemeral port excluding the historical
// default and the template-configured api port. The candidate
// function is injected so the policy is testable without depending
// on OS port allocation. Only excluded candidates are retried;
// operational failures return immediately. Note the ephemeral port
// is obscurity, not authentication: Commander has no credential
// option, so any local process that finds the port can call it
// (see the audit report's residual-risk note).
func selectAPIPort(configuredPort int, candidate func() (int, error)) (int, error) {
	for attempt := 0; attempt < maxAPIPortAllocationAttempts; attempt++ {
		port, err := candidate()
		if err != nil {
			return 0, err
		}
		if port <= 0 || port > 65535 {
			return 0, errors.New("invalid API port candidate")
		}
		if port == defaultTemplateAPIPort || port == configuredPort {
			continue
		}
		return port, nil
	}
	return 0, errors.New("failed to select a non-excluded Xray API port")
}

// allocateAPIPort selects this start's api port, excluding the
// template's configured port as well as the historical default.
func allocateAPIPort(configuredPort int) (int, error) {
	return selectAPIPort(configuredPort, ephemeralLoopbackPort)
}

// effectiveConfig returns the configuration bytes Xray will
// actually run with, plus the API port it will listen on (0 when
// the config has no api inbound). The api inbound gets a fresh
// ephemeral port on every start, so the readiness probe can only
// ever talk to THIS instance: probing the fixed, well-known
// template port lets any other service on the machine — another
// panel's Xray, a stray process — answer the probe and be
// mistaken for our Xray. p.config itself is left untouched, so
// the restart-skipping comparison in RestartXray still sees the
// template port, and the on-disk config.json carries the port the
// running process really uses (the IP-limit job reads it from
// there). Allocation failure fails the start closed rather than
// falling back to the known template port.
func (p *process) effectiveConfig() ([]byte, int, error) {
	cfg := *p.config
	apiPort := 0
	for i, inbound := range p.config.InboundConfigs {
		if inbound.Tag != "api" {
			continue
		}
		port, err := allocateAPIPort(inbound.Port)
		if err != nil {
			return nil, 0, common.NewErrorf("Failed to allocate a private API port: %v", err)
		}
		// Copy the slice before rewriting: the caller's config
		// must keep the template port.
		cfg.InboundConfigs = append([]InboundConfig(nil), p.config.InboundConfigs...)
		cfg.InboundConfigs[i].Port = port
		apiPort = port
		break
	}
	data, err := json.MarshalIndent(&cfg, "", "  ")
	if err != nil {
		return nil, 0, common.NewErrorf("Failed to generate XRAY configuration files: %v", err)
	}
	return data, apiPort, nil
}

// refreshVersion updates the version string by running the Xray binary with -version.
func (p *process) refreshVersion() {
	cmd := exec.Command(GetBinaryPath(), "-version")
	data, err := cmd.Output()
	if err != nil {
		p.version = "Unknown"
	} else {
		datas := bytes.Split(data, []byte(" "))
		if len(datas) <= 1 {
			p.version = "Unknown"
		} else {
			p.version = string(datas[1])
		}
	}
}

// Start launches the Xray process with the current configuration.
func (p *process) Start() (err error) {
	p.startMu.Lock()
	defer p.startMu.Unlock()
	if p.IsRunning() {
		return errors.New("xray is already running")
	}

	defer func() {
		if err != nil {
			logger.Error("Failure in running xray-core process: ", err)
			p.setExitErr(err)
		}
	}()

	if p.config == nil {
		return errors.New("xray config is nil")
	}

	// H1 / H-3 / H-7: last line of defence - validate the exact bytes that
	// are about to be written to disk and handed to Xray, reusing the same
	// check as the template save and database import paths
	// (config.ValidateXrayRuntimeConfig). Validating the marshalled merged
	// config, instead of only unmarshalling the log section, also closes
	// the old gap where a JSON unmarshal failure silently skipped all
	// validation and the config was started unchecked.
	data, apiPort, err := p.effectiveConfig()
	if err != nil {
		return err
	}
	if err := config.ValidateXrayRuntimeConfig(string(data)); err != nil {
		return err
	}

	err = os.MkdirAll(config.GetLogFolder(), 0o770)
	if err != nil {
		logger.Warningf("Failed to create log folder: %s", err)
	}

	configPath := GetConfigPath()
	if p.configPath != "" {
		configPath = p.configPath
	}
	// The config is written to a temporary file and renamed into
	// place: a crash or disk failure mid-write must not leave a
	// truncated config.json behind for the next start to load. The
	// temporary name is unique per write so a concurrent start
	// cannot overwrite another one's config.
	tmpPath := configPath + ".tmp-" + random.Seq(8)
	// L-14: config.json carries every client credential; write it
	// owner-only (the rename below keeps the temp file's mode).
	// Panel and Xray run as the same user, so 0600 costs nothing.
	if err := os.WriteFile(tmpPath, data, 0o600); err != nil {
		return common.NewErrorf("Failed to write configuration file: %v", err)
	}
	if err := os.Rename(tmpPath, configPath); err != nil {
		_ = os.Remove(tmpPath)
		return common.NewErrorf("Failed to write configuration file: %v", err)
	}

	cmd := exec.Command(GetBinaryPath(), "-c", configPath)
	p.cmd = cmd

	cmd.Stdout = p.logWriter
	cmd.Stderr = p.logWriter

	// Start the process synchronously: exec.Cmd is not safe for
	// concurrent use, and the old code ran cmd.Run() in a goroutine,
	// so cmd.Start() (which initialises cmd.Process) raced with
	// IsRunning/Stop reading the cmd fields. Only Wait runs in the
	// background now; a missing binary also fails here, synchronously,
	// instead of silently never starting.
	if err := cmd.Start(); err != nil {
		return err
	}
	p.running.Store(true)
	go func() {
		err := cmd.Wait()
		p.running.Store(false)
		if err != nil {
			// On Windows, killing the process results in "exit status 1" which isn't an error for us
			if runtime.GOOS == "windows" {
				errStr := strings.ToLower(err.Error())
				if strings.Contains(errStr, "exit status 1") {
					// Suppress noisy log on graceful stop
					p.setExitErr(err)
					return
				}
			}
			logger.Error("Failure in running xray-core:", err)
			p.setExitErr(err)
		}
	}()

	p.refreshVersion()
	// The API port comes from the effective config written to
	// disk above, not from the template port in p.config.
	p.apiPort = apiPort

	return nil
}

// Stop terminates the running Xray process and waits for it to
// exit, so a caller that starts a replacement right after Stop
// never races the old process for its ports (a slow exit used to
// let the readiness probe connect to the OLD api and declare the
// new process ready early). The process gets a grace period to
// exit on SIGTERM, then is killed.
func (p *process) Stop() error {
	if !p.IsRunning() {
		return errors.New("xray is not running")
	}

	// Remove temporary config file used for test runs so main config is never touched
	if p.configPath != "" {
		if p.configPath != GetConfigPath() {
			// Check if file exists before removing
			if _, err := os.Stat(p.configPath); err == nil {
				_ = os.Remove(p.configPath)
			}
		}
	}

	if runtime.GOOS == "windows" {
		if err := p.cmd.Process.Kill(); err != nil {
			return err
		}
	} else {
		if err := p.cmd.Process.Signal(syscall.SIGTERM); err != nil {
			return err
		}
	}
	return p.waitExit(10 * time.Second)
}

// waitExit waits until the process has exited, killing it once the
// grace period expires.
func (p *process) waitExit(timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		if !p.IsRunning() {
			return nil
		}
		if time.Now().After(deadline) {
			_ = p.cmd.Process.Kill()
			for i := 0; i < 50; i++ {
				if !p.IsRunning() {
					return nil
				}
				time.Sleep(100 * time.Millisecond)
			}
			return errors.New("xray did not exit after kill")
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// writeCrashReport writes a crash report to the binary folder with a timestamped filename.
func writeCrashReport(m []byte) error {
	crashReportPath := config.GetBinFolderPath() + "/core_crash_" + time.Now().Format("20060102_150405") + ".log"
	return os.WriteFile(crashReportPath, m, 0644)
}
