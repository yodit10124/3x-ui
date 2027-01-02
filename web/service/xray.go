package service

import (
	"encoding/json"
	"errors"
	"fmt"
	"runtime"
	"sync"
	"time"

	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/mhsanaei/3x-ui/v2/xray"

	"go.uber.org/atomic"
)

var (
	p                 *xray.Process
	lock              sync.Mutex
	isNeedXrayRestart atomic.Bool // Indicates that restart was requested for Xray
	isManuallyStopped atomic.Bool // Indicates that Xray was stopped manually from the panel
	result            string
)

// XrayService provides business logic for Xray process management.
// It handles starting, stopping, restarting Xray, and managing its configuration.
type XrayService struct {
	inboundService InboundService
	settingService SettingService
	xrayAPI        xray.XrayAPI
}

// IsXrayRunning checks if the Xray process is currently running.
func (s *XrayService) IsXrayRunning() bool {
	return p != nil && p.IsRunning()
}

// GetOnlineClients returns the emails of clients currently online, or nil
// when Xray never started (p is nil) — callers read online
// state through this instead of touching the process pointer directly,
// so a callback can never panic on a nil process (H-2).
func (s *XrayService) GetOnlineClients() []string {
	if p == nil {
		return nil
	}
	return p.GetOnlineClients()
}

// GetXrayErr returns the error from the Xray process, if any.
func (s *XrayService) GetXrayErr() error {
	if p == nil {
		return nil
	}

	err := p.GetErr()
	if err == nil {
		return nil
	}

	if runtime.GOOS == "windows" && err.Error() == "exit status 1" {
		// exit status 1 on Windows means that Xray process was killed
		// as we kill process to stop in on Windows, this is not an error
		return nil
	}

	return err
}

// GetXrayResult returns the result string from the Xray process.
func (s *XrayService) GetXrayResult() string {
	if result != "" {
		return result
	}
	if s.IsXrayRunning() {
		return ""
	}
	if p == nil {
		return ""
	}

	result = p.GetResult()

	if runtime.GOOS == "windows" && result == "exit status 1" {
		// exit status 1 on Windows means that Xray process was killed
		// as we kill process to stop in on Windows, this is not an error
		return ""
	}

	return result
}

// GetXrayVersion returns the version of the running Xray process.
func (s *XrayService) GetXrayVersion() string {
	if p == nil {
		return "Unknown"
	}
	return p.GetVersion()
}

// RemoveIndex removes an element at the specified index from a slice.
// Returns a new slice with the element removed.
func RemoveIndex(s []any, index int) []any {
	return append(s[:index], s[index+1:]...)
}

// GetXrayConfig retrieves and builds the Xray configuration from settings and inbounds.
func (s *XrayService) GetXrayConfig() (*xray.Config, error) {
	templateConfig, err := s.settingService.GetXrayConfigTemplate()
	if err != nil {
		return nil, err
	}

	xrayConfig := &xray.Config{}
	err = json.Unmarshal([]byte(templateConfig), xrayConfig)
	if err != nil {
		return nil, err
	}

	_, _, _ = s.inboundService.AddTraffic(nil, nil)

	inbounds, err := s.inboundService.GetAllInbounds()
	if err != nil {
		return nil, err
	}
	for _, inbound := range inbounds {
		if !inbound.Enable {
			continue
		}
		// get settings clients
		settings := map[string]any{}
		if inbound.Settings != "" {
			if err := json.Unmarshal([]byte(inbound.Settings), &settings); err != nil {
				return nil, fmt.Errorf("invalid settings for inbound %d: %w", inbound.Id, err)
			}
		}
		clients, ok := settings["clients"].([]any)
		if ok {
			// Fast O(N) lookup map for client traffic enablement
			clientStats := inbound.ClientStats
			enableMap := make(map[string]bool, len(clientStats))
			for _, clientTraffic := range clientStats {
				enableMap[clientTraffic.Email] = clientTraffic.Enable
			}

			// filter and clean clients
			var final_clients []any
			for _, client := range clients {
				c, ok := client.(map[string]any)
				if !ok {
					continue
				}

				email, _ := c["email"].(string)

				// check users active or not via stats
				if enable, exists := enableMap[email]; exists && !enable {
					logger.Infof("Remove Inbound User %s due to expiration or traffic limit", email)
					continue
				}

				// check manual disabled flag
				if manualEnable, ok := c["enable"].(bool); ok && !manualEnable {
					continue
				}

				// clear client config for additional parameters
				for key := range c {
					if key != "email" && key != "id" && key != "password" && key != "flow" && key != "method" && key != "auth" && key != "reverse" {
						delete(c, key)
					}
					if flow, ok := c["flow"].(string); ok && flow == "xtls-rprx-vision-udp443" {
						c["flow"] = "xtls-rprx-vision"
					}
				}
				final_clients = append(final_clients, any(c))
			}

			settings["clients"] = final_clients
			modifiedSettings, err := json.MarshalIndent(settings, "", "  ")
			if err != nil {
				return nil, err
			}

			inbound.Settings = string(modifiedSettings)
		}

		if len(inbound.StreamSettings) > 0 {
			// Unmarshal stream JSON
			var stream map[string]any
			if err := json.Unmarshal([]byte(inbound.StreamSettings), &stream); err != nil {
				return nil, fmt.Errorf("invalid stream settings for inbound %d: %w", inbound.Id, err)
			}

			// Remove the "settings" field under "tlsSettings" and "realitySettings"
			tlsSettings, ok1 := stream["tlsSettings"].(map[string]any)
			realitySettings, ok2 := stream["realitySettings"].(map[string]any)
			if ok1 || ok2 {
				if ok1 {
					delete(tlsSettings, "settings")
				} else if ok2 {
					delete(realitySettings, "settings")
				}
			}

			delete(stream, "externalProxy")

			newStream, err := json.MarshalIndent(stream, "", "  ")
			if err != nil {
				return nil, err
			}
			inbound.StreamSettings = string(newStream)
		}

		inboundConfig := inbound.GenXrayInboundConfig()
		xrayConfig.InboundConfigs = append(xrayConfig.InboundConfigs, *inboundConfig)
	}
	// Newer Xray cores reject nested outbound settings (vnext/servers);
	// normalize stored legacy outbounds to the flat form at generation
	// time so existing configs keep working without manual edits.
	if err := normalizeOutboundConfigs(xrayConfig); err != nil {
		return nil, err
	}
	return xrayConfig, nil
}

// GetXrayTraffic fetches the current traffic statistics from the running Xray process.
func (s *XrayService) GetXrayTraffic() ([]*xray.Traffic, []*xray.ClientTraffic, error) {
	if !s.IsXrayRunning() {
		err := errors.New("xray is not running")
		logger.Debug("Attempted to fetch Xray traffic, but Xray is not running:", err)
		return nil, nil, err
	}
	apiPort := p.GetAPIPort()
	if err := s.xrayAPI.Init(apiPort); err != nil {
		logger.Debug("Failed to initialize Xray API:", err)
		return nil, nil, err
	}
	defer s.xrayAPI.Close()

	traffic, clientTraffic, err := s.xrayAPI.GetTraffic(true)
	if err != nil {
		logger.Debug("Failed to fetch Xray traffic:", err)
		return nil, nil, err
	}
	return traffic, clientTraffic, nil
}

// RestartXray restarts the Xray process, optionally forcing a restart even if config unchanged.
func (s *XrayService) RestartXray(isForce bool) error {
	lock.Lock()
	defer lock.Unlock()
	logger.Debug("restart Xray, force:", isForce)
	isManuallyStopped.Store(false)

	xrayConfig, err := s.GetXrayConfig()
	if err != nil {
		return err
	}

	if s.IsXrayRunning() {
		if !isForce && p.GetConfig().Equals(xrayConfig) && !isNeedXrayRestart.Load() {
			logger.Debug("It does not need to restart Xray")
			return nil
		}
		p.Stop()
	}

	p = xray.NewProcess(xrayConfig)
	result = ""
	err = p.Start()
	if err != nil {
		return err
	}

	return nil
}

// WaitReady waits until the Xray process that is running now has
// proven itself ready — still alive with its management API
// answering — or the timeout elapses. cmd.Start() only proves the
// process was created: a binary that exits on a bad config is
// discovered asynchronously by Wait(), so a caller that deletes
// the old binary backup as soon as Start succeeds can report
// success for an update that never actually ran. The process
// pointer is captured once so the polling loop never races a
// concurrent restart for the global, and a successful probe is
// only accepted after re-checking that same process is still
// alive. The probe target belongs to this start because every
// start gets a fresh ephemeral API port (see effectiveConfig):
// with the old process gone (Stop waits for its exit) nothing
// else can be answering on it. When the configuration has no api
// inbound there is nothing to probe, so readiness is sustained
// liveness over a short observation window instead of an instant
// pass.
func (s *XrayService) WaitReady(timeout time.Duration) error {
	proc := p
	if proc == nil {
		return errors.New("xray is not running")
	}
	deadline := time.Now().Add(timeout)
	// Without a management API, a bad config usually kills the
	// process within a second or two.
	noAPIReadyAt := time.Now().Add(2 * time.Second)
	for {
		if !proc.IsRunning() {
			if err := proc.GetErr(); err != nil {
				return fmt.Errorf("xray exited during startup: %w", err)
			}
			return errors.New("xray exited during startup")
		}
		if proc.GetAPIPort() <= 0 {
			if time.Now().After(noAPIReadyAt) {
				return nil
			}
		} else if s.isAPIReady(proc) {
			// The API answered: re-check the same process is
			// still alive before declaring it ready.
			if proc.IsRunning() {
				return nil
			}
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("xray did not become ready within %v", timeout)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// isAPIReady reports whether the process's management API answers
// a real request. A TCP dial is not enough: the dokodemo-door
// accepts the connection as soon as Xray binds the inbound, even
// when the API server behind it never came up. A fresh API client
// is used for each probe so this never races the shared client
// GetTraffic uses.
func (s *XrayService) isAPIReady(proc *xray.Process) bool {
	port := proc.GetAPIPort()
	if port <= 0 {
		return false
	}
	var api xray.XrayAPI
	if err := api.Init(port); err != nil {
		return false
	}
	defer api.Close()
	return api.Ping(time.Second) == nil
}

// IsManuallyStopped reports whether Xray was stopped manually from
// the panel (as opposed to crashing).
func (s *XrayService) IsManuallyStopped() bool {
	return isManuallyStopped.Load()
}

// SetManuallyStopped restores the manual-stop flag — used by the
// import and update rollbacks to put back the state a failed
// operation disturbed (a restart attempt clears the flag even when
// the operation then fails).
func (s *XrayService) SetManuallyStopped(stopped bool) {
	isManuallyStopped.Store(stopped)
}

// StopXray stops the running Xray process.
func (s *XrayService) StopXray() error {
	lock.Lock()
	defer lock.Unlock()
	isManuallyStopped.Store(true)
	logger.Debug("Attempting to stop Xray...")
	if s.IsXrayRunning() {
		return p.Stop()
	}
	return errors.New("xray is not running")
}

// SetToNeedRestart marks that Xray needs to be restarted.
func (s *XrayService) SetToNeedRestart() {
	isNeedXrayRestart.Store(true)
}

// IsNeedRestartAndSetFalse checks if restart is needed and resets the flag to false.
func (s *XrayService) IsNeedRestartAndSetFalse() bool {
	return isNeedXrayRestart.CompareAndSwap(true, false)
}

// DidXrayCrash checks if Xray crashed by verifying it's not running and wasn't manually stopped.
func (s *XrayService) DidXrayCrash() bool {
	return !s.IsXrayRunning() && !isManuallyStopped.Load()
}
