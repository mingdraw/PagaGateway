package main

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/mingdraw/PagaGateway/internal/gateway"
)

const backgroundTimeout = 10 * time.Second

var errBackgroundNotResponding = errors.New("background process is not responding")

type backgroundState struct {
	PID      int    `json:"pid"`
	Role     string `json:"role"`
	Config   string `json:"config"`
	Log      string `json:"log"`
	Address  string `json:"address"`
	Instance string `json:"instance"`
	Secret   string `json:"secret"`
	PlainTCP bool   `json:"plain_tcp,omitempty"`
	WorkDir  string `json:"work_dir,omitempty"`
}

type backgroundReply struct {
	PID          int                   `json:"pid"`
	Instance     string                `json:"instance"`
	Clients      []gateway.ClientInfo  `json:"clients,omitempty"`
	ClientStatus *gateway.ClientStatus `json:"client_status,omitempty"`
	ServerStatus *gateway.ServerStatus `json:"server_status,omitempty"`
}

func readBackgroundJSON(path string, value any) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := json.NewDecoder(io.LimitReader(f, 64<<10)).Decode(value); err != nil {
		return errors.New("invalid background state file")
	}
	return nil
}

func readBackgroundState(path, role, config string) (backgroundState, error) {
	var state backgroundState
	if err := readBackgroundJSON(path, &state); err != nil {
		return state, err
	}
	host, _, err := net.SplitHostPort(state.Address)
	if err != nil || host != "127.0.0.1" || state.PID <= 0 || state.Secret == "" || state.Instance == "" || state.Role != role || !filepath.IsAbs(state.Config) || (config != "" && state.Config != config) || (state.WorkDir != "" && !filepath.IsAbs(state.WorkDir)) {
		return state, errors.New("background state does not match this configuration")
	}
	return state, nil
}

func writeBackgroundState(path string, state backgroundState) error {
	return writeBackgroundJSON(path, state)
}

func writeBackgroundJSON(path string, value any) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".pagagateway-state-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err := errors.Join(json.NewEncoder(f).Encode(value), f.Close()); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

// Management commands address the instance through an authenticated loopback endpoint.
// A PID read from a stale file is never used to signal an unrelated process.
func contactBackground(ctx context.Context, state backgroundState, stop bool) error {
	method, path := http.MethodGet, "/status"
	if stop {
		method, path = http.MethodPost, "/stop"
	}
	_, err := requestBackground(ctx, state, method, path)
	return err
}

var managementClient = &http.Client{
	Timeout:       time.Second,
	Transport:     &http.Transport{DisableKeepAlives: true}, // no environment proxy
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

func requestBackground(ctx context.Context, state backgroundState, method, path string) (backgroundReply, error) {
	var reply backgroundReply
	req, err := http.NewRequestWithContext(ctx, method, "http://"+state.Address+path, nil)
	if err != nil {
		return reply, err
	}
	req.Header.Set("Authorization", "Bearer "+state.Secret)
	response, err := managementClient.Do(req)
	if err != nil {
		return reply, errBackgroundNotResponding
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		if response.StatusCode == http.StatusNotFound && path == "/clients" {
			return reply, errors.New("running Server does not support client listing; stop it, replace the executable and start it again")
		}
		return reply, errors.New("background control request was rejected")
	}
	// The configured route list can be much larger than a status response.
	if err := json.NewDecoder(io.LimitReader(response.Body, 8<<20)).Decode(&reply); err != nil {
		return reply, errors.New("invalid background control response")
	}
	if reply.PID != state.PID || reply.Instance != state.Instance {
		return reply, errors.New("background process identity changed")
	}
	return reply, nil
}

var errBackgroundExited = errors.New("background process exited")

// Check promptly on fast local starts/stops, backing off when initialization is slow.
func waitBackground(ctx context.Context, exited <-chan error, ready func() bool) error {
	timeout := time.After(backgroundTimeout)
	for delay := time.Millisecond; !ready(); delay = min(delay*2, 50*time.Millisecond) {
		select {
		case <-exited:
			return errBackgroundExited
		case <-ctx.Done():
			return ctx.Err()
		case <-timeout:
			return context.DeadlineExceeded
		case <-time.After(delay):
		}
	}
	return nil
}

func startBackground(ctx context.Context, role, config, statePath, logPath, workDir string) error {
	if workDir == "" {
		var err error
		workDir, err = os.Getwd()
		if err != nil {
			return err
		}
	}
	if state, err := readBackgroundState(statePath, role, config); err == nil {
		if contactBackground(ctx, state, false) == nil {
			return fmt.Errorf("Page %s is already running (PID %d)", role, state.PID)
		}
	}
	instance := gateway.RandomID()
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	logFile, err := os.OpenFile(logPath, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0600)
	if err != nil {
		return err
	}
	defer logFile.Close()
	cmd := exec.Command(executable, "_background", role, config, statePath, logPath, instance)
	cmd.Dir = workDir
	cmd.Stdout, cmd.Stderr = logFile, logFile
	detachBackground(cmd)
	if err := cmd.Start(); err != nil {
		return err
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	var state backgroundState
	err = waitBackground(ctx, done, func() bool {
		var readErr error
		state, readErr = readBackgroundState(statePath, role, config)
		return readErr == nil && state.Instance == instance && contactBackground(ctx, state, false) == nil
	})
	if err == errBackgroundExited {
		return fmt.Errorf("Page %s could not start; see %s", role, logPath)
	}
	if err != nil {
		_ = cmd.Process.Kill()
		if err == context.DeadlineExceeded {
			return fmt.Errorf("Page %s startup timed out; see %s", role, logPath)
		}
		return err
	}
	if role == "server" && state.PlainTCP {
		fmt.Fprintln(os.Stderr, gateway.PlainTCPWarning)
	}
	fmt.Printf("Page %s started in background (PID %d)\nLog: %s\n", role, state.PID, logPath)
	return nil
}

func manageBackground(ctx context.Context, action, role, config, statePath string) error {
	if action != "status" && action != "stop" && action != "restart" {
		return errors.New("expected status, stop or restart")
	}
	instance, err := resolveBackgroundInstance(ctx, role, config, statePath)
	if errors.Is(err, os.ErrNotExist) {
		if action == "stop" {
			fmt.Printf("Page %s is not running\n", role)
			return nil
		}
		return fmt.Errorf("Page %s is not running", role)
	}
	if err != nil {
		return err
	}
	state := instance.state
	if action == "status" {
		reply := instance.status
		if reply.PID == 0 { // Explicit state paths skip discovery.
			reply, err = requestBackground(ctx, state, http.MethodGet, "/status")
			if err != nil {
				return fmt.Errorf("Page %s is not responding; start can recover a stale state file", role)
			}
		}
		fmt.Printf("Page %s is running (PID %d)\nConfig: %s\nLog: %s\n", role, state.PID, state.Config, state.Log)
		if role == "client" {
			printClientStatus(reply.ClientStatus)
		} else if status := reply.ServerStatus; status != nil {
			fmt.Printf("连接额度：%d/%d（含工作连接预留）\n隧道：%d 活动，%d 待配对\n",
				status.CommittedConnections, status.MaxConnections, status.ActiveTunnels, status.PendingTunnels)
		}
		return nil
	}
	if action == "restart" {
		if err := validateRestartConfiguration(state, instance.path); err != nil {
			return fmt.Errorf("cannot restart Page %s: %w", role, err)
		}
	}
	if err := stopBackgroundInstance(ctx, instance); err != nil {
		return err
	}
	if action == "restart" {
		if err := startBackground(ctx, role, state.Config, instance.path, state.Log, state.WorkDir); err != nil {
			return fmt.Errorf("Page %s stopped but could not restart: %w", role, err)
		}
		fmt.Printf("Page %s restarted\n", role)
		return nil
	}
	fmt.Printf("Page %s stopped\n", role)
	return nil
}

func printClientStatus(status *gateway.ClientStatus) {
	if status == nil {
		fmt.Println("连接状态：当前运行的版本未提供，请使用新版重启 Client")
		return
	}
	label := "未知"
	switch status.State {
	case gateway.ClientConnecting:
		label = "连接中"
	case gateway.ClientConnected:
		label = "已连接"
	case gateway.ClientReconnecting:
		label = "重连中"
	}
	fmt.Printf("连接状态：%s\n", label)
	if status.LastError != "" {
		fmt.Printf("最近失败原因：%s\n失败时间：%s\n", status.LastError, status.LastErrorAt.Local().Format(time.RFC3339))
	}
	if status.MaxTunnels > 0 {
		fmt.Printf("隧道：%d 活动，%d 待配对，上限 %d；本地繁忙拒绝 %d 次\n",
			status.ActiveTunnels, status.PendingTunnels, status.MaxTunnels, status.BusyRejects)
	}
	if status.LastTunnelError != "" {
		fmt.Printf("最近隧道错误：%s\n隧道失败时间：%s\n",
			status.LastTunnelError, status.LastTunnelErrorAt.Local().Format(time.RFC3339))
	}
	if status.LastTargetDialMicros > 0 {
		fmt.Printf("最近目标拨号：%d µs\n", status.LastTargetDialMicros)
	}
	if status.LastWorkDialMicros > 0 {
		fmt.Printf("最近工作连接拨号：%d µs\n", status.LastWorkDialMicros)
	}
}

func validateRestartConfiguration(state backgroundState, statePath string) error {
	if state.WorkDir == "" {
		return errors.New("startup directory is missing; use stop, then start once with the updated executable")
	}
	if !filepath.IsAbs(state.Log) || state.Log == state.Config || state.Log == statePath || state.Log == statePath+".lock" {
		return errors.New("invalid saved background log path")
	}
	if info, err := os.Stat(state.WorkDir); err != nil || !info.IsDir() {
		return errors.New("the original startup directory is unavailable")
	}
	svc, err := loadService(state.Role, state.Config)
	if err != nil || svc.server == nil {
		return err
	}
	return svc.server.CheckTLS(state.WorkDir)
}

func stopBackgroundInstance(ctx context.Context, instance backgroundInstance) error {
	state, statePath := instance.state, instance.path
	if err := contactBackground(ctx, state, true); err != nil {
		return fmt.Errorf("Page %s is not responding; start can recover a stale state file", state.Role)
	}
	err := waitBackground(ctx, nil, func() bool {
		current, err := readBackgroundState(statePath, state.Role, state.Config)
		if errors.Is(err, os.ErrNotExist) {
			if lock, lockErr := lockBackground(statePath + ".lock"); lockErr == nil {
				lock.Close()
				return true
			}
		}
		return err == nil && current.Instance != state.Instance
	})
	if err == context.DeadlineExceeded {
		return fmt.Errorf("Page %s has not finished stopping; check status and log", state.Role)
	}
	return err
}

func runBackground(role, config, statePath, logPath, instance string) error {
	workDir, err := os.Getwd()
	if err != nil {
		return err
	}
	lock, err := lockBackground(statePath + ".lock")
	if err != nil {
		return fmt.Errorf("cannot acquire background instance lock: %w", err)
	}
	defer lock.Close()
	svc, err := loadService(role, config)
	if err != nil {
		return err
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer listener.Close()
	secret := gateway.RandomID()
	state := backgroundState{PID: os.Getpid(), Role: role, Config: config, Log: logPath, Address: listener.Addr().String(), Instance: instance, Secret: secret, WorkDir: workDir, PlainTCP: svc.plainTCP}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	server := &http.Server{
		ReadHeaderTimeout: 2 * time.Second,
		ReadTimeout:       2 * time.Second,
		WriteTimeout:      2 * time.Second,
		IdleTimeout:       2 * time.Second,
		MaxHeaderBytes:    4096,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+secret)) != 1 {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			reply := backgroundReply{PID: state.PID, Instance: state.Instance}
			stop := r.Method == http.MethodPost && r.URL.Path == "/stop"
			switch {
			case stop:
			case r.Method == http.MethodGet && r.URL.Path == "/clients" && svc.server != nil:
				reply.Clients = svc.server.Clients()
			case r.Method == http.MethodGet && r.URL.Path == "/status":
				if svc.client != nil {
					status := svc.client.Status()
					reply.ClientStatus = &status
				} else {
					status := svc.server.Status()
					reply.ServerStatus = &status
				}
			default:
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(reply)
			if stop {
				_ = http.NewResponseController(w).Flush()
				cancel()
			}
		}),
	}
	controlDone := make(chan struct{})
	go func() {
		defer close(controlDone)
		if err := server.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			cancel()
		}
	}()
	defer func() { _ = server.Close(); <-controlDone }()
	defer func() {
		if current, err := readBackgroundState(statePath, role, config); err == nil && current.Instance == instance {
			_ = os.Remove(statePath)
		}
	}()
	var unregister func()
	defer func() {
		if unregister != nil {
			unregister()
		}
	}()
	return svc.run(ctx, func() error {
		unregister, err = registerBackgroundInstance(statePath, instance)
		if err != nil {
			return err
		}
		return writeBackgroundState(statePath, state)
	})
}
