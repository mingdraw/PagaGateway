package main

import (
	"cmp"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"log"
	"math/big"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/mingdraw/PagaGateway/internal/gateway"
)

var version = "dev"

func main() {
	if err := run(os.Args[1:]); err != nil {
		log.Print(err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		return writeHelp(os.Stdout, "")
	}
	if isHelp(args[0]) {
		if len(args) > 2 {
			return errors.New("unexpected positional arguments")
		}
		topic := ""
		if len(args) == 2 {
			topic = args[1]
		}
		return writeHelp(os.Stdout, topic)
	}
	if args[0] == "version" {
		fmt.Println(version)
		return nil
	}
	if args[0] == "update" {
		return update(args[1:])
	}
	// Re-exec entry point; the instance identifier is not an authentication token.
	if args[0] == "_background" {
		if len(args) != 6 || (args[1] != "server" && args[1] != "client") {
			return errors.New("invalid background invocation")
		}
		return runBackground(args[1], args[2], args[3], args[4], args[5])
	}
	role := args[0]
	if role != "server" && role != "client" && role != "certificate" {
		return errors.New("unknown command; use pagagateway help")
	}
	if len(args) > 1 && isHelp(args[1]) {
		if len(args) != 2 {
			return errors.New("unexpected positional arguments")
		}
		return writeHelp(os.Stdout, role)
	}
	if role == "certificate" {
		return certificate(args[1:])
	}
	action, remaining := "run", args[1:]
	if len(remaining) > 0 && !strings.HasPrefix(remaining[0], "-") {
		action, remaining = cmp.Or(remaining[0], "run"), remaining[1:]
	}
	switch action {
	case "run", "start", "status", "stop", "restart", "clients":
	default:
		return fmt.Errorf("unknown %s command; use pagagateway %s help", role, role)
	}
	if action == "clients" && role != "server" {
		return errors.New("clients is only supported by server")
	}
	flags := flag.NewFlagSet(role, flag.ContinueOnError)
	flags.Usage = func() { _ = writeHelp(os.Stdout, role) }
	config := flags.String("config", "", "JSON configuration file (required for run/start; optional instance selector otherwise)")
	pidFile := flags.String("pidfile", "", "background state file (default: config path + .pid)")
	logFile := flags.String("log", "", fmt.Sprintf("background log file (default: %s.log beside config)", role))
	jsonOutput := flags.Bool("json", false, "output client list as JSON (server clients only)")
	if err := flags.Parse(remaining); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("unexpected positional arguments")
	}
	foreground := action == "run"
	if *config == "" && (foreground || action == "start") {
		return errors.New("-config is required")
	}
	if foreground && (*pidFile != "" || *logFile != "") {
		return errors.New("-pidfile and -log require a background command")
	}
	if action != "start" && *logFile != "" {
		return errors.New("-log requires start")
	}
	if *jsonOutput && action != "clients" {
		return errors.New("-json requires server clients")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if foreground {
		service, err := loadService(role, *config)
		if err != nil {
			return err
		}
		return service.run(ctx, nil)
	}
	if action == "clients" {
		return listBackgroundClients(ctx, *config, *pidFile, *jsonOutput)
	}
	if action != "start" {
		return manageBackground(ctx, action, role, *config, *pidFile)
	}
	configPath, err := filepath.Abs(*config)
	if err != nil {
		return err
	}
	statePath, err := filepath.Abs(cmp.Or(*pidFile, configPath+".pid"))
	if err != nil {
		return err
	}
	if statePath == configPath || statePath+".lock" == configPath {
		return errors.New("-pidfile must not overwrite the configuration file")
	}
	logPath, err := filepath.Abs(cmp.Or(*logFile, filepath.Join(filepath.Dir(configPath), role+".log")))
	if err != nil {
		return err
	}
	if logPath == configPath || logPath == statePath || logPath == statePath+".lock" {
		return errors.New("-log must differ from the configuration and background state files")
	}
	return startBackground(ctx, role, configPath, statePath, logPath, "")
}

type service struct {
	server   *gateway.Server
	client   *gateway.Client
	plainTCP bool
}

// Restart preflight uses the same validation as foreground and background runs.
func loadService(role, path string) (svc service, err error) {
	if role == "client" {
		cfg := gateway.ClientConfig{BuildVersion: version}
		if err := gateway.LoadConfig(path, &cfg); err != nil {
			return svc, err
		}
		svc.client, err = gateway.NewClient(cfg)
		svc.plainTCP = strings.TrimSpace(cfg.Fingerprint) == ""
	} else {
		var cfg gateway.ServerConfig
		if err := gateway.LoadConfig(path, &cfg); err != nil {
			return svc, err
		}
		svc.server, err = gateway.NewServer(cfg)
		svc.plainTCP = cfg.CertFile == ""
	}
	return svc, err
}

func (svc service) run(ctx context.Context, ready func() error) error {
	var ln net.Listener
	if svc.server != nil {
		var err error
		ln, err = svc.server.Listen()
		if err != nil {
			return err
		}
		defer ln.Close()
	}
	if ready != nil {
		if err := ready(); err != nil {
			return err
		}
	}
	if svc.server == nil {
		return svc.client.Run(ctx)
	}
	log.Printf("Page server listening on %s", ln.Addr())
	return svc.server.Serve(ctx, ln)
}

func certificate(args []string) error {
	f := flag.NewFlagSet("certificate", flag.ContinueOnError)
	f.Usage = func() { _ = writeHelp(os.Stdout, "certificate") }
	host := f.String("host", "localhost", "relay hostname or IP (certificate identity)")
	certFile := f.String("cert", "server.crt", "new certificate file")
	keyFile := f.String("key", "server.key", "new private key file")
	if err := f.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return err
	}
	template := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: *host}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(2, 0, 0), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	if ip := net.ParseIP(*host); ip != nil {
		template.IPAddresses = []net.IP{ip}
	} else {
		template.DNSNames = []string{*host}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return err
	}
	encodedKey, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	if err := writePEM(*keyFile, 0600, "PRIVATE KEY", encodedKey); err != nil {
		return err
	}
	if err := writePEM(*certFile, 0644, "CERTIFICATE", der); err != nil {
		_ = os.Remove(*keyFile)
		return err
	}
	fmt.Printf("Server certificate SHA256:%x\n", sha256.Sum256(der))
	return nil
}

func writePEM(path string, mode os.FileMode, kind string, data []byte) error {
	// O_EXCL protects an existing deployment's certificate and key.
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	err = pem.Encode(f, &pem.Block{Type: kind, Bytes: data})
	if err = errors.Join(err, f.Close()); err != nil {
		_ = os.Remove(path)
	}
	return err
}
