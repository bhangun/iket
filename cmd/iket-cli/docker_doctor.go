package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	iketconfig "github.com/bhangun/iket/pkg/config"
	"gopkg.in/yaml.v3"
)

type doctorStatus struct {
	ok    int
	warn  int
	fail  int
	lines []string
}

type serverDoctorPorts struct {
	http       string
	https      string
	enrollment string
}

func (d *doctorStatus) addOK(format string, args ...interface{}) {
	d.ok++
	d.lines = append(d.lines, "OK   "+fmt.Sprintf(format, args...))
}

func (d *doctorStatus) addWarn(format string, args ...interface{}) {
	d.warn++
	d.lines = append(d.lines, "WARN "+fmt.Sprintf(format, args...))
}

func (d *doctorStatus) addFail(format string, args ...interface{}) {
	d.fail++
	d.lines = append(d.lines, "FAIL "+fmt.Sprintf(format, args...))
}

func runDockerDoctor(layout serverScaffoldLayout, doctorContext string, doctorURL string, doctorSkipDocker bool) error {
	status := &doctorStatus{}
	checkPath := doctorCheckPathFn(status)

	fmt.Printf("Inspecting Docker deployment in %s\n", layout.rootDir)
	checkPath(layout.rootDir, "root directory", true)
	composeExists := checkPath(layout.composePath, "docker-compose", false)
	checkPath(layout.configDir, "config directory", true)
	checkPath(layout.configPath, "gateway config", false)
	checkPath(layout.servicesPath, "service config", false)
	checkPath(layout.certsDir, "certs directory", true)
	checkPath(layout.logsDir, "logs directory", true)
	if _, err := os.Stat(layout.envPath); err == nil {
		status.addOK(".env present: %s", layout.envPath)
	} else {
		status.addWarn(".env not present: %s", layout.envPath)
	}
	if _, err := os.Stat(layout.systemdPath); err == nil {
		status.addOK("systemd unit present: %s", layout.systemdPath)
	} else {
		status.addWarn("systemd unit not present: %s", layout.systemdPath)
	}
	checkDockerOwnership(status, layout)
	checkCertFiles(status, layout.certsDir, readExpectedSharedClient(layout.configPath))
	checkTargetAdminURL(status, layout.certsDir, doctorContext, doctorURL)

	if !doctorSkipDocker {
		if _, err := exec.LookPath("docker"); err != nil {
			status.addFail("docker not found in PATH")
		} else {
			status.addOK("docker binary available")
			if out, err := runCommand("", "docker", "compose", "version"); err != nil {
				status.addFail("docker compose unavailable: %v", err)
			} else {
				status.addOK("docker compose available: %s", firstLine(out))
			}
			if composeExists {
				if out, err := runCommand(layout.rootDir, "docker", "compose", "-f", layout.composePath, "ps"); err != nil {
					status.addWarn("docker compose ps failed: %v", err)
				} else {
					status.addOK("docker compose ps succeeded")
					for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
						line = strings.TrimSpace(line)
						if line != "" {
							status.lines = append(status.lines, "INFO "+line)
						}
					}
				}
				if out, err := runCommand(layout.rootDir, "docker", "inspect", "--format", "{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}", "iket"); err != nil {
					status.addWarn("docker inspect for container health failed: %v", err)
				} else {
					health := strings.TrimSpace(out)
					if health == "healthy" || health == "running" {
						status.addOK("container health/status: %s", health)
					} else {
						status.addWarn("container health/status: %s", health)
					}
				}
				if out, err := runCommand(layout.rootDir, "docker", "inspect", "--format", "{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}", "iket-postgres"); err != nil {
					status.addWarn("docker inspect for postgres health failed: %v", err)
				} else {
					health := strings.TrimSpace(out)
					if health == "healthy" || health == "running" {
						status.addOK("postgres container health/status: %s", health)
					} else {
						status.addWarn("postgres container health/status: %s", health)
					}
				}
			}
		}
	}

	ports := resolveDockerDoctorPorts(layout)
	checkTCPPort(status, "http port", ports.http)
	checkTCPPort(status, "https admin port", ports.https)
	checkTCPPort(status, "https enrollment port", ports.enrollment)
	checkTLSPort(status, "https admin tls", ports.https, filepath.Join(layout.certsDir, "ca.crt"), "localhost")
	checkTLSPort(status, "https enrollment tls", ports.enrollment, filepath.Join(layout.certsDir, "ca.crt"), "localhost")
	checkDoctorContext(status, doctorContext)
	return finishDoctor(status, "server doctor")
}

func readEnvFileMap(path string) map[string]string {
	out := map[string]string{}
	data, err := os.ReadFile(path)
	if err != nil {
		return out
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || !strings.Contains(line, "=") {
			continue
		}
		parts := strings.SplitN(line, "=", 2)
		out[strings.TrimSpace(parts[0])] = strings.TrimSpace(parts[1])
	}
	return out
}

func checkDockerOwnership(status *doctorStatus, layout serverScaffoldLayout) {
	envMap := readEnvFileMap(layout.envPath)
	uid := strings.TrimSpace(envMap["IKET_UID"])
	gid := strings.TrimSpace(envMap["IKET_GID"])
	if uid == "" || gid == "" {
		status.addWarn("IKET_UID/IKET_GID not found in %s; ownership checks are limited", layout.envPath)
		return
	}

	uidNum, errUID := strconv.Atoi(uid)
	gidNum, errGID := strconv.Atoi(gid)
	if errUID != nil || errGID != nil {
		status.addWarn("IKET_UID/IKET_GID are not numeric in %s", layout.envPath)
		return
	}

	checkOwnershipPath(status, "certs directory", layout.certsDir, uidNum, gidNum)
	checkOwnershipPath(status, "logs directory", layout.logsDir, uidNum, gidNum)
}

func checkOwnershipPath(status *doctorStatus, label, path string, expectedUID, expectedGID int) {
	info, err := os.Stat(path)
	if err != nil {
		status.addWarn("%s not accessible for ownership check: %v", label, err)
		return
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		status.addWarn("%s ownership details unavailable on this platform", label)
		return
	}

	mode := info.Mode().Perm()
	actualUID := int(stat.Uid)
	actualGID := int(stat.Gid)
	if actualUID == expectedUID && actualGID == expectedGID {
		status.addOK("%s ownership matches IKET_UID/IKET_GID (%d:%d)", label, expectedUID, expectedGID)
	} else {
		status.addWarn("%s ownership is %d:%d but IKET_UID/IKET_GID expects %d:%d", label, actualUID, actualGID, expectedUID, expectedGID)
	}

	if mode&0200 == 0 {
		status.addWarn("%s owner write bit is not set (mode %o)", label, mode)
	}
}

func runHostDoctor(layout serverScaffoldLayout, doctorContext string, doctorURL string) error {
	status := &doctorStatus{}
	checkPath := doctorCheckPathFn(status)

	fmt.Printf("Inspecting host deployment in %s\n", layout.rootDir)
	checkPath(layout.rootDir, "root directory", true)
	checkPath(layout.configDir, "config directory", true)
	checkPath(layout.configPath, "gateway config", false)
	checkPath(layout.servicesPath, "service config", false)
	checkPath(layout.certsDir, "certs directory", true)
	checkPath(layout.logsDir, "logs directory", true)
	if _, err := os.Stat(layout.envPath); err == nil {
		status.addOK(".env present: %s", layout.envPath)
	} else {
		status.addWarn(".env not present: %s", layout.envPath)
	}
	if _, err := os.Stat(layout.systemdPath); err == nil {
		status.addOK("systemd unit present: %s", layout.systemdPath)
	} else {
		status.addWarn("systemd unit not present: %s", layout.systemdPath)
	}
	checkCertFiles(status, layout.certsDir, readExpectedSharedClient(layout.configPath))
	checkTargetAdminURL(status, layout.certsDir, doctorContext, doctorURL)

	if _, err := exec.LookPath("iket-server"); err != nil {
		status.addWarn("iket-server binary not found in PATH")
	} else {
		status.addOK("iket-server binary available in PATH")
	}

	ports := resolveHostDoctorPorts(layout.configPath)
	checkTCPPort(status, "http port", ports.http)
	checkTCPPort(status, "https admin port", ports.https)
	checkTCPPort(status, "https enrollment port", ports.enrollment)
	checkTLSPort(status, "https admin tls", ports.https, filepath.Join(layout.certsDir, "ca.crt"), "localhost")
	checkTLSPort(status, "https enrollment tls", ports.enrollment, filepath.Join(layout.certsDir, "ca.crt"), "localhost")
	checkDoctorContext(status, doctorContext)
	return finishDoctor(status, "server doctor")
}

func doctorCheckPathFn(status *doctorStatus) func(string, string, bool) bool {
	return func(path string, label string, dir bool) bool {
		info, err := os.Stat(path)
		if err != nil {
			status.addFail("%s missing: %s", label, path)
			return false
		}
		if dir && !info.IsDir() {
			status.addFail("%s is not a directory: %s", label, path)
			return false
		}
		if !dir && info.IsDir() {
			status.addFail("%s is a directory, expected file: %s", label, path)
			return false
		}
		status.addOK("%s present: %s", label, path)
		return true
	}
}

func checkCertFiles(status *doctorStatus, certsDir string, expectSharedClient bool) {
	required := []string{"ca.crt", "ca.key", "server.crt", "server.key"}
	for _, certName := range required {
		certPath := filepath.Join(certsDir, certName)
		if _, err := os.Stat(certPath); err == nil {
			status.addOK("certificate present: %s", certPath)
		} else {
			status.addWarn("certificate missing (may be auto-generated on first start): %s", certPath)
		}
	}
	for _, certName := range []string{"client.crt", "client.key"} {
		certPath := filepath.Join(certsDir, certName)
		if _, err := os.Stat(certPath); err == nil {
			status.addOK("shared client credential present: %s", certPath)
		} else if expectSharedClient {
			status.addWarn("shared client credential missing (expected by config): %s", certPath)
		} else {
			status.lines = append(status.lines, "INFO shared client credential not present (default hardened mode): "+certPath)
		}
	}

	checkServerCertSANs(status, certsDir)
}

func readExpectedSharedClient(configPath string) bool {
	data, err := os.ReadFile(configPath)
	if err != nil {
		return false
	}
	var cfg struct {
		Security struct {
			TLS struct {
				GenerateSharedClient bool `yaml:"generateSharedClient"`
			} `yaml:"tls"`
		} `yaml:"security"`
	}
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return false
	}
	return cfg.Security.TLS.GenerateSharedClient
}

func checkDoctorContext(status *doctorStatus, doctorContext string) {
	if strings.TrimSpace(doctorContext) == "" {
		return
	}
	cfg, err := loadCLIConfig()
	if err != nil {
		status.addFail("failed to load CLI config: %v", err)
		return
	}
	ctx, ok := cfg.Contexts[doctorContext]
	if !ok {
		status.addFail("CLI context %q not found", doctorContext)
		return
	}
	if err := verifyCLIContext(ctx); err != nil {
		status.addWarn("CLI context %q failed verification: %v", doctorContext, err)
		return
	}
	status.addOK("CLI context %q verified successfully", doctorContext)
}

func checkTargetAdminURL(status *doctorStatus, certsDir string, doctorContext string, doctorURL string) {
	target := strings.TrimSpace(doctorURL)
	if target == "" && strings.TrimSpace(doctorContext) != "" {
		cfg, err := loadCLIConfig()
		if err == nil {
			if ctx, ok := cfg.Contexts[doctorContext]; ok {
				target = strings.TrimSpace(ctx.ServerURL)
			}
		}
	}
	if target == "" {
		return
	}

	normalized, err := normalizeAdminURL(target)
	if err != nil {
		status.addWarn("target admin URL is invalid for SAN verification: %v", err)
		return
	}

	serverName, err := hostnameFromURL(normalized)
	if err != nil {
		status.addWarn("could not parse target admin URL %q for SAN verification: %v", normalized, err)
		return
	}

	certPath := filepath.Join(certsDir, "server.crt")
	pemBytes, err := os.ReadFile(certPath)
	if err != nil {
		status.addWarn("target URL SAN verification skipped; could not read %s: %v", certPath, err)
		return
	}
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		status.addWarn("target URL SAN verification skipped; invalid PEM in %s", certPath)
		return
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		status.addWarn("target URL SAN verification skipped; parse failed for %s: %v", certPath, err)
		return
	}

	if err := cert.VerifyHostname(serverName); err != nil {
		status.addWarn("server certificate does not cover target admin URL %s (hostname/IP %s): %v", normalized, serverName, err)
		return
	}
	status.addOK("server certificate covers target admin URL %s", normalized)
}

func hostnameFromURL(raw string) (string, error) {
	parsed, err := url.Parse(raw)
	if err != nil {
		return "", err
	}
	host := strings.TrimSpace(parsed.Hostname())
	if host == "" {
		return "", fmt.Errorf("missing hostname")
	}
	return host, nil
}

func checkServerCertSANs(status *doctorStatus, certsDir string) {
	configPath := filepath.Join(filepath.Dir(certsDir), "config", "config.yaml")
	data, err := os.ReadFile(configPath)
	if err != nil {
		status.addWarn("could not read config for SAN verification: %v", err)
		return
	}

	var cfg struct {
		Security struct {
			TLS iketconfig.TLSConfig `yaml:"tls"`
		} `yaml:"security"`
	}
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		status.addWarn("could not parse config for SAN verification: %v", err)
		return
	}

	expectedNames := iketconfig.EffectiveServerNames(cfg.Security.TLS)
	expectedIPs := iketconfig.EffectiveServerIPs(cfg.Security.TLS)

	certPath := filepath.Join(certsDir, "server.crt")
	pemBytes, err := os.ReadFile(certPath)
	if err != nil {
		status.addWarn("server certificate SAN verification skipped; could not read %s: %v", certPath, err)
		return
	}
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		status.addWarn("server certificate SAN verification skipped; invalid PEM in %s", certPath)
		return
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		status.addWarn("server certificate SAN verification skipped; parse failed for %s: %v", certPath, err)
		return
	}

	missingNames := []string{}
	for _, name := range expectedNames {
		if err := cert.VerifyHostname(name); err != nil {
			missingNames = append(missingNames, name)
		}
	}
	missingIPs := []string{}
	for _, ip := range expectedIPs {
		if err := cert.VerifyHostname(ip.String()); err != nil {
			missingIPs = append(missingIPs, ip.String())
		}
	}

	if len(missingNames) == 0 && len(missingIPs) == 0 {
		status.addOK("server certificate SANs cover configured names=%v ips=%v", expectedNames, stringifyIPs(expectedIPs))
		return
	}

	status.addWarn("server certificate SAN mismatch: configured names=%v ips=%v, missing names=%v missing ips=%v. Regenerate server.crt or update security.tls.serverNames/serverIPs", expectedNames, stringifyIPs(expectedIPs), missingNames, missingIPs)
}

func stringifyIPs(ips []net.IP) []string {
	out := make([]string, 0, len(ips))
	for _, ip := range ips {
		out = append(out, ip.String())
	}
	return out
}

func finishDoctor(status *doctorStatus, commandName string) error {
	fmt.Println()
	for _, line := range status.lines {
		fmt.Println(line)
	}
	fmt.Println()
	fmt.Printf("Summary: %d ok, %d warnings, %d failures\n", status.ok, status.warn, status.fail)
	if status.fail > 0 {
		return fmt.Errorf("%s found %d failure(s)", commandName, status.fail)
	}
	return nil
}

func runCommand(workdir string, name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	if workdir != "" {
		cmd.Dir = workdir
	}
	var stdout bytes.Buffer
	var stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = strings.TrimSpace(stdout.String())
		}
		if msg == "" {
			msg = err.Error()
		}
		return stdout.String(), fmt.Errorf("%s", msg)
	}
	return stdout.String(), nil
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	if idx := strings.IndexByte(s, '\n'); idx >= 0 {
		return s[:idx]
	}
	return s
}

func resolveDockerDoctorPorts(layout serverScaffoldLayout) serverDoctorPorts {
	ports := serverDoctorPorts{
		http:       "7100",
		https:      "8443",
		enrollment: "9443",
	}
	data, err := os.ReadFile(layout.envPath)
	if err != nil {
		return ports
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || !strings.Contains(line, "=") {
			continue
		}
		parts := strings.SplitN(line, "=", 2)
		key := strings.TrimSpace(parts[0])
		value := strings.TrimSpace(parts[1])
		switch key {
		case "IKET_HTTP_PORT":
			if value != "" {
				ports.http = value
			}
		case "IKET_HTTPS_PORT":
			if value != "" {
				ports.https = value
			}
		case "IKET_ENROLLMENT_PORT":
			if value != "" {
				ports.enrollment = value
			}
		}
	}
	return ports
}

func resolveHostDoctorPorts(configPath string) serverDoctorPorts {
	ports := serverDoctorPorts{
		http:       "8080",
		https:      "8443",
		enrollment: "9443",
	}
	data, err := os.ReadFile(configPath)
	if err != nil {
		return ports
	}
	var cfg struct {
		Server struct {
			Port int `yaml:"port"`
		} `yaml:"server"`
		Security struct {
			TLS iketconfig.TLSConfig `yaml:"tls"`
		} `yaml:"security"`
	}
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return ports
	}
	if cfg.Server.Port > 0 {
		ports.http = fmt.Sprintf("%d", cfg.Server.Port)
	}
	if cfg.Security.TLS.Port > 0 {
		ports.https = fmt.Sprintf("%d", cfg.Security.TLS.Port)
	}
	if cfg.Security.TLS.EnrollmentPort > 0 {
		ports.enrollment = fmt.Sprintf("%d", cfg.Security.TLS.EnrollmentPort)
	}
	return ports
}

func checkTCPPort(status *doctorStatus, label string, port string) {
	address := net.JoinHostPort("127.0.0.1", strings.TrimSpace(port))
	conn, err := net.DialTimeout("tcp", address, 1500*time.Millisecond)
	if err != nil {
		status.addWarn("%s not reachable on %s: %v", label, address, err)
		return
	}
	_ = conn.Close()
	status.addOK("%s reachable on %s", label, address)
}

func checkTLSPort(status *doctorStatus, label string, port string, caPath string, serverName string) {
	address := net.JoinHostPort("127.0.0.1", strings.TrimSpace(port))
	tlsConfig := &tls.Config{
		ServerName:         serverName,
		InsecureSkipVerify: true,
	}
	if fileExists(caPath) {
		caPEM, err := os.ReadFile(caPath)
		if err == nil {
			pool := x509.NewCertPool()
			if pool.AppendCertsFromPEM(caPEM) {
				tlsConfig.RootCAs = pool
				tlsConfig.InsecureSkipVerify = false
			}
		}
	}
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", address, tlsConfig)
	if err != nil {
		status.addWarn("%s handshake failed on %s: %v", label, address, err)
		return
	}
	defer conn.Close()
	state := conn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		status.addWarn("%s connected but no peer certificate was presented", label)
		return
	}
	status.addOK("%s handshake succeeded on %s (subject=%s)", label, address, state.PeerCertificates[0].Subject.CommonName)
}
