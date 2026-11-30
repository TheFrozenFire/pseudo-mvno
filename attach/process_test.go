package attach

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

func TestHomeAndTowerProgramsAttach(t *testing.T) {
	for _, latency := range []string{"0", "10ms"} {
		t.Run("latency "+latency, func(t *testing.T) {
			addr := startHome(t, latency)
			out := runTower(t, addr, imsi, latency)
			if out["msisdn"] != msisdn {
				t.Fatalf("msisdn = %q", out["msisdn"])
			}
			if out["rand"] != strings.Repeat("11", 16) ||
				out["xres"] != strings.Repeat("22", 8) ||
				out["autn"] != strings.Repeat("33", 16) ||
				out["kasme"] != strings.Repeat("44", 32) {
				t.Fatalf("vector = %#v", out)
			}
		})
	}
}

func TestHomeAndTowerProgramsRejectAnUnknownIMSI(t *testing.T) {
	addr := startHome(t, "0")
	err := runTowerExpectFailure(t, addr, "001010000000099", "0")
	if !strings.Contains(err, "unknown subscriber") {
		t.Fatalf("tower stderr = %q", err)
	}
}

var (
	binsOnce sync.Once
	homeBin  string
	towerBin string
	binsErr  error
	binDir   string
)

func TestMain(m *testing.M) {
	code := m.Run()
	if binDir != "" {
		os.RemoveAll(binDir)
	}
	os.Exit(code)
}

func programs(t *testing.T) (string, string) {
	t.Helper()
	binsOnce.Do(func() {
		dir, err := os.MkdirTemp("", "pseudo-mvno-bins")
		if err != nil {
			binsErr = err
			return
		}
		binDir = dir
		root := moduleRoot()
		homeBin, binsErr = build(root, filepath.Join(dir, "home"), "./cmd/home")
		if binsErr != nil {
			return
		}
		towerBin, binsErr = build(root, filepath.Join(dir, "tower"), "./cmd/tower")
	})
	if binsErr != nil {
		t.Fatal(binsErr)
	}
	return homeBin, towerBin
}

func build(root, out, pkg string) (string, error) {
	cmd := exec.Command("go", "build", "-o", out, pkg)
	cmd.Dir = root
	output, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("go build %s: %v\n%s", pkg, err, output)
	}
	return out, nil
}

func moduleRoot() string {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		return "."
	}
	return filepath.Dir(filepath.Dir(file))
}

func startHome(t *testing.T, latency string) string {
	t.Helper()
	homePath, _ := programs(t)
	cmd := exec.Command(homePath,
		"-listen", "127.0.0.1:0",
		"-host", homeHost,
		"-realm", homeRealm,
		"-imsi", imsi,
		"-msisdn", msisdn,
		"-latency", latency,
	)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if cmd.Process != nil {
			_ = cmd.Process.Signal(syscall.SIGTERM)
		}
		done := make(chan struct{})
		go func() {
			_ = cmd.Wait()
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			_ = cmd.Process.Kill()
			<-done
		}
		if t.Failed() && stderr.Len() > 0 {
			t.Logf("home stderr:\n%s", stderr.String())
		}
	})

	stdoutReader := bufio.NewReader(stdout)
	line, err := stdoutReader.ReadString('\n')
	if err != nil {
		t.Fatalf("home did not announce its address: %v\n%s", err, stderr.String())
	}
	go io.Copy(io.Discard, stdoutReader)
	addr, ok := strings.CutPrefix(strings.TrimSpace(line), "listening ")
	if !ok || addr == "" {
		t.Fatalf("home said %q", line)
	}
	return addr
}

func runTower(t *testing.T, addr, id, latency string) map[string]string {
	t.Helper()
	out, stderr, err := execTower(t, addr, id, latency)
	if err != nil {
		t.Fatalf("tower: %v\n%s", err, stderr)
	}
	got := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			t.Fatalf("tower line %q", line)
		}
		got[k] = v
	}
	return got
}

func runTowerExpectFailure(t *testing.T, addr, id, latency string) string {
	t.Helper()
	_, stderr, err := execTower(t, addr, id, latency)
	if err == nil {
		t.Fatal("tower exited 0")
	}
	return stderr
}

func execTower(t *testing.T, addr, id, latency string) (string, string, error) {
	t.Helper()
	_, towerPath := programs(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, towerPath,
		"-home", addr,
		"-host", towerHost,
		"-realm", towerRealm,
		"-imsi", id,
		"-latency", latency,
	)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	return stdout.String(), stderr.String(), err
}
