package gomemdump

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func sleepProcess(t *testing.T) int {
	t.Helper()
	cmd := exec.Command("sleep", "30")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	return cmd.Process.Pid
}

func waitState(t *testing.T, pid int, stopped bool) {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		state, err := processState(pid)
		if err != nil {
			t.Fatal(err)
		}
		if (state == 'T') == stopped {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("pid %d stopped state did not become %v", pid, stopped)
}

func TestFreezeRestoresRunningState(t *testing.T) {
	pid := sleepProcess(t)
	resume, err := freeze(context.Background(), pid)
	if err != nil {
		t.Fatal(err)
	}
	waitState(t, pid, true)
	if err := resume(); err != nil {
		t.Fatal(err)
	}
	waitState(t, pid, false)
}

func TestFreezePreservesExistingStop(t *testing.T) {
	pid := sleepProcess(t)
	if err := syscall.Kill(pid, syscall.SIGSTOP); err != nil {
		t.Fatal(err)
	}
	waitState(t, pid, true)
	resume, err := freeze(context.Background(), pid)
	if err != nil {
		t.Fatal(err)
	}
	if err := resume(); err != nil {
		t.Fatal(err)
	}
	waitState(t, pid, true)
}

func TestFailedDumpResumesTarget(t *testing.T) {
	pid := sleepProcess(t)
	dir := t.TempDir()
	err := DumpMem(pid, Options{MapsPath: filepath.Join(dir, "missing.maps"), OutputDir: dir})
	if err == nil {
		t.Fatal("missing maps file was accepted")
	}
	waitState(t, pid, false)
}

func TestDumpRejectsSelfAndCanceledContext(t *testing.T) {
	if err := DumpMem(os.Getpid(), Options{}); err == nil {
		t.Fatal("accepted self as freeze target")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := DumpMemContext(ctx, sleepProcess(t), Options{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v", err)
	}
}
