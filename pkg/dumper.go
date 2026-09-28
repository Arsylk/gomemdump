package gomemdump

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"gomemdump/internal/logger"
)

// DumpMem is the main entry point. It freezes the target process, parses its
// memory map, and dumps relevant segments to disk.
func DumpMem(pid int, opts Options) error {
	return DumpMemContext(context.Background(), pid, opts)
}

// DumpMemContext restores the process state when the dump finishes or is canceled.
func DumpMemContext(ctx context.Context, pid int, opts Options) (err error) {
	if pid <= 0 {
		return fmt.Errorf("invalid pid %d", pid)
	}
	if pid == os.Getpid() {
		return fmt.Errorf("cannot freeze the dumper itself")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	pkgName := resolvePackageName(pid)

	outDir, err := makeOutputDir(pkgName, pid, opts.OutputDir)
	if err != nil {
		return err
	}
	resume, err := freeze(ctx, pid)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, resume()) }()
	logger.Info("target resolved", "pkg", pkgName, "pid", pid, "output_dir", outDir)

	mapsPath := opts.MapsPath
	if mapsPath == "" {
		mapsPath = fmt.Sprintf("/proc/%d/maps", pid)
	}
	if err := copyFile(mapsPath, filepath.Join(outDir, "maps.txt")); err != nil {
		return fmt.Errorf("maps snapshot failed: %w", err)
	}

	entries, err := parseMaps(filepath.Join(outDir, "maps.txt"))
	if err != nil {
		logger.Error("maps parse failed", "maps_path", mapsPath, "error", err)
		return err
	}

	jobs := filterSegments(mergeSegments(entries), pkgName, opts)
	logger.Info("segments selected", "segments", len(jobs))

	if len(jobs) == 0 {
		return fmt.Errorf("no matching segments; use --dex to include APK bytecode mappings")
	}
	if err := dumpAll(ctx, pid, jobs, outDir); err != nil {
		return err
	}
	logger.Info("dump complete", "pkg", pkgName, "pid", pid, "segments", len(jobs))
	return nil
}

// ── Process control ──────────────────────────────────────────────────────────

func processState(pid int) (byte, error) {
	status, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return 0, err
	}
	for _, line := range strings.Split(string(status), "\n") {
		if strings.HasPrefix(line, "State:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				return fields[1][0], nil
			}
		}
	}
	return 0, fmt.Errorf("missing process state for pid %d", pid)
}

func freeze(ctx context.Context, pid int) (func() error, error) {
	if pid <= 0 || pid == os.Getpid() {
		return nil, fmt.Errorf("invalid freeze target %d", pid)
	}
	state, err := processState(pid)
	if err != nil {
		return nil, err
	}
	// Preserve an existing job-control or debugger stop.
	if state == 'T' || state == 't' {
		return func() error { return nil }, nil
	}
	if err := syscall.Kill(pid, syscall.SIGSTOP); err != nil {
		return nil, fmt.Errorf("stop pid %d: %w", pid, err)
	}
	resume := func() error {
		if err := syscall.Kill(pid, syscall.SIGCONT); err != nil && !errors.Is(err, syscall.ESRCH) {
			return fmt.Errorf("resume pid %d: %w", pid, err)
		}
		return nil
	}
	timeout := time.NewTimer(time.Second)
	defer timeout.Stop()
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for {
		state, err := processState(pid)
		if err != nil {
			return nil, errors.Join(err, resume())
		}
		if state == 'T' {
			return resume, nil
		}
		select {
		case <-ctx.Done():
			return nil, errors.Join(ctx.Err(), resume())
		case <-timeout.C:
			return nil, errors.Join(fmt.Errorf("pid %d did not stop", pid), resume())
		case <-tick.C:
		}
	}
}

// ── Output directory ─────────────────────────────────────────────────────────

func makeOutputDir(pkgName string, pid int, explicit string) (string, error) {
	if explicit != "" {
		if err := os.MkdirAll(explicit, 0o755); err != nil {
			return "", err
		}
		return explicit, nil
	}
	pkgName = sanitizeFilename(pkgName)
	cwd, _ := os.Getwd()
	candidates := []string{
		fmt.Sprintf("/data/data/%s/dump_%d", pkgName, pid),
		fmt.Sprintf("/data/local/tmp/dump_%d_%s", pid, pkgName),
		filepath.Join(cwd, fmt.Sprintf("dump_%d_%s", pid, pkgName)),
	}
	for _, d := range candidates {
		if err := os.MkdirAll(d, 0o777); err == nil {
			return d, nil
		}
	}
	logger.Error("output dir create failed", "pkg", pkgName, "pid", pid, "candidates", strings.Join(candidates, ","))
	return "", fmt.Errorf("cannot create output directory")
}

// ── Package name resolution ──────────────────────────────────────────────────

func resolvePackageName(pid int) string {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	if err != nil {
		logger.Warn("cmdline read failed", "pid", pid, "error", err)
		return fmt.Sprintf("pid_%d", pid)
	}
	// cmdline args are NUL-separated; take the first one.
	name := string(bytes.SplitN(data, []byte{0}, 2)[0])
	// Strip service suffix: com.app:service → com.app
	if idx := strings.IndexByte(name, ':'); idx != -1 {
		name = name[:idx]
	}
	if name == "" {
		return fmt.Sprintf("pid_%d", pid)
	}
	return name
}

// ── File & byte-size utilities ───────────────────────────────────────────────

var unsafeChars = regexp.MustCompile(`[^a-zA-Z0-9_\-\.]`)

func sanitizeFilename(name string) string {
	safe := unsafeChars.ReplaceAllString(strings.ReplaceAll(name, "/", "_"), "_")
	return strings.Trim(safe, "_")
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	// A saved maps file may already be the output's maps.txt. Do not
	// truncate it (or a hard link to it) while making the snapshot.
	srcInfo, err := in.Stat()
	if err != nil {
		return err
	}
	if dstInfo, err := os.Stat(dst); err == nil && os.SameFile(srcInfo, dstInfo) {
		return nil
	}
	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, in)
	return errors.Join(err, out.Close())
}

// ToByteSize renders a byte count as a short human string (e.g. "532 kB").
func ToByteSize(size uint64) string {
	if size == 0 {
		return "0 B"
	}
	units := []string{"B", "kB", "MB", "GB", "TB"}
	i := math.Floor(math.Log(float64(size)) / math.Log(1024))
	if int(i) >= len(units) {
		i = float64(len(units) - 1)
	}
	value := float64(size) / math.Pow(1024, i)
	formatted := strconv.FormatFloat(value, 'f', 2, 64)
	val, _ := strconv.ParseFloat(formatted, 64)
	return fmt.Sprintf("%g %s", val, units[int(i)])
}
