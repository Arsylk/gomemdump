package main

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"
	"syscall"

	flag "github.com/spf13/pflag"

	"gomemdump/internal/logger"
	"gomemdump/pkg"
)

func main() {
	var (
		version   bool
		verbosity int
		dumpDex   bool
		mapsPath  string
		outputDir string
		pid       int
		err       error
	)

	flag.BoolVar(&version, "version", false, "show version information")
	flag.IntVarP(&verbosity, "verbose", "v", 1, "log verbosity: 0=warn, 1=info, 2+=debug")
	flag.BoolVar(&dumpDex, "dex", false, "include app DEX mappings, including classes*.dex mapped from APKs")
	flag.StringVar(&mapsPath, "maps", "", "saved maps file on this device (memory still comes from the live PID)")
	flag.StringVarP(&outputDir, "output", "o", "", "dump output directory")
	flag.Parse()

	logger.SetLevelFromVerbosity(verbosity)

	if version {
		fmt.Println("gomemdump v0.1.0")
		os.Exit(0)
	}

	args := flag.Args()
	if len(args) < 1 || len(args) > 2 {
		logger.Error("expected a target and optional library filter", "usage", "gomemdump <package_name_or_pid> [library_name_filter]")
		os.Exit(1)
	}

	pidOrName := args[0]
	libFilter := ""
	if len(args) > 1 {
		libFilter = args[1]
	}

	// try parsing as pid first
	if pid, err = strconv.Atoi(pidOrName); err != nil {
		// not a number, resolve as package name
		pid, err = resolvePidof(pidOrName)
		if err != nil {
			logger.Error("process not found", "name", pidOrName, "error", err)
			os.Exit(1)
		}
	}

	if pid <= 0 {
		logger.Error("invalid pid", "pid", pid)
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := gomemdump.DumpMemContext(ctx, pid, gomemdump.Options{
		LibFilter: libFilter,
		DumpDex:   dumpDex,
		MapsPath:  mapsPath,
		OutputDir: outputDir,
	}); err != nil {
		logger.Error("dump failed", "error", err)
		os.Exit(1)
	}
}

func resolvePidof(name string) (int, error) {
	// try pidof first
	cmd := exec.Command("pidof", name)
	out, err := cmd.Output()
	if err == nil {
		fields := strings.Fields(string(out))
		if len(fields) > 0 {
			return strconv.Atoi(fields[0])
		}
	}

	// fallback: search /proc directly (android pidof quirks)
	files, err := os.ReadDir("/proc")
	if err != nil {
		return 0, err
	}

	for _, f := range files {
		if !f.IsDir() {
			continue
		}
		p, err := strconv.Atoi(f.Name())
		if err != nil {
			continue
		}

		cmdline, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", p))
		if err != nil {
			continue
		}
		// cmdline is null-separated, take argv[0]
		procName := string(bytes.SplitN(cmdline, []byte{0}, 2)[0])
		if procName == name {
			return p, nil
		}
	}

	return 0, fmt.Errorf("process not found")
}
