package main

import (
	"bytes"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"

	"gomemdump/pkg"
)

func main() {
	var version bool
	var pid int
	var err error

	flag.BoolVar(&version, "version", false, "Show version information")
	flag.Parse()

	if version {
		fmt.Println("gomemdump v0.1.0")
		os.Exit(0)
	}

	args := flag.Args()
	if len(args) < 1 {
		fmt.Fprintf(os.Stderr, "Usage: gomemdump <package_name_or_pid> [library_name_filter]\n")
		os.Exit(1)
	}

	pidOrName := args[0]
	libFilter := ""
	if len(args) > 1 {
		libFilter = args[1]
	}

	// Try parsing as PID first
	if pid, err = strconv.Atoi(pidOrName); err != nil {
		// Not a number, try resolving as package name using pidof
		pid, err = resolvePidof(pidOrName)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error: process '%s' not found: %v\n", pidOrName, err)
			os.Exit(1)
		}
	}

	if pid <= 0 {
		fmt.Fprintf(os.Stderr, "Error: invalid PID %d\n", pid)
		os.Exit(1)
	}

	gomemdump.DumpMem(pid, libFilter)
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

	// Fallback: search /proc directly if pidof fails or returns nothing (like on some Androids)
	// Iterate over /proc/[0-9]+/cmdline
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
		// cmdline is null-separated, get the first part (argv[0])
		procName := string(bytes.SplitN(cmdline, []byte{0}, 2)[0])
		if procName == name {
			return p, nil
		}
	}

	return 0, fmt.Errorf("process not found")
}
