package logger

import (
	"io"
	"os"
	"regexp"
	"strconv"
	"strings"

	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/log"
)

var (
	Logger *log.Logger
	styles *log.Styles
)

// androidInstallPathRe matches the obfuscated segments Android ≥9 inserts into
// /data/app install paths:
//
//	/data/app/~~<dir-hash>==/<pkg>-<install-hash>==/...
//
// Both base64-ish hashes rotate on every install, so they are replaced with a
// literal <hash> placeholder. Only the package name is captured.
var androidInstallPathRe = regexp.MustCompile(`/data/app/~~[^/]+==/([^/=]+)-[^/]+==/`)

// pathAccent renders the dim <hash> placeholder inside a normalised Android
// path. Kept as a package-level style so its ANSI sequence is constructed once.
var (
	pathAccent = lipgloss.NewStyle().Faint(true).Foreground(lipgloss.Color("#6c7086"))
	pathMain   = lipgloss.NewStyle().Foreground(lipgloss.Color("#a6e3a1"))
)

// renderAndroidPath collapses Android /data/app install hashes into a
// diff-friendly form with a dim <hash> placeholder so the reader can tell
// the path was rewritten. Output shape:
//
//	/data/app/<dim:"<hash>">/<pkg>/...
//
// Non-matching input is rendered with just the main path colour, so the
// function is safe to apply unconditionally to any `path` or `name` value.
func renderAndroidPath(s string) string {
	m := androidInstallPathRe.FindStringSubmatchIndex(s)
	if m == nil {
		return pathMain.Render(s)
	}
	prefix := s[:m[0]]
	pkg := s[m[2]:m[3]]
	suffix := s[m[1]:]

	var b strings.Builder
	b.WriteString(pathMain.Render(prefix + "/data/app/"))
	b.WriteString(pathAccent.Render("<hash>"))
	b.WriteString(pathMain.Render("/" + pkg + "/" + suffix))
	return b.String()
}

func init() {
	styles = log.DefaultStyles()

	styles.Levels[log.DebugLevel] = lipgloss.NewStyle().
		SetString("[?]").
		Foreground(lipgloss.Color("#6c7086"))
	styles.Levels[log.InfoLevel] = lipgloss.NewStyle().
		SetString("[+]").
		Foreground(lipgloss.Color("#74c7ec"))
	styles.Levels[log.WarnLevel] = lipgloss.NewStyle().
		SetString("[!]").
		Foreground(lipgloss.Color("#f9e2af"))
	styles.Levels[log.ErrorLevel] = lipgloss.NewStyle().
		SetString("[x]").
		Foreground(lipgloss.Color("#f38ba8"))

	styles.Key = lipgloss.NewStyle().Foreground(lipgloss.Color("#6c7086"))
	styles.Value = lipgloss.NewStyle().Foreground(lipgloss.Color("#b4befe"))

	hexTransform := func(s string) string {
		if n, err := strconv.ParseUint(s, 0, 64); err == nil {
			return "0x" + strconv.FormatUint(n, 16)
		}
		return s
	}

	for _, key := range []string{
		"addr", "base", "end", "from", "mmap_addr", "mmap_region",
		"offset", "paddr", "start", "vaddr",
		"start_addr", "end_addr",
	} {
		styles.Values[key] = lipgloss.NewStyle().
			Foreground(lipgloss.Color("#fab387")).
			Transform(hexTransform)
	}

	for _, key := range []string{
		"count", "decoded_count", "entries", "expected_count", "actual_count",
		"index", "memory_size", "file_size", "patched_count", "section_count",
		"size", "symbol_count", "total_size", "pid", "segments",
	} {
		styles.Values[key] = lipgloss.NewStyle().Foreground(lipgloss.Color("#CBA6F7"))
	}

	for _, key := range []string{"bind", "flags", "level", "reloc", "tag", "type", "perms"} {
		styles.Values[key] = lipgloss.NewStyle().Foreground(lipgloss.Color("#89b4fa")).Bold(true)
	}

	// Path styler relies entirely on its Transform for colouring so that the
	// dim hash accent embedded inside renderAndroidPath survives without being
	// overwritten by an outer Foreground.
	pathStyle := lipgloss.NewStyle().Transform(renderAndroidPath)
	for _, key := range []string{
		"name", "path", "runpath", "section", "symbol",
		"pkg", "output_dir", "maps_path", "input_path", "output_path",
	} {
		styles.Values[key] = pathStyle
	}

	Logger = log.NewWithOptions(os.Stdout, log.Options{
		ReportTimestamp: false,
		ReportCaller:    false,
	})
	Logger.SetLevel(log.InfoLevel)
	Logger.SetStyles(styles)
}

// SetOutput redirects logger output to w.
func SetOutput(w io.Writer) {
	Logger.SetOutput(w)
}

// SetLevelFromVerbosity maps a verbosity digit to a log level.
//
//	0 -> warn
//	1 -> info (default)
//	2+ -> debug
func SetLevelFromVerbosity(v int) {
	switch {
	case v <= 0:
		Logger.SetLevel(log.WarnLevel)
	case v == 1:
		Logger.SetLevel(log.InfoLevel)
	default:
		Logger.SetLevel(log.DebugLevel)
	}
}

func Debug(msg string, keyvals ...any) { Logger.Debug(msg, keyvals...) }
func Info(msg string, keyvals ...any)  { Logger.Info(msg, keyvals...) }
func Warn(msg string, keyvals ...any)  { Logger.Warn(msg, keyvals...) }
func Error(msg string, keyvals ...any) { Logger.Error(msg, keyvals...) }
