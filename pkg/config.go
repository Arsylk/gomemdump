package gomemdump

// Tuning knobs for the dumper pipeline.
const (
	DumpWorkers = 8
	ReadBufSize = 128 * 1024
	MaxDumpSize = 512 * 1024 * 1024
)

// Options controls dumper behavior. Zero value is valid and matches the
// default "native libs from the app" use case.
type Options struct {
	// LibFilter, when non-empty, keeps only segments whose path contains
	// this substring.
	LibFilter string

	// MapsPath optionally reads a saved device maps file instead of live maps.
	// Memory is always read from the specified live PID.
	MapsPath string

	// OutputDir overrides the automatically selected output directory.
	OutputDir string

	// DumpDex enables app-owned DEX mappings and directly mapped APK DEX
	// entries. Shared boot artifacts and install-time AOT bundles are skipped.
	DumpDex bool
}

// IsInMemRange accepts valid userspace mappings, including 32-bit processes.
func IsInMemRange(start, end uint64) bool {
	return start < end && end <= 1<<63-1
}
