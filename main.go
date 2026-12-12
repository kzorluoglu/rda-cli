package main

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unicode/utf16"
)

const (
	exitInvalidArgs = 2
	exitBadArchive  = 3
	exitIO          = 4
	seed20          = uint32(0x000A2C2A)
	seed22          = uint32(0x71C71C71)
)

type cliError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

type failure struct {
	OK    bool     `json:"ok"`
	Error cliError `json:"error"`
}

func main() { os.Exit(run(os.Args[1:])) }

func run(args []string) int {
	if len(args) == 0 || args[0] == "help" || args[0] == "--help" || args[0] == "-h" {
		printHelp()
		return 0
	}
	command := strings.ToLower(args[0])
	if command != "inspect" && command != "list" && command != "extract" {
		writeError(exitInvalidArgs, "invalid_arguments", "unknown command: "+command)
		return exitInvalidArgs
	}
	archivePath, output, pattern := "", "", ""
	for i := 1; i < len(args); i++ {
		switch args[i] {
		case "--out", "-o":
			i++
			if i >= len(args) { writeError(exitInvalidArgs, "invalid_arguments", args[i-1]+" requires a directory"); return exitInvalidArgs }
			output = args[i]
		case "--pattern", "-p":
			i++
			if i >= len(args) { writeError(exitInvalidArgs, "invalid_arguments", args[i-1]+" requires a glob"); return exitInvalidArgs }
			pattern = args[i]
		case "--help", "-h":
			printHelp()
			return 0
		default:
			if strings.HasPrefix(args[i], "-") { writeError(exitInvalidArgs, "invalid_arguments", "unknown option: "+args[i]); return exitInvalidArgs }
			if archivePath != "" { writeError(exitInvalidArgs, "invalid_arguments", command+" accepts one archive path"); return exitInvalidArgs }
			archivePath = args[i]
		}
	}
	if archivePath == "" {
		writeError(exitInvalidArgs, "invalid_arguments", command+" requires exactly one archive path")
		return exitInvalidArgs
	}
	if command == "extract" && output == "" {
		writeError(exitInvalidArgs, "invalid_arguments", "extract requires --out <directory>")
		return exitInvalidArgs
	}
	archive, err := openArchive(archivePath)
	if err != nil {
		var bad *archiveError
		if errors.As(err, &bad) {
			writeError(exitBadArchive, "invalid_archive", err.Error())
			return exitBadArchive
		}
		writeError(exitIO, "io_error", err.Error())
		return exitIO
	}
	defer archive.file.Close()
	switch command {
	case "inspect":
		return inspect(archive)
	case "list":
		return list(archive, pattern)
	case "extract":
		return extract(archive, output, pattern)
	}
	return 0
}

func printHelp() {
	fmt.Println(`rda-cli: inspect and extract Anno RDA archives

Usage:
  rda-cli inspect <archive.rda>
  rda-cli list <archive.rda> [--pattern <glob>]
  rda-cli extract <archive.rda> --out <directory> [--pattern <glob>]

Output is JSON or JSON Lines. Errors are JSON on stderr.`)
}

func writeError(code int, kind, message string) {
	_ = json.NewEncoder(os.Stderr).Encode(failure{OK: false, Error: cliError{Code: kind, Message: message}})
}

func writeJSON(v any) error { return json.NewEncoder(os.Stdout).Encode(v) }

type archiveError struct{ message string }

func (e *archiveError) Error() string { return e.message }
func badArchive(format string, args ...any) error {
	return &archiveError{message: fmt.Sprintf(format, args...)}
}

type archive struct {
	path    string
	version string
	file    *os.File
	entries []entry
	blocks  []blockSummary
}

type entry struct {
	ID             int       `json:"-"`
	Path           string    `json:"path"`
	Offset         uint64    `json:"-"`
	Size           uint64    `json:"size"`
	CompressedSize uint64    `json:"compressedSize"`
	ModifiedUTC    time.Time `json:"modifiedUtc"`
	Compressed     bool      `json:"-"`
	Encrypted      bool      `json:"-"`
}

type blockSummary struct {
	Offset    uint64 `json:"offset"`
	Flags     uint32 `json:"flags"`
	FileCount uint32 `json:"fileCount"`
	Deleted   bool   `json:"deleted"`
}

func openArchive(filename string) (*archive, error) {
	full, err := filepath.Abs(filename)
	if err != nil {
		return nil, err
	}
	f, err := os.Open(full)
	if err != nil {
		return nil, err
	}
	a := &archive{path: full, file: f}
	if err := a.parse(); err != nil {
		f.Close()
		return nil, err
	}
	return a, nil
}

func (a *archive) parse() error {
	stat, err := a.file.Stat()
	if err != nil {
		return err
	}
	if stat.Size() < 2 {
		return badArchive("file is too short to be an RDA archive")
	}
	var prefix [2]byte
	if _, err := a.file.ReadAt(prefix[:], 0); err != nil {
		return badArchive("unable to read RDA signature: %v", err)
	}
	v20 := false
	var firstBlock uint64
	switch {
	case prefix[0] == 'R' && prefix[1] == 0:
		v20 = true
		a.version = "2.0"
		magic := make([]byte, len("Resource File V2.0")*2)
		if _, err := a.file.ReadAt(magic, 0); err != nil || string(utf16LEBytesToUTF8(magic)) != "Resource File V2.0" {
			return badArchive("invalid RDA v2.0 signature")
		}
		firstBlock, err = readUintAt(a.file, 18+1008, true)
	case prefix[0] == 'R' && prefix[1] == 'e':
		a.version = "2.2"
		magic := make([]byte, len("Resource File V2.2"))
		if _, err := a.file.ReadAt(magic, 0); err != nil || string(magic) != "Resource File V2.2" {
			return badArchive("invalid RDA v2.2 signature")
		}
		firstBlock, err = readUintAt(a.file, 18+766, false)
	default:
		return badArchive("unsupported RDA signature")
	}
	if err != nil {
		return badArchive("invalid RDA header: %v", err)
	}
	if firstBlock != 0 && firstBlock >= uint64(stat.Size()) {
		return badArchive("first block offset %d is outside the archive", firstBlock)
	}
	blockOffset := firstBlock
	seen := make(map[uint64]bool)
	for blockOffset != 0 {
		if blockOffset >= uint64(stat.Size()) {
			return badArchive("block offset %d is outside the archive", blockOffset)
		}
		if seen[blockOffset] {
			return badArchive("RDA block chain contains a loop at %d", blockOffset)
		}
		seen[blockOffset] = true
		flags, err := readU32At(a.file, blockOffset)
		if err != nil {
			return badArchive("truncated block header at %d", blockOffset)
		}
		count, err := readU32At(a.file, blockOffset+4)
		if err != nil {
			return badArchive("truncated block header at %d", blockOffset)
		}
		dirSize, e1 := readUintAt(a.file, blockOffset+8, v20)
		dirUncompressed, e2 := readUintAt(a.file, blockOffset+8+uint64Width(v20), v20)
		nextBlock, e3 := readUintAt(a.file, blockOffset+8+2*uint64Width(v20), v20)
		if e1 != nil || e2 != nil || e3 != nil {
			return badArchive("truncated block header at %d", blockOffset)
		}
		if flags&8 != 0 {
			a.blocks = append(a.blocks, blockSummary{Offset: blockOffset, Flags: flags, FileCount: count, Deleted: true})
			blockOffset = nextBlock
			continue
		}
		if flags&4 != 0 {
			return badArchive("memory-resident blocks are not supported yet (block at %d)", blockOffset)
		}
		if dirSize > blockOffset {
			return badArchive("directory offset underflows at block %d", blockOffset)
		}
		if dirSize > uint64(stat.Size()) || dirSize > uint64(^uint(0)>>1) {
			return badArchive("directory at block %d is too large", blockOffset)
		}
		directory := make([]byte, dirSize)
		if _, err := a.file.ReadAt(directory, int64(blockOffset-dirSize)); err != nil {
			return badArchive("truncated directory at block %d", blockOffset)
		}
		if flags&2 != 0 {
			seed := seed22
			if v20 { seed = seed20 }
			directory = decrypt(directory, seed)
		}
		if flags&1 != 0 {
			directory, err = inflate(directory, dirUncompressed)
			if err != nil {
				return badArchive("unable to decompress directory at block %d: %v", blockOffset, err)
			}
		}
		entrySize := uint64(560)
		if v20 { entrySize = 540 }
		if uint64(count)*entrySize != dirUncompressed || uint64(len(directory)) != dirUncompressed {
			return badArchive("directory size does not match entry count in block %d", blockOffset)
		}
		for i := uint32(0); i < count; i++ {
			base := uint64(i) * entrySize
			name := decodeFilename(directory[base : base+520])
			cursor := base + 520
			offset, _ := readUintBytes(directory, &cursor, v20)
			compressed, _ := readUintBytes(directory, &cursor, v20)
			size, _ := readUintBytes(directory, &cursor, v20)
			stamp, _ := readUintBytes(directory, &cursor, v20)
			_, _ = readUintBytes(directory, &cursor, v20) // reserved
			a.entries = append(a.entries, entry{ID: len(a.entries), Path: name, Offset: offset, Size: size, CompressedSize: compressed, ModifiedUTC: time.Unix(int64(stamp), 0).UTC(), Compressed: flags&1 != 0, Encrypted: flags&2 != 0})
		}
		a.blocks = append(a.blocks, blockSummary{Offset: blockOffset, Flags: flags, FileCount: count})
		blockOffset = nextBlock
	}
	return nil
}

func (a *archive) readEntry(e entry) ([]byte, error) {
	if e.CompressedSize > uint64(^uint(0)>>1) || e.Offset > uint64(^uint64(0)>>1) {
		return nil, fmt.Errorf("archive member exceeds supported size")
	}
	data := make([]byte, int(e.CompressedSize))
	if _, err := a.file.ReadAt(data, int64(e.Offset)); err != nil {
		return nil, fmt.Errorf("reading %s: %w", e.Path, err)
	}
	if e.Encrypted {
		seed := seed22
		if a.version == "2.0" { seed = seed20 }
		data = decrypt(data, seed)
	}
	if e.Compressed {
		var err error
		data, err = inflate(data, e.Size)
		if err != nil { return nil, fmt.Errorf("decompressing %s: %w", e.Path, err) }
	}
	if uint64(len(data)) != e.Size { return nil, fmt.Errorf("unexpected size for %s: got %d, expected %d", e.Path, len(data), e.Size) }
	return data, nil
}

func inspect(a *archive) int {
	if err := writeJSON(map[string]any{"ok": true, "command": "inspect", "archive": a.path, "version": a.version, "fileCount": len(a.entries), "blockCount": len(a.blocks), "blocks": a.blocks, "features": []string{"inspect", "list", "extract", "compressed-blocks", "encrypted-blocks"}}); err != nil {
		writeError(exitIO, "io_error", err.Error()); return exitIO
	}
	return 0
}

func list(a *archive, pattern string) int {
	enc := json.NewEncoder(os.Stdout)
	count := 0
	for _, e := range a.entries {
		if matches(e.Path, pattern) {
			if err := enc.Encode(e); err != nil { writeError(exitIO, "io_error", err.Error()); return exitIO }
			count++
		}
	}
	_ = json.NewEncoder(os.Stderr).Encode(map[string]any{"ok": true, "command": "list", "count": count})
	return 0
}

func extract(a *archive, output, pattern string) int {
	root, err := filepath.Abs(output)
	if err != nil { writeError(exitIO, "io_error", err.Error()); return exitIO }
	if err := os.MkdirAll(root, 0755); err != nil { writeError(exitIO, "io_error", err.Error()); return exitIO }
	rootPrefix := root
	if !strings.HasSuffix(rootPrefix, string(os.PathSeparator)) {
		rootPrefix += string(os.PathSeparator)
	}
	files := make([]string, 0)
	for _, e := range a.entries {
		if !matches(e.Path, pattern) { continue }
		relative := filepath.FromSlash(strings.ReplaceAll(e.Path, `\`, "/"))
		if filepath.IsAbs(relative) || filepath.VolumeName(relative) != "" { writeError(exitBadArchive, "invalid_archive", "absolute archive path: "+e.Path); return exitBadArchive }
		dest := filepath.Clean(filepath.Join(root, relative))
		if dest == root || !strings.HasPrefix(strings.ToLower(dest), strings.ToLower(rootPrefix)) {
			writeError(exitBadArchive, "invalid_archive", "archive path escapes output directory: "+e.Path); return exitBadArchive
		}
		if err := rejectSymlinkComponents(root, filepath.Dir(dest)); err != nil { writeError(exitBadArchive, "invalid_archive", err.Error()); return exitBadArchive }
		data, err := a.readEntry(e)
		if err != nil { writeError(exitBadArchive, "invalid_archive", err.Error()); return exitBadArchive }
		if err := os.MkdirAll(filepath.Dir(dest), 0755); err != nil { writeError(exitIO, "io_error", err.Error()); return exitIO }
		if err := rejectSymlinkComponents(root, filepath.Dir(dest)); err != nil { writeError(exitBadArchive, "invalid_archive", err.Error()); return exitBadArchive }
		if err := os.WriteFile(dest, data, 0644); err != nil { writeError(exitIO, "io_error", err.Error()); return exitIO }
		if !e.ModifiedUTC.IsZero() { _ = os.Chtimes(dest, e.ModifiedUTC, e.ModifiedUTC) }
		files = append(files, e.Path)
	}
	_ = writeJSON(map[string]any{"ok": true, "command": "extract", "archive": a.path, "output": root, "count": len(files), "files": files})
	return 0
}

func rejectSymlinkComponents(root, parent string) error {
	rel, err := filepath.Rel(root, parent)
	if err != nil { return err }
	current := root
	for _, component := range strings.Split(rel, string(os.PathSeparator)) {
		if component == "." || component == "" { continue }
		current = filepath.Join(current, component)
		info, err := os.Lstat(current)
		if os.IsNotExist(err) { continue }
		if err != nil { return err }
		if info.Mode()&os.ModeSymlink != 0 { return fmt.Errorf("refusing to extract through symlink: %s", current) }
	}
	return nil
}

func matches(name, glob string) bool {
	if glob == "" { return true }
	name = strings.ReplaceAll(name, `\`, "/")
	glob = strings.ReplaceAll(glob, `\`, "/")
	if strings.HasPrefix(glob, "**/") { glob = strings.TrimPrefix(glob, "**/") }
	if strings.Contains(glob, "**") {
		pattern := regexp.QuoteMeta(glob)
		pattern = strings.ReplaceAll(pattern, `\*\*`, ".*")
		pattern = strings.ReplaceAll(pattern, `\*`, "[^/]*")
		pattern = strings.ReplaceAll(pattern, `\?`, ".")
		ok, _ := regexp.MatchString("(?i)^"+pattern+"$", name)
		return ok
	}
	if strings.Contains(glob, "/") { ok, _ := path.Match(glob, name); return ok }
	for _, part := range strings.Split(name, "/") { ok, _ := path.Match(glob, part); if ok { return true } }
	return false
}

func readUintAt(f *os.File, offset uint64, v20 bool) (uint64, error) {
	width := uint64Width(v20)
	buf := make([]byte, width)
	if offset > uint64(^uint64(0)>>1) { return 0, fmt.Errorf("offset out of range") }
	if _, err := f.ReadAt(buf, int64(offset)); err != nil { return 0, err }
	if v20 { return uint64(binary.LittleEndian.Uint32(buf)), nil }
	return binary.LittleEndian.Uint64(buf), nil
}

func readU32At(f *os.File, offset uint64) (uint32, error) {
	var buf [4]byte
	if offset > uint64(^uint64(0)>>1) { return 0, fmt.Errorf("offset out of range") }
	_, err := f.ReadAt(buf[:], int64(offset))
	return binary.LittleEndian.Uint32(buf[:]), err
}

func uint64Width(v20 bool) uint64 { if v20 { return 4 }; return 8 }

func readUintBytes(data []byte, cursor *uint64, v20 bool) (uint64, error) {
	width := uint64Width(v20)
	if *cursor+width > uint64(len(data)) { return 0, io.ErrUnexpectedEOF }
	var result uint64
	if v20 { result = uint64(binary.LittleEndian.Uint32(data[*cursor : *cursor+4])) } else { result = binary.LittleEndian.Uint64(data[*cursor : *cursor+8]) }
	*cursor += width
	return result, nil
}

func decodeFilename(data []byte) string {
	units := make([]uint16, 0, len(data)/2)
	for i := 0; i+1 < len(data); i += 2 {
		v := binary.LittleEndian.Uint16(data[i : i+2])
		if v == 0 { break }
		units = append(units, v)
	}
	return string(utf16.Decode(units))
}

func utf16LEBytesToUTF8(data []byte) []byte {
	units := make([]uint16, 0, len(data)/2)
	for i := 0; i+1 < len(data); i += 2 { units = append(units, binary.LittleEndian.Uint16(data[i:i+2])) }
	return []byte(string(utf16.Decode(units)))
}

func decrypt(input []byte, seed uint32) []byte {
	output := append([]byte(nil), input...)
	state := seed
	for i := 0; i+1 < len(output); i += 2 {
		state = state*214013 + 2531011
		key := uint16((state >> 16) & 0x7fff)
		value := binary.LittleEndian.Uint16(output[i:i+2]) ^ key
		binary.LittleEndian.PutUint16(output[i:i+2], value)
	}
	return output
}

func inflate(input []byte, expected uint64) ([]byte, error) {
	if expected > uint64(^uint(0)>>1) { return nil, fmt.Errorf("uncompressed member exceeds supported size") }
	r, err := zlib.NewReader(bytes.NewReader(input))
	if err != nil { return nil, err }
	defer r.Close()
	limited := io.LimitReader(r, int64(expected)+1)
	data, err := io.ReadAll(limited)
	if err != nil { return nil, err }
	if uint64(len(data)) != expected { return nil, fmt.Errorf("decompressed length mismatch: got %d, expected %d", len(data), expected) }
	return data, nil
}
