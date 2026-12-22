package fuzzer

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

const (
	// MaxPayloads is the most requests one attack may send.
	MaxPayloads = 100_000
	// maxPayloadBytes bounds the memory that payloads take together.
	maxPayloadBytes = 32 << 20
)

var errEnough = errors.New("payload limit reached")

// payloadList collects payloads up to a limit.
type payloadList struct {
	items []string
	bytes int
	limit int
}

func (l *payloadList) add(p string) error {
	if len(l.items) >= l.limit || l.bytes+len(p) > maxPayloadBytes {
		return errEnough
	}
	l.items = append(l.items, p)
	l.bytes += len(p)
	return nil
}

// ParsePayloads reads payloads, one per line. Empty lines are skipped, and
// these lines stand for others:
//
//	@file ~/words.txt    every line of a file
//	@range 1-500         numbers; 001-500 keeps the zeros, 0-500/10 sets a step
//	@empty               an empty payload
//
// more reports that there were more than limit; the first ones are returned.
func ParsePayloads(text string, limit int) (payloads []string, more bool, err error) {
	l := &payloadList{limit: min(max(limit, 1), MaxPayloads)}
	for line := range strings.Lines(text) {
		line = strings.TrimRight(line, "\r\n")
		name, arg, _ := strings.Cut(line, " ")
		arg = strings.TrimSpace(arg)
		switch {
		case line == "":
			continue
		case name == "@file":
			err = l.addFile(arg)
		case name == "@range":
			err = l.addRange(arg)
		case line == "@empty":
			err = l.add("")
		default:
			err = l.add(line)
		}
		if errors.Is(err, errEnough) {
			return l.items, true, nil
		}
		if err != nil {
			return nil, false, err
		}
	}
	if len(l.items) == 0 {
		return nil, false, errors.New("there are no payloads")
	}
	return l.items, false, nil
}

func (l *payloadList) addFile(path string) error {
	if rest, ok := strings.CutPrefix(path, "~/"); ok {
		home, err := os.UserHomeDir()
		if err != nil {
			return err
		}
		path = filepath.Join(home, rest)
	}
	st, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("payload file: %w", err)
	}
	if !st.Mode().IsRegular() { // reading a pipe or device may never end
		return fmt.Errorf("payload file %s is not a regular file", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("payload file: %w", err)
	}
	defer f.Close()
	sc := bufio.NewScanner(io.LimitReader(f, maxPayloadBytes*2))
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		if line := strings.TrimRight(sc.Text(), "\r"); line != "" {
			if err := l.add(line); err != nil {
				return err
			}
		}
	}
	if err := sc.Err(); err != nil {
		return fmt.Errorf("payload file %s: %w", path, err)
	}
	return nil
}

func (l *payloadList) addRange(arg string) error {
	bad := fmt.Errorf("range %q must look like 1-500 or 0-500/10", arg)
	bounds, stepText, hasStep := strings.Cut(arg, "/")
	first, last, ok := strings.Cut(bounds, "-")
	from, err1 := strconv.ParseUint(strings.TrimSpace(first), 10, 63)
	to, err2 := strconv.ParseUint(strings.TrimSpace(last), 10, 63)
	step := uint64(1)
	var err3 error
	if hasStep {
		step, err3 = strconv.ParseUint(strings.TrimSpace(stepText), 10, 63)
	}
	if !ok || err1 != nil || err2 != nil || err3 != nil || step == 0 || from > to {
		return bad
	}
	width := 0
	if first = strings.TrimSpace(first); len(first) > 1 && first[0] == '0' {
		width = len(first)
	}
	for n := from; ; n += step {
		if err := l.add(fmt.Sprintf("%0*d", width, n)); err != nil {
			return err
		}
		if to-n < step {
			return nil
		}
	}
}
