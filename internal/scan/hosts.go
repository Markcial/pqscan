package scan

import (
	"bufio"
	"io"
	"strings"
)

// ParseHosts reads one host per line. Blank lines and lines whose first
// non-space character is # are ignored.
func ParseHosts(r io.Reader) ([]string, error) {
	sc := bufio.NewScanner(r)
	// Host lines are short. Raise the cap so a long comment cannot fail the scan.
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	var hosts []string
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		hosts = append(hosts, line)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return hosts, nil
}
