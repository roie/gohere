package runner

import (
	"bytes"
	"strings"
	"sync"
	"testing"
)

func TestStreamAndScanDrainsOversizedLines(t *testing.T) {
	for _, trailingNewline := range []bool{false, true} {
		t.Run(map[bool]string{false: "unterminated", true: "terminated"}[trailingNewline], func(t *testing.T) {
			input := strings.Repeat("x", 2*1024*1024) + "\nhttp://localhost:43123/\n" + strings.Repeat("y", 2*1024*1024)
			if trailingNewline {
				input += "\n"
			}
			var output bytes.Buffer
			detected := make(chan int, 1)
			var wg sync.WaitGroup
			wg.Add(1)
			streamAndScan(strings.NewReader(input), &output, detected, &wg)
			wg.Wait()
			if !bytes.Equal(output.Bytes(), []byte(input)) {
				t.Fatalf("forwarded %d bytes, want %d", output.Len(), len(input))
			}
			select {
			case port := <-detected:
				if port != 43123 {
					t.Fatalf("port=%d", port)
				}
			default:
				t.Fatal("URL after oversized line was not detected")
			}
		})
	}
}
