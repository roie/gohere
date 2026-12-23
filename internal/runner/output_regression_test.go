package runner

import (
	"bytes"
	"io"
	"os"
	"strings"
	"testing"
	"time"
)

func streamAndScan(r io.Reader, w io.Writer, reportPort func(int)) {
	scanner := &outputScanner{target: w, report: reportPort}
	_, _ = io.Copy(scanner, r)
	scanner.finishLine()
}

type slowOutput struct{ bytes.Buffer }

func (w *slowOutput) Write(b []byte) (int, error) {
	if w.Len() == 0 {
		time.Sleep(300 * time.Millisecond)
	}
	return w.Buffer.Write(b)
}

func TestRunnerDrainsOutputAfterExit(t *testing.T) {
	const prefix = "begin\n"
	tail := strings.Repeat("last diagnostic\n", 100)
	payload := prefix + tail
	if os.Getenv("GOHERE_OUTPUT_HELPER") == "1" {
		os.Stdout.WriteString(prefix)
		os.Stderr.WriteString(prefix)
		time.Sleep(50 * time.Millisecond)
		os.Stdout.WriteString(tail)
		os.Stderr.WriteString(tail)
		os.Exit(0)
	}
	var stdout, stderr slowOutput
	result, err := Launch(t.Context(), Config{Command: []string{os.Args[0], "-test.run=^TestRunnerDrainsOutputAfterExit$"}, Env: append(os.Environ(), "GOHERE_OUTPUT_HELPER=1"), Stdout: &stdout, Stderr: &stderr})
	if err != nil {
		t.Fatal(err)
	}
	if err := result.Wait(); err != nil {
		t.Fatal(err)
	}
	if stdout.String() != payload || stderr.String() != payload {
		t.Fatalf("output lengths %d/%d, want %d each", stdout.Len(), stderr.Len(), len(payload))
	}
}

func TestStreamAndScanDrainsOversizedLines(t *testing.T) {
	for _, trailingNewline := range []bool{false, true} {
		t.Run(map[bool]string{false: "unterminated", true: "terminated"}[trailingNewline], func(t *testing.T) {
			input := strings.Repeat("x", 2*1024*1024) + "\nhttp://localhost:43123/\n" + strings.Repeat("y", 2*1024*1024)
			if trailingNewline {
				input += "\n"
			}
			var output bytes.Buffer
			detected := make(chan int, 1)
			streamAndScan(strings.NewReader(input), &output, func(port int) { detected <- port })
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
