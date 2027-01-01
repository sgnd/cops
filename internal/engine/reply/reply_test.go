package reply

import (
	"net/http"
	"strings"
	"testing"
)

func TestReadSaysWhetherTheBodyIsWhole(t *testing.T) {
	const ok = "HTTP/1.1 200 OK\r\n"
	long := strings.Repeat("a", 500)
	for _, tt := range []struct {
		name, answer string
		want         Cut
	}{
		{"whole", ok + "Content-Length: 5\r\n\r\nhello", Whole},
		{"whole, ends with the connection", ok + "\r\nhello", Whole},
		{"whole, in chunks", ok + "Transfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n", Whole},
		{"whole, after an interim answer", "HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\n" + ok + "Content-Length: 5\r\n\r\nhello", Whole},
		{"broken", ok + "Content-Length: 50\r\n\r\nhello", Broken},
		{"broken in chunks", ok + "Transfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n", Broken},
		{"too long", ok + "Content-Length: 500\r\n\r\n" + long, TooLong},
		{"too long, ends with the connection", ok + "\r\n" + long, TooLong},
		{"compressed", ok + "Content-Encoding: gzip\r\nContent-Length: 5\r\n\r\nhello", Compressed},
		{"compressed and too long", ok + "Content-Encoding: br\r\nContent-Length: 500\r\n\r\n" + long, Compressed},
		{"compressed, in capitals", ok + "Content-Encoding: X-GZIP\r\nContent-Length: 5\r\n\r\nhello", Compressed},
		{"compressed, in a list", ok + "Content-Encoding: identity, zstd\r\nContent-Length: 5\r\n\r\nhello", Compressed},
		{"compressed, in a second header", ok + "Content-Encoding: identity\r\nContent-Encoding: deflate\r\nContent-Length: 5\r\n\r\nhello", Compressed},
		{"a charset in the wrong header", ok + "Content-Encoding: utf-8\r\nContent-Length: 5\r\n\r\nhello", Whole},
		{"not compressed, and says so", ok + "Content-Encoding: Identity\r\nContent-Length: 5\r\n\r\nhello", Whole},
	} {
		t.Run(tt.name, func(t *testing.T) {
			req, err := http.NewRequest(http.MethodGet, "https://a.example/", nil)
			if err != nil {
				t.Fatal(err)
			}
			resp, body, cut, err := Read(strings.NewReader(tt.answer), req, 200)
			if err != nil || resp.StatusCode != http.StatusOK || cut != tt.want || len(body) == 0 {
				t.Errorf("cut = %d, %d bytes, %v; want %d", cut, len(body), err, tt.want)
			}
		})
	}
}

func TestRefusedNamesThePagesThatAreNotTheApplication(t *testing.T) {
	for status, want := range map[int]bool{
		200: false, 204: false, 301: false, 400: false, 404: false, 405: false,
		401: true, 403: true, 429: true, 500: true, 502: true, 503: true, 504: true,
	} {
		if got := Refused(status); got != want {
			t.Errorf("Refused(%d) = %v, want %v", status, got, want)
		}
	}
}
