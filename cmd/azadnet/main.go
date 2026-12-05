// Command azadnet is the AzadNet app: a local setup wizard + encrypted tunnel
// that relays traffic through your own Cloudflare Worker.
package main

import (
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"time"

	"github.com/idqcin842/azadnet/internal/server"
)

func main() {
	var (
		dataDir = flag.String("data", server.DataDir(), "data directory (tokens and keys, encrypted)")
		uiAddr  = flag.String("ui", "127.0.0.1:8787", "web UI listen address")
		open    = flag.Bool("open", true, "open the UI in the default browser")
		version = flag.Bool("version", false, "print version and exit")
	)
	flag.Parse()

	if *version {
		fmt.Println("azadnet", server.Version)
		return
	}

	logger := log.New(os.Stderr, "azadnet ", log.LstdFlags|log.Lmsgprefix)
	rt, err := server.NewRuntime(*dataDir, logger)
	if err != nil {
		logger.Fatalf("startup: %v", err)
	}

	ln, err := net.Listen("tcp", *uiAddr)
	if err != nil {
		logger.Fatalf("listen %s: %v", *uiAddr, err)
	}
	url := "http://" + ln.Addr().String() + "/"
	logger.Printf("AzadNet %s — UI at %s (data: %s)", server.Version, url, *dataDir)

	if *open {
		go func() {
			time.Sleep(400 * time.Millisecond)
			_ = openBrowser(url)
		}()
	}

	srv := &http.Server{
		Handler:           rt.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
		logger.Fatalf("serve: %v", err)
	}
}

func openBrowser(url string) error {
	switch runtime.GOOS {
	case "windows":
		return exec.Command("rundll32", "url.dll,FileProtocolHandler", url).Start()
	case "darwin":
		return exec.Command("open", url).Start()
	default:
		return exec.Command("xdg-open", url).Start()
	}
}
