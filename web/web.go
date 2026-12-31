// Package web provides the main web server implementation for the 3x-ui panel,
// including HTTP/HTTPS serving, routing, templates, and background job scheduling.
package web

import (
	"context"
	"embed"
	"github.com/gin-gonic/gin"
	"github.com/mhsanaei/3x-ui/v2/web/controller"
	"github.com/mhsanaei/3x-ui/v2/web/service"
	"github.com/mhsanaei/3x-ui/v2/web/websocket"
	"github.com/robfig/cron/v3"
	"html/template"
	"io/fs"
	"net"
	"net/http"
	"os"
	"time"
)

//go:embed assets
var assetsFS embed.FS

//go:embed html/*
var htmlFS embed.FS

//go:embed translation/*
var i18nFS embed.FS

var startTime = time.Now()

type wrapAssetsFS struct {
	embed.FS
}

func (f *wrapAssetsFS) Open(name string) (fs.File, error) {
	file, err := f.FS.Open("assets/" + name)
	if err != nil {
		return nil, err
	}
	return &wrapAssetsFile{
		File: file,
	}, nil
}

type wrapAssetsFile struct {
	fs.File
}

func (f *wrapAssetsFile) Stat() (fs.FileInfo, error) {
	info, err := f.File.Stat()
	if err != nil {
		return nil, err
	}
	return &wrapAssetsFileInfo{
		FileInfo: info,
	}, nil
}

type wrapAssetsFileInfo struct {
	fs.FileInfo
}

func (f *wrapAssetsFileInfo) ModTime() time.Time {
	return startTime
}

// noDirectoryFS refuses to open directories (L-21). http.FileServer
// answers a directory without an index.html with a generated listing
// of everything under it; the panel's assets are public files, but
// there is no reason to enumerate them, and a listing response also
// confirms the panel's presence and version layout to a scanner.
// Files open exactly as before.
type noDirectoryFS struct {
	fsys fs.FS
}

func (f noDirectoryFS) Open(name string) (fs.File, error) {
	file, err := f.fsys.Open(name)
	if err != nil {
		return nil, err
	}
	info, err := file.Stat()
	if err != nil {
		file.Close()
		return nil, err
	}
	if info.IsDir() {
		file.Close()
		return nil, fs.ErrNotExist
	}
	return file, nil
}

// EmbeddedHTML returns the embedded HTML templates filesystem for reuse by other servers.
func EmbeddedHTML() embed.FS {
	return htmlFS
}

// EmbeddedAssets returns the embedded assets filesystem for reuse by other servers.
func EmbeddedAssets() embed.FS {
	return assetsFS
}

// Server represents the main web server for the 3x-ui panel with controllers, services, and scheduled jobs.
type Server struct {
	httpServer *http.Server
	listener   net.Listener

	index *controller.IndexController
	panel *controller.XUIController
	api   *controller.APIController
	ws    *controller.WebSocketController

	xrayService      service.XrayService
	settingService   service.SettingService
	customGeoService *service.CustomGeoService

	wsHub *websocket.Hub

	cron *cron.Cron

	ctx    context.Context
	cancel context.CancelFunc
}

// NewServer creates a new web server instance with a cancellable context.
func NewServer() *Server {
	ctx, cancel := context.WithCancel(context.Background())
	return &Server{
		ctx:    ctx,
		cancel: cancel,
	}
}

// getHtmlFiles walks the local `web/html` directory and returns a list of
// template file paths. Used only in debug/development mode.
func (s *Server) getHtmlFiles() ([]string, error) {
	files := make([]string, 0)
	dir, _ := os.Getwd()
	err := fs.WalkDir(os.DirFS(dir), "web/html", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		files = append(files, path)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return files, nil
}

// getHtmlTemplate parses embedded HTML templates from the bundled `htmlFS`
// using the provided template function map and returns the resulting
// template set for production usage.
func (s *Server) getHtmlTemplate(funcMap template.FuncMap) (*template.Template, error) {
	t := template.New("").Funcs(funcMap)
	err := fs.WalkDir(htmlFS, "html", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}

		if d.IsDir() {
			newT, err := t.ParseFS(htmlFS, path+"/*.html")
			if err != nil {
				// ignore
				return nil
			}
			t = newT
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return t, nil
}

// useSecureCookie decides whether the session cookie gets the Secure flag.
// Direct TLS (a certificate or key is configured) enables it automatically;
// the explicit webSecureCookie setting covers TLS terminated by a reverse
// proxy in front of the panel. X-Forwarded-Proto is never consulted here:
// any client can send that header, so it must not decide cookie security.
func useSecureCookie(certFile, keyFile string, secureCookie bool) bool {
	return certFile != "" || keyFile != "" || secureCookie
}

// maxRequestBodyBytes caps every request body the panel reads (M-1).
// Without a cap, an unauthenticated client could POST an unbounded
// body to /login: JSON binding reads it all into memory and multipart
// binding spills past 32 MiB to temp files, so disk and memory were
// both exhaustible by anyone who can reach the panel port. 32 MiB is
// far above any legitimate panel request — the largest is an inbound
// settings payload, a few MiB even with thousands of clients.
const maxRequestBodyBytes = 32 << 20

// bodyLimitMiddleware wraps the request body in a MaxBytesReader so
// handlers fail binding instead of consuming unbounded input. The
// one exception is database import: a real x-ui.db can exceed the
// global cap, and that handler already enforces its own larger limit
// (service.ImportDBMaxSize, 512 MiB) before reading. Exempting the
// exact import path keeps large legitimate imports working; the
// handler's own cap still bounds the unauthenticated surface (the
// route itself requires login).
func bodyLimitMiddleware(basePath string, limit int64) gin.HandlerFunc {
	importDBPath := basePath + "panel/api/server/importDB"
	return func(c *gin.Context) {
		if c.Request.Body != nil && c.Request.URL.Path != importDBPath {
			c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, limit)
		}
		// Bound slow-drip bodies (Slowloris): the size cap alone lets a
		// client hold a connection indefinitely trickling bytes.
		// WebSocket upgrades carry no body and set their own ping/pong
		// deadlines, so they are exempt; the large DB import gets a
		// proportionally longer window.
		if c.Request.Method != http.MethodGet && c.Request.Method != http.MethodHead {
			deadline := 60 * time.Second
			if c.Request.URL.Path == importDBPath {
				deadline = 10 * time.Minute
			}
			_ = http.NewResponseController(c.Writer).SetReadDeadline(time.Now().Add(deadline))
		}
		c.Next()
	}
}

// newPanelHTTPServer builds the panel's HTTP server with the M-1
// timeouts. ReadHeaderTimeout bounds Slowloris-style header dribble
// (and the TLS handshake in front of it); IdleTimeout reaps idle
// keep-alive connections; MaxHeaderBytes bounds header memory.
// ReadTimeout/WriteTimeout are deliberately NOT set: they would kill
// long-lived WebSocket connections (which carry their own ping/pong
// deadlines) and slow getDb downloads, and the request body is
// already bounded by bodyLimitMiddleware.
func newPanelHTTPServer(handler http.Handler) *http.Server {
	return &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}
}
