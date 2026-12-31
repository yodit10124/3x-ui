package web

import (
	"github.com/gin-contrib/gzip"
	"github.com/gin-contrib/sessions"
	"github.com/gin-contrib/sessions/cookie"
	"github.com/gin-gonic/gin"
	"github.com/mhsanaei/3x-ui/v2/config"
	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/mhsanaei/3x-ui/v2/web/controller"
	"github.com/mhsanaei/3x-ui/v2/web/job"
	"github.com/mhsanaei/3x-ui/v2/web/locale"
	"github.com/mhsanaei/3x-ui/v2/web/middleware"
	"github.com/mhsanaei/3x-ui/v2/web/session"
	"github.com/mhsanaei/3x-ui/v2/web/websocket"
	"github.com/robfig/cron/v3"
	"html/template"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

// initRouter initializes Gin, registers middleware, templates, static
// assets, controllers and returns the configured engine.
func (s *Server) initRouter() (*gin.Engine, error) {
	if config.IsDebug() {
		gin.SetMode(gin.DebugMode)
	} else {
		gin.DefaultWriter = io.Discard
		gin.DefaultErrorWriter = io.Discard
		gin.SetMode(gin.ReleaseMode)
	}

	engine := gin.Default()

	webDomain, err := s.settingService.GetWebDomain()
	if err != nil {
		return nil, err
	}

	// Whether the panel is served over HTTPS, which decides the Secure
	// flag on the session cookie and the HSTS header:
	//   - direct TLS: a certificate/key is configured (same condition as
	//     Start(), which fails the boot if the cert cannot load);
	//   - proxied TLS: the operator explicitly set webSecureCookie, for
	//     deployments where a reverse proxy terminates TLS and the panel
	//     itself serves plain HTTP.
	// Deliberately NOT derived from X-Forwarded-Proto: any client can
	// send that header, so it must never decide cookie security.
	certFile, err := s.settingService.GetCertFile()
	if err != nil {
		return nil, err
	}
	keyFile, err := s.settingService.GetKeyFile()
	if err != nil {
		return nil, err
	}
	secureCookie, err := s.settingService.GetSecureCookie()
	if err != nil {
		return nil, err
	}
	https := useSecureCookie(certFile, keyFile, secureCookie)
	hstsMaxAge, err := s.settingService.GetHSTSMaxAge()
	if err != nil {
		return nil, err
	}

	// H3/L3: always on, independent of whether a web domain is configured.
	engine.Use(middleware.SecurityHeadersMiddleware(hstsMaxAge, https))
	engine.Use(middleware.CSRFMiddleware())
	if webDomain != "" {
		engine.Use(middleware.DomainValidatorMiddleware(webDomain))
	}

	secret, err := s.settingService.GetSecret()
	if err != nil {
		return nil, err
	}

	basePath, err := s.settingService.GetBasePath()
	if err != nil {
		return nil, err
	}
	engine.Use(gzip.Gzip(gzip.DefaultCompression))
	engine.Use(bodyLimitMiddleware(basePath, maxRequestBodyBytes))
	assetsBasePath := basePath + "assets/"

	store := cookie.NewStore(secret)
	// Configure default session cookie options, including expiration (MaxAge).
	// Secure is set whenever the panel is served over HTTPS (direct TLS or
	// explicitly configured proxy TLS) and recorded in the session package
	// so logout deletes the cookie with the same attributes.
	sessionOptions := sessions.Options{
		Path:     basePath,
		HttpOnly: true,
		Secure:   https,
		SameSite: http.SameSiteLaxMode,
	}
	session.SetSecureCookie(https)
	if sessionMaxAge, err := s.settingService.GetSessionMaxAge(); err == nil && sessionMaxAge > 0 {
		sessionOptions.MaxAge = sessionMaxAge * 60 // minutes -> seconds
		// The server-side session rows expire with the cookie, so a
		// stolen cookie cannot outlive the lifetime the operator set.
		session.SetSessionMaxAge(sessionMaxAge)
	}
	store.Options(sessionOptions)
	engine.Use(sessions.Sessions("3x-ui", store))
	engine.Use(func(c *gin.Context) {
		c.Set("base_path", basePath)
	})
	engine.Use(func(c *gin.Context) {
		uri := c.Request.RequestURI
		if strings.HasPrefix(uri, assetsBasePath) {
			c.Header("Cache-Control", "max-age=31536000")
		}
	})

	// init i18n
	err = locale.InitLocalizer(i18nFS)
	if err != nil {
		return nil, err
	}

	// Apply locale middleware for i18n
	i18nWebFunc := func(key string, params ...string) string {
		return locale.I18n(locale.Web, key, params...)
	}
	// Register template functions before loading templates
	funcMap := template.FuncMap{
		"i18n": i18nWebFunc,
	}
	engine.SetFuncMap(funcMap)
	engine.Use(locale.LocalizerMiddleware())

	// set static files and template
	if config.IsDebug() {
		// for development
		files, err := s.getHtmlFiles()
		if err != nil {
			return nil, err
		}
		// Use the registered func map with the loaded templates
		engine.LoadHTMLFiles(files...)
		engine.StaticFS(basePath+"assets", http.FS(noDirectoryFS{os.DirFS("web/assets")}))
	} else {
		// for production
		template, err := s.getHtmlTemplate(funcMap)
		if err != nil {
			return nil, err
		}
		engine.SetHTMLTemplate(template)
		engine.StaticFS(basePath+"assets", http.FS(noDirectoryFS{&wrapAssetsFS{FS: assetsFS}}))
	}

	// Apply the redirect middleware (`/xui` to `/panel`)
	engine.Use(middleware.RedirectMiddleware(basePath))

	g := engine.Group(basePath)
	// Login, logout, management pages and sensitive APIs must never
	// be cached by browsers or intermediate proxies (see
	// middleware.NoStoreMiddleware). Static assets are served outside
	// this group and keep their own caching.
	g.Use(middleware.NoStoreMiddleware())

	s.index = controller.NewIndexController(g)
	s.panel = controller.NewXUIController(g)
	s.api = controller.NewAPIController(g, s.customGeoService)

	// Initialize WebSocket hub
	s.wsHub = websocket.NewHub()
	// The hub sweeps live connections against their server-side
	// sessions, so a connection outlives neither its login session
	// (expiry) nor a password change or user deletion by more than one
	// sweep interval. Logout closes its connections immediately instead.
	s.wsHub.SetSessionValidator(session.ValidateSessionID)
	s.wsHub.Start()

	// Initialize WebSocket controller
	s.ws = controller.NewWebSocketController(s.wsHub, func() []string {
		origins, _ := s.settingService.GetWSTrustedOrigins()
		return origins
	})
	// Register WebSocket route with basePath (g already has basePath prefix)
	g.GET("/ws", s.ws.HandleWebSocket)

	// Chrome DevTools endpoint for debugging web apps
	engine.GET("/.well-known/appspecific/com.chrome.devtools.json", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{})
	})

	// Add a catch-all route to handle undefined paths and return 404
	engine.NoRoute(func(c *gin.Context) {
		c.AbortWithStatus(http.StatusNotFound)
	})

	return engine, nil
}

// startTask schedules background jobs (Xray checks, traffic jobs, cron
// jobs) which the panel relies on for periodic maintenance and monitoring.
func (s *Server) startTask() {
	s.customGeoService.EnsureOnStartup()
	err := s.xrayService.RestartXray(true)
	if err != nil {
		logger.Warning("start xray failed:", err)
	}
	// Check whether xray is running every second
	s.cron.AddJob("@every 1s", job.NewCheckXrayRunningJob())

	// Check if xray needs to be restarted every 30 seconds
	s.cron.AddFunc("@every 30s", func() {
		if s.xrayService.IsNeedRestartAndSetFalse() {
			err := s.xrayService.RestartXray(false)
			if err != nil {
				logger.Error("restart xray failed:", err)
			}
		}
	})

	go func() {
		time.Sleep(time.Second * 5)
		// Statistics every 10 seconds, start the delay for 5 seconds for the first time, and staggered with the time to restart xray
		// SkipIfStillRunning: a slow traffic collection (e.g. a stuck
		// external report POST) must not pile up overlapping runs.
		s.cron.AddJob("@every 10s", cron.NewChain(cron.SkipIfStillRunning(cron.DiscardLogger)).Then(job.NewXrayTrafficJob()))
	}()

	// check client ips from log file every 10 sec
	s.cron.AddJob("@every 10s", job.NewCheckClientIpJob())

	// check client ips from log file every day
	s.cron.AddJob("@daily", job.NewClearLogsJob())

	// Inbound traffic reset jobs
	// Run every hour
	s.cron.AddJob("@hourly", job.NewPeriodicTrafficResetJob("hourly"))
	// Run once a day, midnight
	s.cron.AddJob("@daily", job.NewPeriodicTrafficResetJob("daily"))
	// Run once a week, midnight between Sat/Sun
	s.cron.AddJob("@weekly", job.NewPeriodicTrafficResetJob("weekly"))
	// Run once a month, midnight, first of month
	s.cron.AddJob("@monthly", job.NewPeriodicTrafficResetJob("monthly"))

	// LDAP sync scheduling
	if ldapEnabled, _ := s.settingService.GetLdapEnable(); ldapEnabled {
		runtime, err := s.settingService.GetLdapSyncCron()
		if err != nil || runtime == "" {
			runtime = "@every 1m"
		}
		j := job.NewLdapSyncJob()
		// job has zero-value services with method receivers that read settings on demand
		s.cron.AddJob(runtime, j)
	}

}
