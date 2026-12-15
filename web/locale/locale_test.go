package locale

import (
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/logger"

	"github.com/gin-gonic/gin"
	"github.com/nicksnyder/go-i18n/v2/i18n"
	"github.com/op/go-logging"
)

// TestMain installs a two-language bundle so the middleware tests do
// not depend on the embedded translation files.
func TestMain(m *testing.M) {
	// I18n logs on invalid type / failed lookup; without an
	// initialized logger those paths panic.
	dir, err := os.MkdirTemp("", "locale-test-log")
	if err != nil {
		panic(err)
	}
	defer os.RemoveAll(dir)
	os.Setenv("XUI_LOG_FOLDER", dir)
	logger.InitLogger(logging.ERROR)
	bundle := newBundle()
	for path, content := range map[string]string{
		"translate.en_US.toml": "\"hello\" = \"Hello\"\n",
		"translate.zh_CN.toml": "\"hello\" = \"你好\"\n",
	} {
		if _, err := bundle.ParseMessageFileBytes([]byte(content), path); err != nil {
			panic(err)
		}
	}
	bundleMu.Lock()
	i18nBundle = bundle
	bundleMu.Unlock()
	os.Exit(m.Run())
}

// requestI18n runs the middleware for one request with the given lang
// cookie and returns the per-request I18n function from the context,
// resolved exactly the way controller.I18nWeb resolves it.
func requestI18n(t *testing.T, lang string) func(i18nType I18nType, key string, keyParams ...string) string {
	t.Helper()
	gin.SetMode(gin.TestMode)
	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = httptest.NewRequest(http.MethodGet, "/", nil)
	c.Request.AddCookie(&http.Cookie{Name: "lang", Value: lang})
	LocalizerMiddleware()(c)
	anyfunc, ok := c.Get("I18n")
	if !ok {
		t.Fatal("middleware did not set I18n in context")
	}
	fn, ok := anyfunc.(func(i18nType I18nType, key string, keyParams ...string) string)
	if !ok {
		t.Fatalf("I18n context value has type %T, want the signature controller.I18nWeb asserts", anyfunc)
	}
	return fn
}

// TestLocalizerMiddlewarePerRequest (L-18): each request's I18n
// closure must render its own language even after another request in
// a different language ran in between — the old package global made
// the first closure's language change under it.
func TestLocalizerMiddlewarePerRequest(t *testing.T) {
	en := requestI18n(t, "en-US")
	zh := requestI18n(t, "zh-CN")
	if got := en(Web, "hello"); got != "Hello" {
		t.Fatalf("en request rendered %q, want Hello", got)
	}
	if got := zh(Web, "hello"); got != "你好" {
		t.Fatalf("zh request rendered %q, want 你好", got)
	}
	// Again after both ran: neither closure may have drifted.
	if got := en(Web, "hello"); got != "Hello" {
		t.Fatalf("en request rendered %q after zh request, want Hello", got)
	}
}

// TestLocalizerMiddlewareConcurrent hammers the middleware and both
// I18n paths from many goroutines; run with -race it guards the
// L-18 data race on the old global (and the lazy bundle init).
func TestLocalizerMiddlewareConcurrent(t *testing.T) {
	gin.SetMode(gin.TestMode)
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		lang, want := "en-US", "Hello"
		if i%2 == 1 {
			lang, want = "zh-CN", "你好"
		}
		wg.Add(1)
		go func(lang, want string) {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				rec := httptest.NewRecorder()
				c, _ := gin.CreateTestContext(rec)
				c.Request = httptest.NewRequest(http.MethodGet, "/", nil)
				c.Request.AddCookie(&http.Cookie{Name: "lang", Value: lang})
				LocalizerMiddleware()(c)
				anyfunc, _ := c.Get("I18n")
				fn := anyfunc.(func(i18nType I18nType, key string, keyParams ...string) string)
				if got := fn(Web, "hello"); got != want {
					t.Errorf("lang %s rendered %q, want %q", lang, got, want)
					return
				}
				// Template path: any of the two languages is fine
				// under concurrency, it must just not race or fail.
				if got := I18n(Web, "hello"); got != "Hello" && got != "你好" {
					t.Errorf("template I18n rendered %q", got)
					return
				}
			}
		}(lang, want)
	}
	wg.Wait()
}

// TestI18nFallbacks: no localizer yet renders the key; an invalid
// type renders empty. The package-level path is what templates use.
func TestI18nFallbacks(t *testing.T) {
	saved := currentLocalizer.Load()
	currentLocalizer.Store(nil)
	defer currentLocalizer.Store(saved)
	if got := I18n(Web, "hello"); got != "hello" {
		t.Fatalf("I18n with no localizer = %q, want the key", got)
	}
	if got := I18n(I18nType("bogus"), "hello"); got != "" {
		t.Fatalf("I18n with invalid type = %q, want empty", got)
	}
	var nilLocalizer *i18n.Localizer
	if got := localize(nilLocalizer, "hello"); got != "hello" {
		t.Fatalf("localize(nil) = %q, want the key", got)
	}
}
