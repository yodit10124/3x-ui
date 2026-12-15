// Package locale provides internationalization (i18n) support for the 3x-ui web panel,
// including translation loading, localization, and middleware for the web interface.
package locale

import (
	"embed"
	"io/fs"
	"os"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/mhsanaei/3x-ui/v2/logger"

	"github.com/gin-gonic/gin"
	"github.com/nicksnyder/go-i18n/v2/i18n"
	"github.com/pelletier/go-toml/v2"
	"golang.org/x/text/language"
)

var (
	// bundleMu guards i18nBundle: InitLocalizer runs at router setup
	// while the middleware may lazily create the bundle on a request
	// goroutine (sub-server without InitLocalizer), and the two must
	// not race or build the bundle twice (L-18).
	bundleMu   sync.Mutex
	i18nBundle *i18n.Bundle

	// currentLocalizer is the most recent request's localizer, kept
	// only for the HTML template function: Gin template funcs are
	// global and receive no request context, so {{i18n}} in a page
	// cannot be bound per request without changing every template.
	// Handler messages do not use it — the middleware hands each
	// request its own localizer through the Gin context. The atomic
	// pointer removes the data race the old plain global had; the
	// residual limitation is that two page renders running
	// concurrently in different languages can still bleed into each
	// other's template strings (single-admin panel, cosmetic).
	currentLocalizer atomic.Pointer[i18n.Localizer]
)

// I18nType represents the type of interface for internationalization.
type I18nType string

const (
	Web I18nType = "web" // Web interface type
)

// newBundle creates a translation bundle with English as the default
// language and the TOML message format registered.
func newBundle() *i18n.Bundle {
	bundle := i18n.NewBundle(language.MustParse("en-US"))
	bundle.RegisterUnmarshalFunc("toml", toml.Unmarshal)
	return bundle
}

// InitLocalizer initializes the internationalization system with embedded translation files.
// It is called on every router setup (including in-process restarts);
// the embedded files never change, so an already-built bundle is kept.
func InitLocalizer(i18nFS embed.FS) error {
	bundleMu.Lock()
	defer bundleMu.Unlock()
	if i18nBundle != nil {
		return nil
	}
	bundle := newBundle()
	if err := parseTranslationFiles(i18nFS, bundle); err != nil {
		return err
	}
	i18nBundle = bundle
	return nil
}

// getBundle returns the shared translation bundle, lazily loading it
// from disk when InitLocalizer never ran (sub-server). The lazy load
// happens under bundleMu: the old unsynchronized nil-check let
// concurrent first requests build and overwrite the bundle at once.
func getBundle() *i18n.Bundle {
	bundleMu.Lock()
	defer bundleMu.Unlock()
	if i18nBundle == nil {
		bundle := newBundle()
		if err := loadTranslationsFromDisk(bundle); err != nil {
			logger.Warning("i18n lazy load failed:", err)
		}
		i18nBundle = bundle
	}
	return i18nBundle
}

// createTemplateData creates a template data map from parameters with optional separator.
func createTemplateData(params []string, separator ...string) map[string]any {
	var sep string = "=="
	if len(separator) > 0 {
		sep = separator[0]
	}

	templateData := make(map[string]any)
	for _, param := range params {
		parts := strings.SplitN(param, sep, 2)
		if len(parts) != 2 {
			// A parameter without the separator cannot name a
			// template key; skip it instead of panicking on
			// parts[1]. (A single-"=" typo in a login-fail
			// notification used to crash here.)
			continue
		}
		templateData[parts[0]] = parts[1]
	}

	return templateData
}

// localize renders one message with the given localizer. A nil
// localizer (no request has run the middleware yet) falls back to
// the key itself instead of panicking.
func localize(localizer *i18n.Localizer, key string, params ...string) string {
	if localizer == nil {
		return key
	}
	msg, err := localizer.Localize(&i18n.LocalizeConfig{
		MessageID:    key,
		TemplateData: createTemplateData(params),
	})
	if err != nil {
		logger.Errorf("Failed to localize message: %v", err)
		return ""
	}
	return msg
}

// I18n retrieves a localized message for the given key and type,
// using the most recent request's localizer. It exists for the HTML
// template function, which has no request context; handlers should
// use the per-request function the middleware stores in the Gin
// context instead (see LocalizerMiddleware), which is exact under
// concurrency. Returns the localized message, the key itself when
// no localizer is ready, or an empty string if localization fails.
func I18n(i18nType I18nType, key string, params ...string) string {
	switch i18nType {
	case Web:
		return localize(currentLocalizer.Load(), key, params...)
	default:
		logger.Errorf("Invalid type for I18n: %s", i18nType)
		return ""
	}
}

// LocalizerMiddleware returns a Gin middleware that sets up localization for web requests.
// It determines the user's language from cookies or Accept-Language header
// and stores a localizer for exactly this request in the Gin context.
//
// L-18: the localizer used to live in a package global that every
// request overwrote, so concurrent requests raced on it and could
// render each other's language. Now the "I18n" context value is a
// closure capturing this request's localizer — same signature as
// the package-level I18n, so controller.I18nWeb needs no change —
// and only the template function still consults the shared atomic
// pointer (see currentLocalizer).
func LocalizerMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		var lang string

		if cookie, err := c.Request.Cookie("lang"); err == nil {
			lang = cookie.Value
		} else {
			lang = c.GetHeader("Accept-Language")
		}

		localizer := i18n.NewLocalizer(getBundle(), lang)
		currentLocalizer.Store(localizer)

		c.Set("localizer", localizer)
		c.Set("I18n", func(i18nType I18nType, key string, params ...string) string {
			if i18nType != Web {
				logger.Errorf("Invalid type for I18n: %s", i18nType)
				return ""
			}
			return localize(localizer, key, params...)
		})
		c.Next()
	}
}

// loadTranslationsFromDisk attempts to load translation files from "web/translation" using the local filesystem.
func loadTranslationsFromDisk(bundle *i18n.Bundle) error {
	root := os.DirFS("web")
	return fs.WalkDir(root, "translation", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		data, err := fs.ReadFile(root, path)
		if err != nil {
			return err
		}
		_, err = bundle.ParseMessageFileBytes(data, path)
		return err
	})
}

// parseTranslationFiles parses embedded translation files and adds them to the i18n bundle.
func parseTranslationFiles(i18nFS embed.FS, i18nBundle *i18n.Bundle) error {
	err := fs.WalkDir(i18nFS, "translation",
		func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}

			if d.IsDir() {
				return nil
			}

			data, err := i18nFS.ReadFile(path)
			if err != nil {
				return err
			}

			_, err = i18nBundle.ParseMessageFileBytes(data, path)
			return err
		})
	if err != nil {
		return err
	}

	return nil
}
