// Package controller provides HTTP request handlers and controllers for the 3x-ui web management panel.
// It handles routing, authentication, and API endpoints for managing Xray inbounds, settings, and more.
package controller

import (
	"net/http"
	"strings"

	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/mhsanaei/3x-ui/v2/web/locale"
	"github.com/mhsanaei/3x-ui/v2/web/service"
	"github.com/mhsanaei/3x-ui/v2/web/session"

	"github.com/gin-gonic/gin"
)

// BaseController provides common functionality for all controllers, including authentication checks.
type BaseController struct{}

const mustChangePasswordMessage = "The panel is still using the default admin/admin credentials. Change the administrator password before continuing."

// mustChangePassword reports whether the session user is restricted
// to the password-change flow (still on admin/admin).
func mustChangePassword(user *model.User) bool {
	return (&service.UserService{}).MustChangePassword(user)
}

// passwordChangeRouteAllowed lists the only routes a restricted
// (admin/admin) session may use: the settings page itself, loading
// the settings it renders, and submitting the credential change.
// Suffix matching keeps this correct under any base_path; the match
// is exact after trimming a trailing slash, subpaths do not pass.
func passwordChangeRouteAllowed(method, requestPath string) bool {
	path := strings.TrimRight(requestPath, "/")
	switch {
	case method == http.MethodGet && strings.HasSuffix(path, "/panel/settings"):
		return true
	case method == http.MethodPost && strings.HasSuffix(path, "/panel/setting/all"):
		return true
	case method == http.MethodPost && strings.HasSuffix(path, "/panel/setting/updateUser"):
		return true
	}
	return false
}

// restrictedPasswordResponse answers a restricted session's
// non-allowed request with a machine-readable 403.
func restrictedPasswordResponse(c *gin.Context) {
	c.AbortWithStatusJSON(http.StatusForbidden, gin.H{
		"success": false,
		"msg":     mustChangePasswordMessage,
		"obj":     gin.H{"mustChangePassword": true},
	})
}

// checkLogin is a middleware that verifies user authentication and handles unauthorized access.
func (a *BaseController) checkLogin(c *gin.Context) {
	if !session.IsLogin(c) {
		if isAjax(c) {
			pureJsonMsg(c, http.StatusUnauthorized, false, I18nWeb(c, "pages.login.loginAgain"))
		} else {
			c.Redirect(http.StatusTemporaryRedirect, c.GetString("base_path"))
		}
		c.Abort()
		return
	}
	// Default-credential restriction: an admin/admin session may
	// only reach the settings page and the password-change
	// endpoints until the password is changed. Page GETs redirect
	// to settings; everything else gets a 403 JSON. Changing the
	// password lifts the restriction immediately (the hash no
	// longer matches), so the operator is never locked out.
	if mustChangePassword(session.GetLoginUser(c)) &&
		!passwordChangeRouteAllowed(c.Request.Method, c.Request.URL.Path) {
		if c.Request.Method == http.MethodGet && !isAjax(c) {
			basePath := strings.TrimRight(c.GetString("base_path"), "/")
			c.Redirect(http.StatusTemporaryRedirect, basePath+"/panel/settings")
			c.Abort()
			return
		}
		restrictedPasswordResponse(c)
		return
	}
	c.Next()
}

// I18nWeb retrieves an internationalized message for the web interface based on the current locale.
func I18nWeb(c *gin.Context, name string, params ...string) string {
	anyfunc, funcExists := c.Get("I18n")
	if !funcExists {
		logger.Warning("I18n function not exists in gin context!")
		return ""
	}
	i18nFunc, _ := anyfunc.(func(i18nType locale.I18nType, key string, keyParams ...string) string)
	msg := i18nFunc(locale.Web, name, params...)
	return msg
}
