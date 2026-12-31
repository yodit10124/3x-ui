package controller

import (
	"net/http"
	"testing"
)

// The restricted admin/admin session may reach exactly the
// password-change flow, under any base_path; everything else is
// blocked until the password changes.
func TestPasswordChangeRouteAllowed(t *testing.T) {
	cases := []struct {
		method, path string
		want         bool
	}{
		{http.MethodGet, "/panel/settings", true},
		{http.MethodGet, "/console/panel/settings", true},
		{http.MethodGet, "/console/panel/settings/", true},
		{http.MethodPost, "/panel/setting/all", true},
		{http.MethodPost, "/console/panel/setting/updateUser", true},
		{http.MethodGet, "/panel/", false},
		{http.MethodGet, "/panel/inbounds", false},
		{http.MethodGet, "/panel/setting/all", false},
		{http.MethodPost, "/panel/setting/update", false},
		{http.MethodPost, "/panel/setting/updateUser/extra", false},
		{http.MethodPost, "/panel/api/inbounds/list", false},
		{http.MethodGet, "/panel/settingsx", false},
	}
	for _, tc := range cases {
		if got := passwordChangeRouteAllowed(tc.method, tc.path); got != tc.want {
			t.Errorf("passwordChangeRouteAllowed(%s, %s) = %v, want %v", tc.method, tc.path, got, tc.want)
		}
	}
}
