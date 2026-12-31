package config

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"testing"
)

// The embedded updater digest must always match the update.sh in the
// tree; refreshing it is part of any update.sh change.
func TestEmbeddedUpdateScriptSHA256MatchesTree(t *testing.T) {
	body, err := os.ReadFile("../update.sh")
	if err != nil {
		t.Skipf("update.sh not present: %v", err)
	}
	sum := sha256.Sum256(body)
	if got, want := GetUpdateScriptSHA256(), hex.EncodeToString(sum[:]); got != want {
		t.Fatalf("embedded update.sh SHA256 = %s, want %s (refresh config/update_sha256)", got, want)
	}
}
