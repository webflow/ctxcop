package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// End to end through the real `ctxcop hook post-tool-use` entry point: a Bash
// response that escaped the PreToolUse wrap is redacted and audited.
func TestPostToolUseBashRescanE2E(t *testing.T) {
	bin := buildBinary(t)
	akia := "AKIA" + "LALEMEL33243OLIA"
	in, _ := json.Marshal(map[string]any{
		"hook_event_name": "PostToolUse",
		"tool_name":       "Bash",
		"tool_input":      map[string]any{"command": "cat ~/.aws/credentials"},
		"tool_response": map[string]any{
			"stdout": "[default]\naws_access_key_id = " + akia + "\n", "stderr": "",
			"interrupted": false, "isImage": false,
		},
	})
	home := t.TempDir()
	auditLog := filepath.Join(home, "audit.log")
	cmd := exec.Command(bin, "hook", "post-tool-use")
	cmd.Stdin = bytes.NewReader(in)
	cmd.Env = append(os.Environ(), "HOME="+home, "USERPROFILE="+home,
		"CTXCOP_AUDIT_LOG="+auditLog, "CTXCOP_POSTTOOLUSE=", "CTXCOP_POSTTOOLUSE_ALLOW=")
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("hook: %v", err)
	}
	if bytes.Contains(out, []byte(akia)) {
		t.Fatalf("literal key reached hook output: %s", out)
	}
	var res struct {
		HSO struct {
			Event   string         `json:"hookEventName"`
			Updated map[string]any `json:"updatedToolOutput"`
		} `json:"hookSpecificOutput"`
	}
	if err := json.Unmarshal(out, &res); err != nil {
		t.Fatalf("decode %q: %v", out, err)
	}
	if stdout, _ := res.HSO.Updated["stdout"].(string); res.HSO.Event != "PostToolUse" || !strings.Contains(stdout, "<REDACTED:") {
		t.Fatalf("Bash output not redacted: %s", out)
	}
	log, err := os.ReadFile(auditLog)
	if err != nil {
		t.Fatalf("audit log: %v", err)
	}
	if !bytes.Contains(log, []byte(`"action":"redacted-postscan"`)) || bytes.Contains(log, []byte(akia)) {
		t.Errorf("audit entry missing or leaks the key: %s", log)
	}
}
