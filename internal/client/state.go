package client

import (
	"encoding/json"
	"os"
	"path/filepath"
)

// State, cihazın kalıcı kimliğidir.
type State struct {
	Server     string `json:"server"`
	Name       string `json:"name"`
	PrivateKey string `json:"private_key"`
	Token      string `json:"token"`                // cihaz anahtarı (pnt-…)
	UserToken  string `json:"user_token,omitempty"` // uygulama oturumu (pnu-…); yalnızca masaüstü uygulaması
	NetworkID  string `json:"network_id,omitempty"` // cihazın bağlı olduğu ağ
	ListenPort int    `json:"listen_port"`
	// UseExit: internet trafiğinin geçirileceği VPN sunucusunun public key'i (boş: kapalı).
	UseExit string `json:"use_exit,omitempty"`
	// KillSwitch: VPN sunucusuna ulaşılamazsa interneti kes (trafik doğrudan gitmesin).
	KillSwitch bool `json:"kill_switch,omitempty"`
}

func DefaultStatePath() string {
	dir, err := os.UserConfigDir()
	if err != nil {
		dir = "."
	}
	return filepath.Join(dir, "ProNet", "client.json")
}

func LoadState(path string) (*State, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var s State
	return &s, json.Unmarshal(b, &s)
}

func (s *State) Save(path string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(s, "", "  ")
	return os.WriteFile(path, b, 0o600)
}
