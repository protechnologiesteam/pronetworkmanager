package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"time"
)

// WipeFirebaseUsers, Firebase projesindeki tüm giriş hesaplarını kalıcı olarak siler
// ve kaç hesap silindiğini döndürür. Servis hesabı dosyası gerekir.
func WipeFirebaseUsers(ctx context.Context, saFile string) (int, error) {
	g, err := loadGoogleAdmin(saFile, &http.Client{Timeout: 30 * time.Second})
	if err != nil {
		return 0, err
	}
	call := func(method, path string, body, out any) error {
		tok, err := g.accessToken(ctx)
		if err != nil {
			return err
		}
		var rd *bytes.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rd = bytes.NewReader(b)
		} else {
			rd = bytes.NewReader(nil)
		}
		req, _ := http.NewRequestWithContext(ctx, method, g.itURL+"/projects/"+url.PathEscape(g.project)+path, rd)
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("Content-Type", "application/json")
		resp, err := g.hc.Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode != 200 {
			var e struct {
				Error struct{ Message string } `json:"error"`
			}
			json.NewDecoder(resp.Body).Decode(&e)
			return fmt.Errorf("Firebase: HTTP %d %s", resp.StatusCode, e.Error.Message)
		}
		return json.NewDecoder(resp.Body).Decode(out)
	}
	total := 0
	for {
		var list struct {
			Users []struct {
				LocalID string `json:"localId"`
			} `json:"users"`
		}
		if err := call("GET", "/accounts:batchGet?maxResults=1000", nil, &list); err != nil {
			return total, err
		}
		if len(list.Users) == 0 {
			return total, nil
		}
		ids := make([]string, len(list.Users))
		for i, u := range list.Users {
			ids[i] = u.LocalID
		}
		var res struct {
			Errors []struct{ Message string } `json:"errors"`
		}
		if err := call("POST", "/accounts:batchDelete", map[string]any{"localIds": ids, "force": true}, &res); err != nil {
			return total, err
		}
		if len(res.Errors) > 0 {
			return total, fmt.Errorf("Firebase: %d hesap silinemedi: %s", len(res.Errors), res.Errors[0].Message)
		}
		total += len(ids)
	}
}
