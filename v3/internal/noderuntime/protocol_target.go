package noderuntime

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"browser-platform/v3/internal/mcpserver"
)

const (
	webSocketGUID     = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
	maxProtocolFrame  = 64 << 20
	webSocketText     = 1
	webSocketClose    = 8
	webSocketPing     = 9
	webSocketPong     = 10
	webSocketContinue = 0
)

type ProtocolTarget struct {
	protocol string
	endpoint ControlEndpoint
	onAction func()
}

func NewProtocolTarget(protocol string, endpoint ControlEndpoint) *ProtocolTarget {
	return &ProtocolTarget{protocol: protocol, endpoint: endpoint}
}

func (target *ProtocolTarget) notifyAction() {
	if target.onAction != nil {
		target.onAction()
	}
}

func (target *ProtocolTarget) ExportLogicalSession(ctx context.Context) (map[string][]byte, error) {
	if target.protocol == "cdp" {
		return target.exportLogicalSessionCDP(ctx)
	}
	if target.protocol == "bidi" {
		return target.exportLogicalSessionBiDi(ctx)
	}
	return nil, errors.New("unsupported browser control protocol")
}

func (target *ProtocolTarget) exportLogicalSessionCDP(ctx context.Context) (map[string][]byte, error) {
	files := make(map[string][]byte, 2)
	cookies := make([]LogicalCookie, 0)
	localStorage := make(map[string]map[string]string)
	err := target.withCDPBrowser(ctx, func(session *cdpSession) error {
		result, err := session.browserCommand(ctx, "Storage.getCookies", struct{}{})
		if err != nil {
			return err
		}
		var cookieResult struct {
			Cookies []struct {
				Name         string          `json:"name"`
				Value        string          `json:"value"`
				Domain       string          `json:"domain"`
				Path         string          `json:"path"`
				Secure       bool            `json:"secure"`
				HTTPOnly     bool            `json:"httpOnly"`
				SameSite     string          `json:"sameSite"`
				Expires      float64         `json:"expires"`
				PartitionKey json.RawMessage `json:"partitionKey"`
			} `json:"cookies"`
		}
		if err := json.Unmarshal(result, &cookieResult); err != nil {
			return err
		}
		for _, item := range cookieResult.Cookies {
			cookie := LogicalCookie{Name: item.Name, Value: item.Value, Domain: item.Domain, Path: item.Path,
				Secure: item.Secure, HTTPOnly: item.HTTPOnly, SameSite: parseSameSite(item.SameSite),
				ExpiresUnix: int64(item.Expires), HostOnly: !strings.HasPrefix(item.Domain, "."),
				PartitionKey: partitionSite(item.PartitionKey)}
			if cookie.ExpiresUnix < 0 {
				cookie.ExpiresUnix = 0
			}
			cookies = append(cookies, cookie)
		}
		result, err = session.browserCommand(ctx, "Target.getTargets", struct{}{})
		if err != nil {
			return err
		}
		var targetResult struct {
			TargetInfos []struct {
				TargetID string `json:"targetId"`
				Type     string `json:"type"`
				URL      string `json:"url"`
			} `json:"targetInfos"`
		}
		if err := json.Unmarshal(result, &targetResult); err != nil {
			return err
		}
		for _, page := range targetResult.TargetInfos {
			if page.Type != "page" || logicalOrigin(page.URL) == "" {
				continue
			}
			if err := session.attachTarget(ctx, page.TargetID); err != nil {
				continue
			}
			value, evaluateErr := session.evaluate(ctx, `JSON.stringify([location.origin,Object.fromEntries(Object.entries(localStorage))])`)
			_, _ = session.browserCommand(ctx, "Target.detachFromTarget", struct {
				SessionID string `json:"sessionId"`
			}{SessionID: session.sessionID})
			session.sessionID = ""
			if evaluateErr != nil {
				continue
			}
			var resultText string
			if json.Unmarshal(value, &resultText) != nil {
				continue
			}
			var pair struct {
				Origin string            `json:"origin"`
				Values map[string]string `json:"values"`
			}
			var values []json.RawMessage
			if json.Unmarshal([]byte(resultText), &values) != nil || len(values) != 2 || json.Unmarshal(values[0], &pair.Origin) != nil || json.Unmarshal(values[1], &pair.Values) != nil {
				continue
			}
			if validateLogicalOrigin(pair.Origin) && pair.Values != nil {
				localStorage[pair.Origin] = pair.Values
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	cookieBytes, err := json.Marshal(cookies)
	if err != nil {
		return nil, err
	}
	storageBytes, err := json.Marshal(localStorage)
	if err != nil {
		return nil, err
	}
	files["cookies.json"] = cookieBytes
	files["local_storage.json"] = storageBytes
	return files, nil
}

func (target *ProtocolTarget) exportLogicalSessionBiDi(ctx context.Context) (map[string][]byte, error) {
	files := make(map[string][]byte, 2)
	cookies := make([]LogicalCookie, 0)
	localStorage := make(map[string]map[string]string)
	err := target.withBiDi(ctx, func(session *bidiSession, _ string) error {
		result, err := session.command(ctx, "storage.getCookies", struct{}{})
		if err != nil {
			return err
		}
		var cookieResult struct {
			Cookies []struct {
				Name         string          `json:"name"`
				Value        json.RawMessage `json:"value"`
				Domain       string          `json:"domain"`
				Path         string          `json:"path"`
				Secure       bool            `json:"secure"`
				HTTPOnly     bool            `json:"httpOnly"`
				SameSite     string          `json:"sameSite"`
				Expiry       json.RawMessage `json:"expiry"`
				PartitionKey json.RawMessage `json:"partitionKey"`
			} `json:"cookies"`
		}
		if err := json.Unmarshal(result, &cookieResult); err != nil {
			return err
		}
		for _, item := range cookieResult.Cookies {
			value := ""
			if json.Unmarshal(item.Value, &value) != nil {
				var remoteValue struct {
					Value string `json:"value"`
				}
				_ = json.Unmarshal(item.Value, &remoteValue)
				value = remoteValue.Value
			}
			cookie := LogicalCookie{Name: item.Name, Value: value, Domain: item.Domain, Path: item.Path,
				Secure: item.Secure, HTTPOnly: item.HTTPOnly, SameSite: parseSameSite(item.SameSite),
				ExpiresUnix: cookieExpiryUnix(item.Expiry), HostOnly: !strings.HasPrefix(item.Domain, "."),
				PartitionKey: partitionSite(item.PartitionKey)}
			cookies = append(cookies, cookie)
		}
		result, err = session.command(ctx, "browsingContext.getTree", struct{}{})
		if err != nil {
			return err
		}
		var tree struct {
			Contexts []struct {
				Context  string `json:"context"`
				Parent   string `json:"parent"`
				URL      string `json:"url"`
				Children []struct {
					Context  string `json:"context"`
					Parent   string `json:"parent"`
					URL      string `json:"url"`
					Children []struct {
						Context string `json:"context"`
						Parent  string `json:"parent"`
						URL     string `json:"url"`
					} `json:"children"`
				} `json:"children"`
			} `json:"contexts"`
		}
		if err := json.Unmarshal(result, &tree); err != nil {
			return err
		}
		for _, page := range tree.Contexts {
			if page.Parent != "" || logicalOrigin(page.URL) == "" {
				continue
			}
			value, evaluateErr := session.evaluate(ctx, page.Context, `JSON.stringify([location.origin,Object.fromEntries(Object.entries(localStorage))])`, true)
			if evaluateErr != nil {
				continue
			}
			var encoded string
			if json.Unmarshal(value, &encoded) != nil {
				continue
			}
			var pair []json.RawMessage
			if json.Unmarshal([]byte(encoded), &pair) != nil || len(pair) != 2 {
				continue
			}
			var origin string
			var values map[string]string
			if json.Unmarshal(pair[0], &origin) != nil || json.Unmarshal(pair[1], &values) != nil || !validateLogicalOrigin(origin) {
				continue
			}
			localStorage[origin] = values
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	cookieBytes, err := json.Marshal(cookies)
	if err != nil {
		return nil, err
	}
	storageBytes, err := json.Marshal(localStorage)
	if err != nil {
		return nil, err
	}
	files["cookies.json"] = cookieBytes
	files["local_storage.json"] = storageBytes
	return files, nil
}

func (target *ProtocolTarget) ImportLogicalSession(ctx context.Context, files map[string][]byte, startURL ...string) error {
	var cookies []LogicalCookie
	if encoded := files["cookies.json"]; len(encoded) > 0 {
		if err := json.Unmarshal(encoded, &cookies); err != nil {
			return err
		}
	}
	localStorage := make(map[string]map[string]string)
	if encoded := files["local_storage.json"]; len(encoded) > 0 {
		if err := json.Unmarshal(encoded, &localStorage); err != nil {
			return err
		}
	}
	for origin := range localStorage {
		if !validateLogicalOrigin(origin) {
			return errors.New("invalid logical local storage origin")
		}
	}
	if target.protocol == "cdp" {
		pageURL := ""
		if len(startURL) > 0 {
			pageURL = startURL[0]
		}
		return target.importLogicalSessionCDP(ctx, cookies, localStorage, pageURL)
	}
	if target.protocol == "bidi" {
		pageURL := ""
		if len(startURL) > 0 {
			pageURL = startURL[0]
		}
		return target.importLogicalSessionBiDi(ctx, cookies, localStorage, pageURL)
	}
	return errors.New("unsupported browser control protocol")
}

func (target *ProtocolTarget) importLogicalSessionCDP(ctx context.Context, cookies []LogicalCookie, localStorage map[string]map[string]string, startURL string) error {
	if len(cookies) > 0 {
		params := struct {
			Cookies []cdpLogicalCookie `json:"cookies"`
		}{Cookies: make([]cdpLogicalCookie, 0, len(cookies))}
		for _, cookie := range cookies {
			params.Cookies = append(params.Cookies, cdpLogicalCookie{LogicalCookie: cookie})
		}
		if err := target.withCDPBrowser(ctx, func(session *cdpSession) error {
			_, err := session.browserCommand(ctx, "Storage.setCookies", params)
			return err
		}); err != nil {
			return err
		}
	}
	startOrigin := logicalOrigin(startURL)
	navigated := false
	if len(localStorage) > 0 {
		_ = target.withCDP(ctx, func(session *cdpSession) error {
			enabled := session.commandNoResult(ctx, "DOMStorage.enable", struct{}{}) == nil
			needsStartURLFallback := false
			for origin, values := range localStorage {
				written := enabled
				for key, value := range values {
					if !written {
						break
					}
					if err := session.commandNoResult(ctx, "DOMStorage.setDOMStorageItem", struct {
						StorageID struct {
							SecurityOrigin string `json:"securityOrigin"`
							IsLocalStorage bool   `json:"isLocalStorage"`
						} `json:"storageId"`
						Key   string `json:"key"`
						Value string `json:"value"`
					}{StorageID: struct {
						SecurityOrigin string `json:"securityOrigin"`
						IsLocalStorage bool   `json:"isLocalStorage"`
					}{SecurityOrigin: origin, IsLocalStorage: true}, Key: key, Value: value}); err != nil {
						written = false
						break
					}
				}
				if !written && origin == startOrigin {
					needsStartURLFallback = true
				}
			}
			if !needsStartURLFallback || startURL == "" {
				return nil
			}
			parsedURL, err := validateProtocolURL(startURL)
			if err != nil {
				return nil
			}
			values := localStorage[startOrigin]
			expression, err := localStorageImportExpression(values)
			if err != nil {
				return err
			}
			originLiteral, err := json.Marshal(startOrigin)
			if err != nil {
				return err
			}
			result, err := session.command(ctx, "Page.addScriptToEvaluateOnNewDocument", struct {
				Source string `json:"source"`
			}{Source: `if(location.origin===` + string(originLiteral) + `){` + expression + `}`})
			if err != nil {
				return err
			}
			var script struct {
				Identifier string `json:"identifier"`
			}
			if err := json.Unmarshal(result, &script); err != nil {
				return err
			}
			if err := session.commandNoResult(ctx, "Page.enable", struct{}{}); err != nil {
				return err
			}
			if err := session.commandNoResult(ctx, "Page.navigate", struct {
				URL string `json:"url"`
			}{URL: parsedURL.String()}); err != nil {
				return err
			}
			if err := session.waitComplete(ctx); err != nil {
				return err
			}
			if err := session.commandNoResult(ctx, "Page.removeScriptToEvaluateOnNewDocument", struct {
				Identifier string `json:"identifier"`
			}{Identifier: script.Identifier}); err != nil {
				return err
			}
			navigated = true
			return nil
		})
	}
	if startURL == "" || navigated {
		return nil
	}
	return target.navigate(ctx, startURL)
}

func (target *ProtocolTarget) importLogicalSessionBiDi(ctx context.Context, cookies []LogicalCookie, localStorage map[string]map[string]string, startURL string) error {
	return target.withBiDi(ctx, func(session *bidiSession, contextID string) error {
		for _, cookie := range cookies {
			cookieValue := struct {
				Name  string `json:"name"`
				Value struct {
					Type  string `json:"type"`
					Value string `json:"value"`
				} `json:"value"`
				Domain   string `json:"domain,omitempty"`
				Path     string `json:"path"`
				Secure   bool   `json:"secure"`
				HTTPOnly bool   `json:"httpOnly"`
				SameSite string `json:"sameSite"`
				Expiry   int64  `json:"expiry,omitempty"`
			}{Name: cookie.Name, Domain: cookie.Domain, Path: cookie.Path, Secure: cookie.Secure,
				HTTPOnly: cookie.HTTPOnly, SameSite: strings.ToLower(cookie.SameSite), Expiry: cookie.ExpiresUnix}
			cookieValue.Value.Type = "string"
			cookieValue.Value.Value = cookie.Value
			encodedCookie, err := json.Marshal(cookieValue)
			if err != nil {
				return err
			}
			params := struct {
				Cookie    json.RawMessage `json:"cookie"`
				Partition json.RawMessage `json:"partition,omitempty"`
			}{Cookie: encodedCookie}
			if cookie.PartitionKey != "" {
				params.Partition, _ = json.Marshal(struct {
					Type         string `json:"type"`
					SourceOrigin string `json:"sourceOrigin"`
				}{Type: "storageKey", SourceOrigin: cookie.PartitionKey})
			}
			encodedParams, err := json.Marshal(params)
			if err != nil {
				return err
			}
			if _, err := session.connection.command(ctx, "storage.setCookie", encodedParams, ""); err != nil {
				return err
			}
		}
		if len(localStorage) == 0 {
			return nil
		}
		contextURL := session.contextURL
		contextOrigin := logicalOrigin(contextURL)
		origin := contextOrigin
		if origin == "" && startURL != "" {
			origin = logicalOrigin(startURL)
			if _, ok := localStorage[origin]; ok {
				_, err := session.command(ctx, "browsingContext.navigate", struct {
					Context string `json:"context"`
					URL     string `json:"url"`
					Wait    string `json:"wait"`
				}{Context: contextID, URL: startURL, Wait: "complete"})
				if err != nil {
					return nil
				}
			}
		}
		values, ok := localStorage[origin]
		if !ok {
			return nil
		}
		expression, err := localStorageImportExpression(values)
		if err != nil {
			return nil
		}
		_, err = session.evaluate(ctx, contextID, expression, true)
		return nil
	})
}

func localStorageImportExpression(values map[string]string) (string, error) {
	encoded, err := json.Marshal(values)
	if err != nil {
		return "", err
	}
	literal, err := json.Marshal(string(encoded))
	if err != nil {
		return "", err
	}
	return `(()=>{const v=JSON.parse(` + string(literal) + `);for(const [k,x] of Object.entries(v))localStorage.setItem(k,x);return true})()`, nil
}

type cdpLogicalCookie struct {
	LogicalCookie
}

func (cookie cdpLogicalCookie) MarshalJSON() ([]byte, error) {
	type cookieFields struct {
		Name         string  `json:"name"`
		Value        string  `json:"value"`
		Domain       string  `json:"domain"`
		Path         string  `json:"path"`
		Secure       bool    `json:"secure"`
		HTTPOnly     bool    `json:"httpOnly"`
		Expires      float64 `json:"expires,omitempty"`
		SameSite     string  `json:"sameSite,omitempty"`
		PartitionKey *struct {
			TopLevelSite         string `json:"topLevelSite"`
			HasCrossSiteAncestor bool   `json:"hasCrossSiteAncestor"`
		} `json:"partitionKey,omitempty"`
	}
	logical := cookie.LogicalCookie
	fields := cookieFields{Name: logical.Name, Value: logical.Value, Domain: logical.Domain, Path: logical.Path,
		Secure: logical.Secure, HTTPOnly: logical.HTTPOnly, Expires: expiresTime(logical.ExpiresUnix), SameSite: logical.SameSite}
	if logical.PartitionKey != "" {
		fields.PartitionKey = &struct {
			TopLevelSite         string `json:"topLevelSite"`
			HasCrossSiteAncestor bool   `json:"hasCrossSiteAncestor"`
		}{TopLevelSite: logical.PartitionKey, HasCrossSiteAncestor: false}
	}
	return json.Marshal(fields)
}

func (target *ProtocolTarget) Capabilities() mcpserver.TargetCapabilities {
	if target.endpoint.Port < 1 || target.protocol != "cdp" && target.protocol != "bidi" {
		return mcpserver.TargetCapabilities{}
	}
	return mcpserver.TargetCapabilities{VisualInput: true, Lifecycle: true}
}

func (target *ProtocolTarget) Screenshot(ctx context.Context) ([]byte, error) {
	var screenshot []byte
	if target.protocol == "cdp" {
		err := target.withCDP(ctx, func(session *cdpSession) error {
			result, err := session.command(ctx, "Page.captureScreenshot", struct {
				Format string `json:"format"`
			}{Format: "png"})
			if err != nil {
				return err
			}
			var response struct {
				Data string `json:"data"`
			}
			if err := json.Unmarshal(result, &response); err != nil {
				return err
			}
			screenshot, err = base64.StdEncoding.DecodeString(response.Data)
			return err
		})
		return screenshot, err
	}
	if target.protocol == "bidi" {
		err := target.withBiDi(ctx, func(session *bidiSession, contextID string) error {
			result, err := session.command(ctx, "browsingContext.captureScreenshot", struct {
				Context string `json:"context"`
			}{Context: contextID})
			if err != nil {
				return err
			}
			var response struct {
				Data string `json:"data"`
			}
			if err := json.Unmarshal(result, &response); err != nil {
				return err
			}
			screenshot, err = base64.StdEncoding.DecodeString(response.Data)
			return err
		})
		return screenshot, err
	}
	return nil, errors.New("unsupported browser control protocol")
}

func (target *ProtocolTarget) Click(ctx context.Context, x, y int, button string) error {
	buttonName, buttonNumber, err := protocolMouseButton(button)
	if err != nil {
		return err
	}
	defer target.notifyAction()
	if target.protocol == "cdp" {
		return target.withCDP(ctx, func(session *cdpSession) error {
			if err := session.commandNoResult(ctx, "Input.dispatchMouseEvent", cdpMouseEvent{Type: "mouseMoved", X: x, Y: y}); err != nil {
				return err
			}
			if err := session.commandNoResult(ctx, "Input.dispatchMouseEvent", cdpMouseEvent{Type: "mousePressed", X: x, Y: y, Button: buttonName, ClickCount: 1}); err != nil {
				return err
			}
			return session.commandNoResult(ctx, "Input.dispatchMouseEvent", cdpMouseEvent{Type: "mouseReleased", X: x, Y: y, Button: buttonName, ClickCount: 1})
		})
	}
	if target.protocol == "bidi" {
		return target.withBiDi(ctx, func(session *bidiSession, contextID string) error {
			return session.performActions(ctx, contextID, []bidiInputSource{{
				Type: "pointer", ID: "mouse", Parameters: &bidiPointerParameters{PointerType: "mouse"}, Actions: []bidiInputAction{
					{Type: "pointerMove", X: &x, Y: &y, Duration: 0},
					{Type: "pointerDown", Button: &buttonNumber},
					{Type: "pointerUp", Button: &buttonNumber},
				},
			}})
		})
	}
	return errors.New("unsupported browser control protocol")
}

func (target *ProtocolTarget) Move(ctx context.Context, x, y int) error {
	if target.protocol == "cdp" {
		return target.withCDP(ctx, func(session *cdpSession) error {
			return session.commandNoResult(ctx, "Input.dispatchMouseEvent", cdpMouseEvent{Type: "mouseMoved", X: x, Y: y})
		})
	}
	if target.protocol == "bidi" {
		return target.withBiDi(ctx, func(session *bidiSession, contextID string) error {
			return session.performActions(ctx, contextID, []bidiInputSource{{
				Type: "pointer", ID: "mouse", Parameters: &bidiPointerParameters{PointerType: "mouse"}, Actions: []bidiInputAction{{
					Type: "pointerMove", X: &x, Y: &y, Duration: 0,
				}},
			}})
		})
	}
	return errors.New("unsupported browser control protocol")
}

func (target *ProtocolTarget) Drag(ctx context.Context, fromX, fromY, toX, toY int, button string) error {
	buttonName, buttonNumber, err := protocolMouseButton(button)
	if err != nil {
		return err
	}
	defer target.notifyAction()
	if target.protocol == "cdp" {
		return target.withCDP(ctx, func(session *cdpSession) error {
			if err := session.commandNoResult(ctx, "Input.dispatchMouseEvent", cdpMouseEvent{Type: "mouseMoved", X: fromX, Y: fromY}); err != nil {
				return err
			}
			if err := session.commandNoResult(ctx, "Input.dispatchMouseEvent", cdpMouseEvent{Type: "mousePressed", X: fromX, Y: fromY, Button: buttonName, Buttons: buttonNumberBit(buttonNumber), ClickCount: 1}); err != nil {
				return err
			}
			if err := session.commandNoResult(ctx, "Input.dispatchMouseEvent", cdpMouseEvent{Type: "mouseMoved", X: toX, Y: toY, Button: buttonName, Buttons: buttonNumberBit(buttonNumber)}); err != nil {
				return err
			}
			return session.commandNoResult(ctx, "Input.dispatchMouseEvent", cdpMouseEvent{Type: "mouseReleased", X: toX, Y: toY, Button: buttonName, ClickCount: 1})
		})
	}
	if target.protocol == "bidi" {
		return target.withBiDi(ctx, func(session *bidiSession, contextID string) error {
			return session.performActions(ctx, contextID, []bidiInputSource{{
				Type: "pointer", ID: "mouse", Parameters: &bidiPointerParameters{PointerType: "mouse"}, Actions: []bidiInputAction{
					{Type: "pointerMove", X: &fromX, Y: &fromY, Duration: 0},
					{Type: "pointerDown", Button: &buttonNumber},
					{Type: "pointerMove", X: &toX, Y: &toY, Duration: 100},
					{Type: "pointerUp", Button: &buttonNumber},
				},
			}})
		})
	}
	return errors.New("unsupported browser control protocol")
}

func (target *ProtocolTarget) TypeText(ctx context.Context, value string) error {
	if value == "" {
		return nil
	}
	defer target.notifyAction()
	if target.protocol == "cdp" {
		return target.withCDP(ctx, func(session *cdpSession) error {
			return session.commandNoResult(ctx, "Input.insertText", struct {
				Text string `json:"text"`
			}{Text: value})
		})
	}
	if target.protocol == "bidi" {
		return target.withBiDi(ctx, func(session *bidiSession, contextID string) error {
			actions := make([]bidiInputAction, 0, len([]rune(value))*2)
			for _, key := range value {
				text := string(key)
				actions = append(actions, bidiInputAction{Type: "keyDown", Value: text}, bidiInputAction{Type: "keyUp", Value: text})
			}
			return session.performActions(ctx, contextID, []bidiInputSource{{Type: "key", ID: "keyboard", Actions: actions}})
		})
	}
	return errors.New("unsupported browser control protocol")
}

func (target *ProtocolTarget) PressKey(ctx context.Context, key string) error {
	parsed, err := parseProtocolKey(key)
	if err != nil {
		return err
	}
	defer target.notifyAction()
	if target.protocol == "cdp" {
		return target.withCDP(ctx, func(session *cdpSession) error {
			down := cdpKeyEvent{Type: "keyDown", Key: parsed.key, Code: parsed.code, WindowsVirtualKeyCode: parsed.virtualKey, Modifiers: parsed.modifiers}
			up := down
			up.Type = "keyUp"
			if parsed.modifiers&7 == 0 && parsed.text != "" {
				down.Text = parsed.text
				down.UnmodifiedText = parsed.unmodifiedText
			}
			if err := session.commandNoResult(ctx, "Input.dispatchKeyEvent", down); err != nil {
				return err
			}
			return session.commandNoResult(ctx, "Input.dispatchKeyEvent", up)
		})
	}
	if target.protocol == "bidi" {
		return target.withBiDi(ctx, func(session *bidiSession, contextID string) error {
			actions := make([]bidiInputAction, 0, len(parsed.bidiModifiers)*2+2)
			for _, modifier := range parsed.bidiModifiers {
				actions = append(actions, bidiInputAction{Type: "keyDown", Value: modifier})
			}
			actions = append(actions, bidiInputAction{Type: "keyDown", Value: parsed.bidiKey}, bidiInputAction{Type: "keyUp", Value: parsed.bidiKey})
			for index := len(parsed.bidiModifiers) - 1; index >= 0; index-- {
				actions = append(actions, bidiInputAction{Type: "keyUp", Value: parsed.bidiModifiers[index]})
			}
			return session.performActions(ctx, contextID, []bidiInputSource{{Type: "key", ID: "keyboard", Actions: actions}})
		})
	}
	return errors.New("unsupported browser control protocol")
}

func (target *ProtocolTarget) Scroll(ctx context.Context, x, y, deltaX, deltaY int) error {
	defer target.notifyAction()
	if target.protocol == "cdp" {
		return target.withCDP(ctx, func(session *cdpSession) error {
			return session.commandNoResult(ctx, "Input.dispatchMouseEvent", cdpMouseEvent{Type: "mouseWheel", X: x, Y: y, DeltaX: deltaX, DeltaY: deltaY})
		})
	}
	if target.protocol == "bidi" {
		return target.withBiDi(ctx, func(session *bidiSession, contextID string) error {
			return session.performActions(ctx, contextID, []bidiInputSource{{
				Type: "wheel", ID: "wheel", Actions: []bidiInputAction{{
					Type: "scroll", X: &x, Y: &y, DeltaX: &deltaX, DeltaY: &deltaY, Duration: 0,
				}},
			}})
		})
	}
	return errors.New("unsupported browser control protocol")
}

func (target *ProtocolTarget) Navigate(ctx context.Context, rawURL string) error {
	defer target.notifyAction()
	return target.navigate(ctx, rawURL)
}

func (target *ProtocolTarget) navigate(ctx context.Context, rawURL string) error {
	parsed, err := validateProtocolURL(rawURL)
	if err != nil {
		return err
	}
	if target.protocol == "cdp" {
		return target.withCDP(ctx, func(session *cdpSession) error {
			if err := session.commandNoResult(ctx, "Page.enable", struct{}{}); err != nil {
				return err
			}
			if err := session.commandNoResult(ctx, "Page.navigate", struct {
				URL string `json:"url"`
			}{URL: parsed.String()}); err != nil {
				return err
			}
			return session.waitComplete(ctx)
		})
	}
	if target.protocol == "bidi" {
		return target.withBiDi(ctx, func(session *bidiSession, contextID string) error {
			_, err := session.command(ctx, "browsingContext.navigate", struct {
				Context string `json:"context"`
				URL     string `json:"url"`
				Wait    string `json:"wait"`
			}{Context: contextID, URL: parsed.String(), Wait: "complete"})
			return err
		})
	}
	return errors.New("unsupported browser control protocol")
}

func (target *ProtocolTarget) WaitStable(ctx context.Context) error {
	if target.protocol != "cdp" && target.protocol != "bidi" {
		return errors.New("unsupported browser control protocol")
	}
	var previous string
	stableFrames := 0
	for {
		var state string
		var err error
		if target.protocol == "cdp" {
			err = target.withCDP(ctx, func(session *cdpSession) error {
				state, err = session.stabilityState(ctx)
				return err
			})
		}
		if target.protocol == "bidi" {
			err = target.withBiDi(ctx, func(session *bidiSession, contextID string) error {
				state, err = session.stabilityState(ctx, contextID)
				return err
			})
		}
		if err != nil {
			return err
		}
		if strings.HasPrefix(state, "complete|") && state == previous {
			stableFrames++
			if stableFrames >= 1 {
				return nil
			}
		}
		if !strings.HasPrefix(state, "complete|") || state != previous {
			stableFrames = 0
		}
		previous = state
		timer := time.NewTimer(50 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

func (target *ProtocolTarget) GetClipboard(ctx context.Context) (string, error) {
	expression := `(()=>{const a=document.activeElement;if(a instanceof HTMLInputElement||a instanceof HTMLTextAreaElement){return a.value.slice(a.selectionStart??0,a.selectionEnd??a.value.length)}return String(window.getSelection?.()||"")})()`
	var text string
	err := target.evaluate(ctx, expression, func(value json.RawMessage) error {
		return json.Unmarshal(value, &text)
	})
	return text, err
}

func (target *ProtocolTarget) SetClipboard(ctx context.Context, value string) error {
	encoded, err := json.Marshal(value)
	if err != nil {
		return err
	}
	defer target.notifyAction()
	expression := `(async()=>{const a=document.activeElement;const v=` + string(encoded) + `;if(a instanceof HTMLInputElement||a instanceof HTMLTextAreaElement){const s=a.selectionStart??a.value.length,e=a.selectionEnd??s;a.setRangeText(v,s,e,"end");a.dispatchEvent(new InputEvent("input",{bubbles:true,inputType:"insertText",data:v}));return true}if(a?.isContentEditable){const s=window.getSelection();if(!s||!s.rangeCount)throw new Error("editable selection is unavailable");const r=s.getRangeAt(0);r.deleteContents();r.insertNode(document.createTextNode(v));a.dispatchEvent(new InputEvent("input",{bubbles:true,inputType:"insertText",data:v}));return true}if(!navigator.clipboard?.writeText)throw new Error("clipboard access is unavailable");await navigator.clipboard.writeText(v);return true})()`
	return target.evaluate(ctx, expression, func(json.RawMessage) error { return nil })
}

func (target *ProtocolTarget) CloseBrowser(ctx context.Context) error {
	if target.protocol == "cdp" {
		connection, err := dialProtocol(ctx, target.endpoint)
		if err != nil {
			return err
		}
		defer connection.close()
		_, err = connection.command(ctx, "Browser.close", nil, "")
		return err
	}
	if target.protocol == "bidi" {
		connection, err := target.newBiDiSession(ctx)
		if err != nil {
			return err
		}
		defer connection.connection.close()
		_, err = connection.command(ctx, "browser.close", struct{}{})
		return err
	}
	return errors.New("unsupported browser control protocol")
}

func (target *ProtocolTarget) ProbeURLInBackground(ctx context.Context, probeURL string, wait func(context.Context) (*FP5Observed, error)) (*FP5Observed, error) {
	parsed, err := validateProtocolURL(probeURL)
	if err != nil {
		return nil, err
	}
	var observed *FP5Observed
	if target.protocol == "cdp" {
		err := target.withCDPBrowser(ctx, func(session *cdpSession) error {
			result, err := session.browserCommand(ctx, "Target.createTarget", struct {
				URL        string `json:"url"`
				Background bool   `json:"background"`
			}{URL: parsed.String(), Background: true})
			if err != nil {
				return err
			}
			var created struct {
				TargetID string `json:"targetId"`
			}
			if err := json.Unmarshal(result, &created); err != nil {
				return err
			}
			defer target.closeCDPTarget(created.TargetID)
			if err := session.attachTarget(ctx, created.TargetID); err != nil {
				return err
			}
			observed, err = wait(ctx)
			return err
		})
		return observed, err
	}
	if target.protocol == "bidi" {
		err := target.withBiDi(ctx, func(session *bidiSession, _ string) error {
			result, err := session.command(ctx, "browsingContext.create", struct {
				Type       string `json:"type"`
				Background bool   `json:"background"`
			}{Type: "tab", Background: true})
			if err != nil {
				return err
			}
			var created struct {
				Context string `json:"context"`
			}
			if err := json.Unmarshal(result, &created); err != nil {
				return err
			}
			defer func() {
				session.connection.setDeadline(time.Now().Add(2 * time.Second))
				session.closeContext(context.Background(), created.Context)
			}()
			_, err = session.command(ctx, "browsingContext.navigate", struct {
				Context string `json:"context"`
				URL     string `json:"url"`
				Wait    string `json:"wait"`
			}{Context: created.Context, URL: parsed.String(), Wait: "complete"})
			if err != nil {
				return err
			}
			observed, err = wait(ctx)
			return err
		})
		return observed, err
	}
	return nil, errors.New("unsupported browser control protocol")
}

func (target *ProtocolTarget) closeCDPTarget(targetID string) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	connection, err := dialProtocol(ctx, target.endpoint)
	if err != nil {
		return
	}
	defer connection.close()
	params, _ := json.Marshal(struct {
		TargetID string `json:"targetId"`
	}{TargetID: targetID})
	_, _ = connection.command(ctx, "Target.closeTarget", params, "")
}

func (target *ProtocolTarget) evaluate(ctx context.Context, expression string, decode func(json.RawMessage) error) error {
	if target.protocol == "cdp" {
		return target.withCDP(ctx, func(session *cdpSession) error {
			value, err := session.evaluate(ctx, expression)
			if err != nil {
				return err
			}
			return decode(value)
		})
	}
	if target.protocol == "bidi" {
		return target.withBiDi(ctx, func(session *bidiSession, contextID string) error {
			value, err := session.evaluate(ctx, contextID, expression, true)
			if err != nil {
				return err
			}
			return decode(value)
		})
	}
	return errors.New("unsupported browser control protocol")
}

func (target *ProtocolTarget) withCDP(ctx context.Context, run func(*cdpSession) error) error {
	return target.withCDPBrowser(ctx, func(session *cdpSession) error {
		if err := session.attachPage(ctx); err != nil {
			return err
		}
		return run(session)
	})
}

func (target *ProtocolTarget) withCDPBrowser(ctx context.Context, run func(*cdpSession) error) error {
	if target.endpoint.Port < 1 {
		return errors.New("browser control endpoint is unavailable")
	}
	connection, err := dialProtocol(ctx, target.endpoint)
	if err != nil {
		return err
	}
	defer connection.close()
	return run(&cdpSession{connection: connection})
}

func (target *ProtocolTarget) newBiDiSession(ctx context.Context) (*bidiSession, error) {
	if target.endpoint.Port < 1 {
		return nil, errors.New("browser control endpoint is unavailable")
	}
	connection, err := dialProtocol(ctx, target.endpoint)
	if err != nil {
		return nil, err
	}
	session := &bidiSession{connection: connection}
	if _, err := session.command(ctx, "session.new", struct {
		Capabilities struct{} `json:"capabilities"`
	}{Capabilities: struct{}{}}); err != nil {
		connection.close()
		return nil, err
	}
	return session, nil
}

func (target *ProtocolTarget) withBiDi(ctx context.Context, run func(*bidiSession, string) error) error {
	session, err := target.newBiDiSession(ctx)
	if err != nil {
		return err
	}
	defer session.connection.close()
	result, err := session.command(ctx, "browsingContext.getTree", struct{}{})
	if err != nil {
		session.end()
		return err
	}
	var tree struct {
		Contexts []struct {
			Context string `json:"context"`
			Parent  string `json:"parent"`
			URL     string `json:"url"`
		} `json:"contexts"`
	}
	if err := json.Unmarshal(result, &tree); err != nil {
		session.end()
		return err
	}
	contextID, contextURL := chooseBiDiContext(tree.Contexts)
	if contextID == "" {
		created, err := session.command(ctx, "browsingContext.create", struct {
			Type string `json:"type"`
		}{Type: "tab"})
		if err != nil {
			session.end()
			return err
		}
		var response struct {
			Context string `json:"context"`
		}
		if err := json.Unmarshal(created, &response); err != nil {
			session.end()
			return err
		}
		contextID = response.Context
		contextURL = "about:blank"
	}
	session.contextURL = contextURL
	runErr := run(session, contextID)
	endErr := session.end()
	if runErr != nil {
		return runErr
	}
	return endErr
}

func chooseBiDiContext(contexts []struct {
	Context string `json:"context"`
	Parent  string `json:"parent"`
	URL     string `json:"url"`
}) (string, string) {
	for _, item := range contexts {
		if item.Parent == "" && !internalPageURL(item.URL) {
			return item.Context, item.URL
		}
	}
	for _, item := range contexts {
		if item.Parent == "" {
			return item.Context, item.URL
		}
	}
	return "", ""
}

type protocolWebSocket struct {
	connection net.Conn
	reader     *bufio.Reader
	messageID  uint64
	stopCancel func() bool
}

func dialProtocol(ctx context.Context, endpoint ControlEndpoint) (*protocolWebSocket, error) {
	connection, err := endpoint.DialLoopback(ctx)
	if err != nil {
		return nil, err
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = connection.SetDeadline(deadline)
	}
	stopCancel := context.AfterFunc(ctx, func() { _ = connection.SetDeadline(time.Now()) })
	reader := bufio.NewReader(connection)
	keyBytes := make([]byte, 16)
	if _, err := rand.Read(keyBytes); err != nil {
		stopCancel()
		connection.Close()
		return nil, err
	}
	key := base64.StdEncoding.EncodeToString(keyBytes)
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://127.0.0.1/", nil)
	if err != nil {
		stopCancel()
		connection.Close()
		return nil, err
	}
	request.Header.Set("Connection", "Upgrade")
	request.Header.Set("Upgrade", "websocket")
	request.Header.Set("Sec-WebSocket-Key", key)
	request.Header.Set("Sec-WebSocket-Version", "13")
	endpoint.RewriteUpgrade(request)
	if err := request.Write(connection); err != nil {
		stopCancel()
		connection.Close()
		return nil, err
	}
	response, err := http.ReadResponse(reader, request)
	if err != nil {
		stopCancel()
		connection.Close()
		return nil, err
	}
	accept := sha1.Sum([]byte(key + webSocketGUID))
	wantAccept := base64.StdEncoding.EncodeToString(accept[:])
	validUpgrade := response.StatusCode == http.StatusSwitchingProtocols && strings.EqualFold(response.Header.Get("Upgrade"), "websocket") && strings.Contains(strings.ToLower(response.Header.Get("Connection")), "upgrade") && response.Header.Get("Sec-WebSocket-Accept") == wantAccept
	if !validUpgrade {
		response.Body.Close()
		stopCancel()
		connection.Close()
		return nil, fmt.Errorf("websocket upgrade rejected with status %s", response.Status)
	}
	return &protocolWebSocket{connection: connection, reader: reader, stopCancel: stopCancel}, nil
}

func (connection *protocolWebSocket) close() {
	connection.stopCancel()
	_ = connection.connection.Close()
}

func (connection *protocolWebSocket) setDeadline(deadline time.Time) {
	connection.stopCancel()
	_ = connection.connection.SetDeadline(deadline)
	connection.stopCancel = func() bool { return false }
}

func (connection *protocolWebSocket) command(ctx context.Context, method string, params json.RawMessage, sessionID string) (json.RawMessage, error) {
	connection.messageID++
	id := connection.messageID
	request := struct {
		ID        uint64          `json:"id"`
		Method    string          `json:"method"`
		Params    json.RawMessage `json:"params,omitempty"`
		SessionID string          `json:"sessionId,omitempty"`
	}{ID: id, Method: method, Params: params, SessionID: sessionID}
	encoded, err := json.Marshal(request)
	if err != nil {
		return nil, err
	}
	if err := connection.writeFrame(webSocketText, encoded); err != nil {
		return nil, err
	}
	for {
		message, err := connection.readMessage()
		if err != nil {
			return nil, fmt.Errorf("%s response: %w", method, err)
		}
		var response struct {
			ID      json.RawMessage `json:"id"`
			Result  json.RawMessage `json:"result"`
			Error   json.RawMessage `json:"error"`
			Message string          `json:"message"`
			Type    string          `json:"type"`
		}
		if err := json.Unmarshal(message, &response); err != nil {
			return nil, err
		}
		if len(response.ID) == 0 || string(response.ID) != strconv.FormatUint(id, 10) {
			continue
		}
		if response.Type == "error" || len(response.Error) > 0 {
			message := response.Message
			if message == "" && len(response.Error) > 0 {
				var detail struct {
					Message string `json:"message"`
				}
				_ = json.Unmarshal(response.Error, &detail)
				message = detail.Message
			}
			if message == "" {
				message = string(response.Error)
			}
			return nil, fmt.Errorf("%s failed: %s", method, message)
		}
		return response.Result, nil
	}
}

func (connection *protocolWebSocket) writeFrame(opcode byte, payload []byte) error {
	if len(payload) > maxProtocolFrame {
		return errors.New("websocket frame exceeds size limit")
	}
	header := make([]byte, 0, 14)
	header = append(header, 0x80|opcode)
	switch {
	case len(payload) < 126:
		header = append(header, 0x80|byte(len(payload)))
	case uint64(len(payload)) <= 65535:
		header = append(header, 0x80|126, 0, 0)
		binary.BigEndian.PutUint16(header[len(header)-2:], uint16(len(payload)))
	default:
		header = append(header, 0x80|127, 0, 0, 0, 0, 0, 0, 0, 0)
		binary.BigEndian.PutUint64(header[len(header)-8:], uint64(len(payload)))
	}
	mask := make([]byte, 4)
	if _, err := rand.Read(mask); err != nil {
		return err
	}
	header = append(header, mask...)
	masked := make([]byte, len(payload))
	for index, value := range payload {
		masked[index] = value ^ mask[index&3]
	}
	if _, err := connection.connection.Write(header); err != nil {
		return err
	}
	_, err := connection.connection.Write(masked)
	return err
}

func (connection *protocolWebSocket) readMessage() ([]byte, error) {
	var message []byte
	messageOpcode := byte(0)
	for {
		var header [2]byte
		if _, err := io.ReadFull(connection.reader, header[:]); err != nil {
			return nil, err
		}
		final := header[0]&0x80 != 0
		opcode := header[0] & 0x0f
		if header[0]&0x70 != 0 {
			return nil, errors.New("websocket frame has reserved bits set")
		}
		length := uint64(header[1] & 0x7f)
		if length == 126 {
			var extended [2]byte
			if _, err := io.ReadFull(connection.reader, extended[:]); err != nil {
				return nil, err
			}
			length = uint64(binary.BigEndian.Uint16(extended[:]))
		}
		if length == 127 {
			var extended [8]byte
			if _, err := io.ReadFull(connection.reader, extended[:]); err != nil {
				return nil, err
			}
			length = binary.BigEndian.Uint64(extended[:])
			if length>>63 != 0 {
				return nil, errors.New("websocket frame has invalid 64-bit length")
			}
		}
		masked := header[1]&0x80 != 0
		if length > maxProtocolFrame || len(message)+int(length) > maxProtocolFrame {
			return nil, errors.New("websocket message exceeds size limit")
		}
		if opcode >= webSocketClose && (!final || length > 125) {
			return nil, errors.New("websocket control frame is invalid")
		}
		var mask [4]byte
		if masked {
			if _, err := io.ReadFull(connection.reader, mask[:]); err != nil {
				return nil, err
			}
		}
		payload := make([]byte, int(length))
		if _, err := io.ReadFull(connection.reader, payload); err != nil {
			return nil, err
		}
		if masked {
			for index := range payload {
				payload[index] ^= mask[index&3]
			}
		}
		if opcode == webSocketPing {
			if err := connection.writeFrame(webSocketPong, payload); err != nil {
				return nil, err
			}
			continue
		}
		if opcode == webSocketPong {
			continue
		}
		if opcode == webSocketClose {
			return nil, io.EOF
		}
		if opcode == webSocketText || opcode == 2 {
			if messageOpcode != 0 {
				return nil, errors.New("websocket message started before previous message ended")
			}
			messageOpcode = opcode
		}
		if opcode == webSocketContinue && messageOpcode == 0 {
			return nil, errors.New("websocket continuation without a message")
		}
		if opcode != webSocketText && opcode != 2 && opcode != webSocketContinue {
			return nil, errors.New("websocket opcode is unsupported")
		}
		message = append(message, payload...)
		if final {
			if messageOpcode != webSocketText {
				return nil, errors.New("websocket message is not text")
			}
			return message, nil
		}
	}
}

type cdpSession struct {
	connection *protocolWebSocket
	sessionID  string
}

func (session *cdpSession) browserCommand(ctx context.Context, method string, params interface{}) (json.RawMessage, error) {
	encoded, err := json.Marshal(params)
	if err != nil {
		return nil, err
	}
	return session.connection.command(ctx, method, encoded, "")
}

func (session *cdpSession) command(ctx context.Context, method string, params interface{}) (json.RawMessage, error) {
	encoded, err := json.Marshal(params)
	if err != nil {
		return nil, err
	}
	return session.connection.command(ctx, method, encoded, session.sessionID)
}

func (session *cdpSession) commandNoResult(ctx context.Context, method string, params interface{}) error {
	_, err := session.command(ctx, method, params)
	return err
}

func (session *cdpSession) attachPage(ctx context.Context) error {
	result, err := session.browserCommand(ctx, "Target.getTargets", struct{}{})
	if err != nil {
		return err
	}
	var response struct {
		TargetInfos []struct {
			TargetID string `json:"targetId"`
			Type     string `json:"type"`
			URL      string `json:"url"`
		} `json:"targetInfos"`
	}
	if err := json.Unmarshal(result, &response); err != nil {
		return err
	}
	targetID := ""
	for _, item := range response.TargetInfos {
		if item.Type == "page" && !internalPageURL(item.URL) {
			targetID = item.TargetID
			break
		}
	}
	if targetID == "" {
		for _, item := range response.TargetInfos {
			if item.Type == "page" {
				targetID = item.TargetID
				break
			}
		}
	}
	if targetID == "" {
		created, err := session.browserCommand(ctx, "Target.createTarget", struct {
			URL string `json:"url"`
		}{URL: "about:blank"})
		if err != nil {
			return err
		}
		var response struct {
			TargetID string `json:"targetId"`
		}
		if err := json.Unmarshal(created, &response); err != nil {
			return err
		}
		targetID = response.TargetID
	}
	return session.attachTarget(ctx, targetID)
}

func (session *cdpSession) attachTarget(ctx context.Context, targetID string) error {
	result, err := session.browserCommand(ctx, "Target.attachToTarget", struct {
		TargetID string `json:"targetId"`
		Flatten  bool   `json:"flatten"`
	}{TargetID: targetID, Flatten: true})
	if err != nil {
		return err
	}
	var response struct {
		SessionID string `json:"sessionId"`
	}
	if err := json.Unmarshal(result, &response); err != nil {
		return err
	}
	session.sessionID = response.SessionID
	return nil
}

func (session *cdpSession) closeTarget(targetID string) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, _ = session.browserCommand(ctx, "Target.closeTarget", struct {
		TargetID string `json:"targetId"`
	}{TargetID: targetID})
}

func (session *cdpSession) evaluate(ctx context.Context, expression string) (json.RawMessage, error) {
	result, err := session.command(ctx, "Runtime.evaluate", struct {
		Expression    string `json:"expression"`
		ReturnByValue bool   `json:"returnByValue"`
		AwaitPromise  bool   `json:"awaitPromise"`
	}{Expression: expression, ReturnByValue: true, AwaitPromise: true})
	if err != nil {
		return nil, err
	}
	var response struct {
		ExceptionDetails json.RawMessage `json:"exceptionDetails"`
		Result           struct {
			Value json.RawMessage `json:"value"`
		} `json:"result"`
	}
	if err := json.Unmarshal(result, &response); err != nil {
		return nil, err
	}
	if len(response.ExceptionDetails) > 0 && string(response.ExceptionDetails) != "null" {
		return nil, fmt.Errorf("Runtime.evaluate failed: %s", response.ExceptionDetails)
	}
	return response.Result.Value, nil
}

func (session *cdpSession) waitComplete(ctx context.Context) error {
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	for {
		value, err := session.evaluate(ctx, "document.readyState === 'complete'")
		if err != nil {
			return err
		}
		var complete bool
		if err := json.Unmarshal(value, &complete); err != nil {
			return err
		}
		if complete {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

func (session *cdpSession) stabilityState(ctx context.Context) (string, error) {
	value, err := session.evaluate(ctx, `new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(()=>resolve(document.readyState+'|'+JSON.stringify([innerWidth,innerHeight,scrollX,scrollY])))))`)
	if err != nil {
		return "", err
	}
	var state string
	if err := json.Unmarshal(value, &state); err != nil {
		return "", err
	}
	return state, nil
}

type bidiSession struct {
	connection *protocolWebSocket
	contextURL string
}

func (session *bidiSession) command(ctx context.Context, method string, params interface{}) (json.RawMessage, error) {
	encoded, err := json.Marshal(params)
	if err != nil {
		return nil, err
	}
	return session.connection.command(ctx, method, encoded, "")
}

func (session *bidiSession) end() error {
	ctx, cancel := context.WithTimeout(context.Background(), 750*time.Millisecond)
	defer cancel()
	deadline, _ := ctx.Deadline()
	session.connection.setDeadline(deadline)
	_, err := session.command(ctx, "session.end", struct{}{})
	return err
}

func (session *bidiSession) evaluate(ctx context.Context, contextID, expression string, awaitPromise bool) (json.RawMessage, error) {
	result, err := session.command(ctx, "script.evaluate", struct {
		Expression string `json:"expression"`
		Target     struct {
			Context string `json:"context"`
		} `json:"target"`
		AwaitPromise    bool   `json:"awaitPromise"`
		ResultOwnership string `json:"resultOwnership"`
	}{Expression: expression, Target: struct {
		Context string `json:"context"`
	}{Context: contextID}, AwaitPromise: awaitPromise, ResultOwnership: "none"})
	if err != nil {
		return nil, err
	}
	var response struct {
		Type   string          `json:"type"`
		Value  json.RawMessage `json:"value"`
		Result struct {
			Type  string          `json:"type"`
			Value json.RawMessage `json:"value"`
		} `json:"result"`
	}
	if err := json.Unmarshal(result, &response); err != nil {
		return nil, err
	}
	if response.Type == "error" || response.Type == "exception" || response.Result.Type == "exception" {
		return nil, fmt.Errorf("script.evaluate failed: %s", result)
	}
	if len(response.Result.Value) > 0 {
		return response.Result.Value, nil
	}
	if len(response.Value) > 0 {
		return response.Value, nil
	}
	return response.Result.Value, nil
}

func (session *bidiSession) stabilityState(ctx context.Context, contextID string) (string, error) {
	if strings.HasPrefix(session.contextURL, "about:") && session.contextURL != "about:blank" {
		return "complete|" + session.contextURL, nil
	}
	value, err := session.evaluate(ctx, contextID, `new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(()=>resolve(document.readyState+'|'+JSON.stringify([innerWidth,innerHeight,scrollX,scrollY])))))`, true)
	if err != nil {
		return "", err
	}
	var state string
	if err := json.Unmarshal(value, &state); err != nil {
		return "", err
	}
	return state, nil
}

func (session *bidiSession) performActions(ctx context.Context, contextID string, actions []bidiInputSource) error {
	_, err := session.command(ctx, "input.performActions", struct {
		Context string            `json:"context"`
		Actions []bidiInputSource `json:"actions"`
	}{Context: contextID, Actions: actions})
	return err
}

func (session *bidiSession) closeContext(ctx context.Context, contextID string) {
	_, _ = session.command(ctx, "browsingContext.close", struct {
		Context string `json:"context"`
	}{Context: contextID})
}

type bidiInputSource struct {
	Type       string                 `json:"type"`
	ID         string                 `json:"id"`
	Parameters *bidiPointerParameters `json:"parameters,omitempty"`
	Actions    []bidiInputAction      `json:"actions"`
}

type bidiPointerParameters struct {
	PointerType string `json:"pointerType"`
}

type bidiInputAction struct {
	Type     string `json:"type"`
	Value    string `json:"value,omitempty"`
	X        *int   `json:"x,omitempty"`
	Y        *int   `json:"y,omitempty"`
	Button   *int   `json:"button,omitempty"`
	DeltaX   *int   `json:"deltaX,omitempty"`
	DeltaY   *int   `json:"deltaY,omitempty"`
	Duration int    `json:"duration,omitempty"`
}

type cdpMouseEvent struct {
	Type       string  `json:"type"`
	X          int     `json:"x"`
	Y          int     `json:"y"`
	Button     string  `json:"button,omitempty"`
	Buttons    int     `json:"buttons,omitempty"`
	ClickCount int     `json:"clickCount,omitempty"`
	DeltaX     int     `json:"deltaX"`
	DeltaY     int     `json:"deltaY"`
	Force      float64 `json:"force,omitempty"`
}

type cdpKeyEvent struct {
	Type                  string `json:"type"`
	Modifiers             int    `json:"modifiers,omitempty"`
	Key                   string `json:"key"`
	Code                  string `json:"code"`
	WindowsVirtualKeyCode int    `json:"windowsVirtualKeyCode,omitempty"`
	Text                  string `json:"text,omitempty"`
	UnmodifiedText        string `json:"unmodifiedText,omitempty"`
}

type protocolKey struct {
	key            string
	code           string
	text           string
	unmodifiedText string
	virtualKey     int
	modifiers      int
	bidiKey        string
	bidiModifiers  []string
}

func parseProtocolKey(raw string) (protocolKey, error) {
	parts := strings.Split(strings.TrimSpace(raw), "+")
	if len(parts) == 0 || parts[len(parts)-1] == "" {
		return protocolKey{}, errors.New("invalid key")
	}
	var modifiers int
	var bidiModifiers []string
	for _, part := range parts[:len(parts)-1] {
		switch strings.ToLower(part) {
		case "ctrl", "control":
			modifiers |= 2
			bidiModifiers = append(bidiModifiers, "\uE009")
		case "meta", "cmd", "command":
			modifiers |= 4
			bidiModifiers = append(bidiModifiers, "\uE03D")
		case "alt", "option":
			modifiers |= 1
			bidiModifiers = append(bidiModifiers, "\uE00A")
		case "shift":
			modifiers |= 8
			bidiModifiers = append(bidiModifiers, "\uE008")
		default:
			return protocolKey{}, fmt.Errorf("unsupported key modifier %q", part)
		}
	}
	name := parts[len(parts)-1]
	lower := strings.ToLower(name)
	keyNames := map[string]protocolKey{
		"enter":      {key: "Enter", code: "Enter", text: "\r", unmodifiedText: "\r", virtualKey: 13, bidiKey: "\uE007"},
		"return":     {key: "Enter", code: "Enter", text: "\r", unmodifiedText: "\r", virtualKey: 13, bidiKey: "\uE007"},
		"tab":        {key: "Tab", code: "Tab", virtualKey: 9, bidiKey: "\uE004"},
		"backspace":  {key: "Backspace", code: "Backspace", virtualKey: 8, bidiKey: "\uE003"},
		"escape":     {key: "Escape", code: "Escape", virtualKey: 27, bidiKey: "\uE00C"},
		"esc":        {key: "Escape", code: "Escape", virtualKey: 27, bidiKey: "\uE00C"},
		"space":      {key: " ", code: "Space", text: " ", unmodifiedText: " ", virtualKey: 32, bidiKey: "\uE00D"},
		"arrowup":    {key: "ArrowUp", code: "ArrowUp", virtualKey: 38, bidiKey: "\uE013"},
		"arrowdown":  {key: "ArrowDown", code: "ArrowDown", virtualKey: 40, bidiKey: "\uE015"},
		"arrowleft":  {key: "ArrowLeft", code: "ArrowLeft", virtualKey: 37, bidiKey: "\uE012"},
		"arrowright": {key: "ArrowRight", code: "ArrowRight", virtualKey: 39, bidiKey: "\uE014"},
		"delete":     {key: "Delete", code: "Delete", virtualKey: 46, bidiKey: "\uE017"},
		"home":       {key: "Home", code: "Home", virtualKey: 36, bidiKey: "\uE011"},
		"end":        {key: "End", code: "End", virtualKey: 35, bidiKey: "\uE010"},
		"pageup":     {key: "PageUp", code: "PageUp", virtualKey: 33, bidiKey: "\uE00E"},
		"pagedown":   {key: "PageDown", code: "PageDown", virtualKey: 34, bidiKey: "\uE00F"},
	}
	parsed, found := keyNames[lower]
	if !found {
		parsed, found = protocolCharacterKey(name)
	}
	if !found {
		return protocolKey{}, fmt.Errorf("unsupported key %q", name)
	}
	parsed.modifiers = modifiers
	parsed.bidiModifiers = bidiModifiers
	if modifiers&8 != 0 && parsed.text != "" && len([]rune(parsed.text)) == 1 {
		parsed.key = strings.ToUpper(parsed.key)
		parsed.text = strings.ToUpper(parsed.text)
	}
	return parsed, nil
}

func protocolCharacterKey(value string) (protocolKey, bool) {
	runes := []rune(value)
	if len(runes) != 1 {
		return protocolKey{}, false
	}
	key := runes[0]
	parsed := protocolKey{key: string(key), text: string(key), bidiKey: string(key)}
	if key >= 'a' && key <= 'z' || key >= 'A' && key <= 'Z' {
		parsed.code = "Key" + strings.ToUpper(string(key))
		parsed.virtualKey = int([]rune(strings.ToUpper(string(key)))[0])
		parsed.unmodifiedText = strings.ToLower(string(key))
		if key >= 'A' && key <= 'Z' {
			parsed.modifiers |= 8
		}
		return parsed, true
	}
	if key >= '0' && key <= '9' {
		parsed.code = "Digit" + string(key)
		parsed.virtualKey = int(key)
		parsed.unmodifiedText = string(key)
		return parsed, true
	}
	codes := map[rune]string{
		'-': "Minus", '=': "Equal", '[': "BracketLeft", ']': "BracketRight", '\\': "Backslash",
		';': "Semicolon", '\'': "Quote", ',': "Comma", '.': "Period", '/': "Slash", '`': "Backquote",
	}
	parsed.code = codes[key]
	if parsed.code == "" && key <= 0x7f {
		parsed.virtualKey = int(key)
	}
	parsed.unmodifiedText = string(key)
	return parsed, true
}

func protocolMouseButton(raw string) (string, int, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "1", "left":
		return "left", 0, nil
	case "2", "middle":
		return "middle", 1, nil
	case "3", "right":
		return "right", 2, nil
	default:
		return "", 0, fmt.Errorf("unsupported mouse button %q", raw)
	}
}

func buttonNumberBit(button int) int {
	switch button {
	case 0:
		return 1
	case 1:
		return 4
	default:
		return 2
	}
}

func validateProtocolURL(rawURL string) (*url.URL, error) {
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Scheme != "http" && parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil {
		return nil, errors.New("navigation URL must be an HTTP or HTTPS URL without credentials")
	}
	return parsed, nil
}

func internalPageURL(rawURL string) bool {
	return strings.HasPrefix(rawURL, "chrome://") || strings.HasPrefix(rawURL, "chrome-extension://") ||
		strings.HasPrefix(rawURL, "devtools://") || strings.HasPrefix(rawURL, "about:") || strings.HasPrefix(rawURL, "moz-extension://")
}
