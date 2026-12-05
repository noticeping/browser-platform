package nodeweb

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"browser-platform/v3/internal/mcpserver"
	"browser-platform/v3/internal/noderuntime"
)

func (s *Server) centerFingerprintCheck(w http.ResponseWriter, r *http.Request, browserID string) {
	if r.Method == http.MethodGet {
		s.getFingerprintCheck(w, browserID)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var request struct {
		Observed *noderuntime.FP5Observed `json:"observed"`
	}
	decodeErr := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&request)
	if decodeErr != nil && !errors.Is(decodeErr, io.EOF) {
		http.Error(w, "invalid fingerprint observation", http.StatusBadRequest)
		return
	}
	browser, err := s.store.LoadBrowser(browserID)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	var expected noderuntime.FingerprintConfig
	if err := json.Unmarshal([]byte(browser.Config.FingerprintJSON), &expected); err != nil {
		http.Error(w, "fingerprint configuration unavailable", http.StatusInternalServerError)
		return
	}
	observed := request.Observed
	if observed == nil {
		if browser.Config.DisplayDriver == "direct" && noderuntime.ParseBrowserPolicy(browser.Config.PolicyJSON).DisableControlPort {
			s.writeNodeActionError(w, http.StatusConflict, "fingerprint probe failed", "fp5", browserID,
				errors.New("该实例已开启纯净人工模式（零调试端口），不支持后台静默 FP5 自检；如需自检请先在「运行策略」中关闭该开关并重启实例"))
			return
		}
		observed, err = s.probeFingerprint(r.Context(), browserID)
		if err != nil {
			s.writeNodeActionError(w, http.StatusBadGateway, "fingerprint probe failed", "fp5", browserID, err)
			return
		}
	}
	report := noderuntime.EvaluateFP5(browserID, browser.Config.Engine, browser.Config.EngineVersion, expected, observed, time.Now().Unix())
	encoded, err := json.Marshal(report)
	if err != nil || s.store.SetSetting("fp5:"+browserID, string(encoded)) != nil {
		http.Error(w, "fingerprint report storage failed", http.StatusInternalServerError)
		return
	}
	writeNodeJSON(w, http.StatusOK, report)
}

func (s *Server) getFingerprintCheck(w http.ResponseWriter, browserID string) {
	browser, err := s.store.LoadBrowser(browserID)
	if err != nil {
		http.Error(w, "browser not found", http.StatusNotFound)
		return
	}
	var expected noderuntime.FingerprintConfig
	if err := json.Unmarshal([]byte(browser.Config.FingerprintJSON), &expected); err != nil {
		http.Error(w, "fingerprint configuration unavailable", http.StatusInternalServerError)
		return
	}
	var report *noderuntime.FP5Report
	encoded, err := s.store.GetSetting("fp5:" + browserID)
	if err == nil {
		report = new(noderuntime.FP5Report)
		if err := json.Unmarshal([]byte(encoded), report); err != nil {
			http.Error(w, "fingerprint report is invalid", http.StatusInternalServerError)
			return
		}
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		http.Error(w, "fingerprint report unavailable", http.StatusInternalServerError)
		return
	}
	writeNodeJSON(w, http.StatusOK, struct {
		Report            *noderuntime.FP5Report        `json:"report"`
		FingerprintConfig noderuntime.FingerprintConfig `json:"fingerprint_config"`
	}{Report: report, FingerprintConfig: expected})
}

func (s *Server) probeFingerprint(ctx context.Context, browserID string) (*noderuntime.FP5Observed, error) {
	browser, err := s.store.LoadBrowser(browserID)
	if err != nil || browser.RunState != "running" {
		return nil, errors.New("browser is not running")
	}
	target, err := (mcpTargets{server: s}).Target(browserID)
	if err != nil || !target.Capabilities().VisualInput {
		return nil, errors.New("browser display is unavailable")
	}
	if socketTarget, ok := target.(*noderuntime.SocketTarget); ok {
		return runDockerFingerprintProbe(ctx, socketTarget, s.manager.DisplayDir(browserID), s.manager.ControlDir(browserID))
	}
	return runFingerprintProbe(ctx, target, func(addr string) {
		s.manager.SetLoopbackBypass(browserID, addr)
	})
}

func runFingerprintProbe(ctx context.Context, target mcpserver.AutomationTarget, setBypass func(string)) (*noderuntime.FP5Observed, error) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	defer listener.Close()
	if setBypass != nil {
		setBypass(listener.Addr().String())
		defer setBypass("")
	}
	probeServer, observations := newFingerprintProbeServer()
	go func() { _ = probeServer.Serve(listener) }()
	defer probeServer.Close()
	probeCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	return driveFingerprintProbe(probeCtx, target, "http://"+listener.Addr().String()+"/probe", observations)
}

func newFingerprintProbeServer() (*http.Server, chan *noderuntime.FP5Observed) {
	observations := make(chan *noderuntime.FP5Observed, 1)
	var headersMu sync.Mutex
	var probeUserAgent, probeAcceptLanguage string
	mux := http.NewServeMux()
	mux.HandleFunc("/probe", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		headersMu.Lock()
		probeUserAgent = r.Header.Get("User-Agent")
		probeAcceptLanguage = r.Header.Get("Accept-Language")
		headersMu.Unlock()
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, fingerprintProbeHTML)
	})
	mux.HandleFunc("/observe", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var observed noderuntime.FP5Observed
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&observed); err != nil {
			http.Error(w, "invalid observation", http.StatusBadRequest)
			return
		}
		headersMu.Lock()
		if probeUserAgent == "" {
			probeUserAgent = r.Header.Get("User-Agent")
		}
		if probeAcceptLanguage == "" {
			probeAcceptLanguage = r.Header.Get("Accept-Language")
		}
		if observed.HTTPUserAgent == "" {
			observed.HTTPUserAgent = probeUserAgent
		}
		if observed.HTTPAcceptLanguage == "" {
			observed.HTTPAcceptLanguage = probeAcceptLanguage
		}
		headersMu.Unlock()
		select {
		case observations <- &observed:
			w.WriteHeader(http.StatusAccepted)
		default:
			w.WriteHeader(http.StatusAccepted)
		}
	})
	return &http.Server{Handler: mux, ReadHeaderTimeout: time.Second}, observations
}

func driveFingerprintProbe(ctx context.Context, target mcpserver.AutomationTarget, probeURL string, observations <-chan *noderuntime.FP5Observed) (*noderuntime.FP5Observed, error) {
	if protocolTarget, ok := target.(*noderuntime.ProtocolTarget); ok {
		return protocolTarget.ProbeURLInBackground(ctx, probeURL, func(waitCtx context.Context) (*noderuntime.FP5Observed, error) {
			select {
			case observed := <-observations:
				return observed, nil
			case <-waitCtx.Done():
				return nil, waitCtx.Err()
			}
		})
	}
	if err := target.PressKey(ctx, "ctrl+t"); err != nil {
		return nil, err
	}
	defer func() {
		closeCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = target.PressKey(closeCtx, "ctrl+w")
	}()
	pause := time.NewTimer(150 * time.Millisecond)
	select {
	case <-ctx.Done():
		pause.Stop()
		return nil, ctx.Err()
	case <-pause.C:
	}
	if err := target.Navigate(ctx, probeURL); err != nil {
		return nil, err
	}
	select {
	case observed := <-observations:
		return observed, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func runDockerFingerprintProbe(ctx context.Context, target *noderuntime.SocketTarget, displayDir, controlDir string) (*noderuntime.FP5Observed, error) {
	if displayDir == "" || controlDir == "" {
		return nil, errors.New("browser runtime directories unavailable")
	}
	probeCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	probePaths := []string{filepath.Join(displayDir, "fp5-probe.sock"), filepath.Join(controlDir, "fp5-probe.sock")}
	listeners := make([]net.Listener, 0, len(probePaths))
	for _, path := range probePaths {
		_ = os.Remove(path)
		listener, err := net.Listen("unix", path)
		if err != nil {
			for i, existing := range listeners {
				_ = existing.Close()
				_ = os.Remove(probePaths[i])
			}
			return nil, err
		}
		if err := os.Chmod(path, 0o600); err != nil {
			listener.Close()
			_ = os.Remove(path)
			for i, existing := range listeners {
				_ = existing.Close()
				_ = os.Remove(probePaths[i])
			}
			return nil, err
		}
		listeners = append(listeners, listener)
	}
	defer func() {
		for i, listener := range listeners {
			_ = listener.Close()
			_ = os.Remove(probePaths[i])
		}
	}()
	probeServer, observations := newFingerprintProbeServer()
	for _, listener := range listeners {
		go func(listener net.Listener) { _ = probeServer.Serve(listener) }(listener)
	}
	defer probeServer.Close()
	probeAddr, closeBridge, err := target.OpenProbeBridge(probeCtx)
	if err != nil {
		return nil, err
	}
	defer closeBridge()
	addressPath := filepath.Join(controlDir, "fp5-probe.addr")
	_ = os.Remove(addressPath)
	if err := os.WriteFile(addressPath, []byte(probeAddr), 0o600); err != nil {
		return nil, err
	}
	defer os.Remove(addressPath)
	return driveFingerprintProbe(probeCtx, target, "http://"+probeAddr+"/probe", observations)
}

const fingerprintProbeHTML = `<!doctype html><meta charset="utf-8"><script>(async()=>{const n=navigator,s=screen;let webglRenderer='无 WebGL 上下文',canvasHash='',storageQuotaMB=0,webrtcLeak='disabled';try{const c=document.createElement('canvas'),g=c.getContext('webgl2')||c.getContext('webgl')||c.getContext('experimental-webgl');if(g){const e=g.getExtension('WEBGL_debug_renderer_info'),v=e?g.getParameter(e.UNMASKED_VENDOR_WEBGL):g.getParameter(g.VENDOR),r=e?g.getParameter(e.UNMASKED_RENDERER_WEBGL):g.getParameter(g.RENDERER);webglRenderer=[v,r].filter(Boolean).join(' / ')||'已启用 WebGL'}}catch{}try{const c=document.createElement('canvas'),x=c.getContext('2d');c.width=160;c.height=48;x.textBaseline='top';x.font='14px sans-serif';x.fillStyle='#159';x.fillRect(4,4,90,24);x.fillStyle='#f30';x.fillText('fp5-canvas',8,8);let h=0x811c9dc5;const data=c.toDataURL();for(let i=0;i<data.length;i++)h=Math.imul(h^data.charCodeAt(i),0x01000193)>>>0;canvasHash=h.toString(16).padStart(8,'0')}catch{}try{const estimate=await n.storage?.estimate?.();if(estimate&&estimate.quota)storageQuotaMB=Math.round(estimate.quota/1048576)}catch{}try{if(typeof RTCPeerConnection!=='function')throw new Error('unavailable');const pc=new RTCPeerConnection({iceServers:[]}),ips=new Set();pc.createDataChannel('fp5');const gathered=new Promise(resolve=>{const timer=setTimeout(()=>resolve(),450);pc.onicecandidate=e=>{if(!e.candidate){clearTimeout(timer);resolve();return}const candidate=e.candidate,raw=candidate.address||candidate.candidate.split(/\s+/)[4]||'';if(!raw||raw.endsWith('.local'))return;if(/^(?:\d{1,3}\.){3}\d{1,3}$/.test(raw)||raw.includes(':'))ips.add(raw)}});const offer=await pc.createOffer();await pc.setLocalDescription(offer);await gathered;pc.close();webrtcLeak=ips.size?[...ips].join(','):'none'}catch{webrtcLeak='disabled'}const d={user_agent:n.userAgent,platform:n.platform,language:n.language,languages:n.languages,timezone:Intl.DateTimeFormat().resolvedOptions().timeZone,hardware_concurrency:n.hardwareConcurrency||0,device_memory:n.deviceMemory||0,screen_width:s.width,screen_height:s.height,avail_width:s.availWidth,avail_height:s.availHeight,inner_width:innerWidth,inner_height:innerHeight,device_pixel_ratio:devicePixelRatio,webdriver:n.webdriver,intl_locale:Intl.DateTimeFormat().resolvedOptions().locale||'',webgl_renderer:webglRenderer,canvas_hash:canvasHash,webrtc_leak:webrtcLeak,storage_quota_mb:storageQuotaMB};fetch('/observe',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(d)}).catch(()=>{})})()</script>`
