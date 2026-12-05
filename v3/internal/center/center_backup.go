package center

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"browser-platform/v3/internal/backupsink"
	"browser-platform/v3/internal/buildinfo"
	"browser-platform/v3/internal/capsule"
	"browser-platform/v3/internal/centerbackup"
)

const centerBackupScopeID = "_center"
const centerStateBackupSetting = "center_state_backup_json"

var errCenterBackupPassphrase = errors.New("请先在「密码与主口令」中设置恢复主口令，再开启中心加密灾备")
var errCenterBackupSink = errors.New("请先配置 S3 / Cloudflare R2 或本地归档目录")

func formatHumanBytes(size int64) string {
	switch {
	case size >= 1<<30:
		return fmt.Sprintf("%.2f GiB", float64(size)/(1<<30))
	case size >= 1<<20:
		return fmt.Sprintf("%.2f MiB", float64(size)/(1<<20))
	case size >= 1<<10:
		return fmt.Sprintf("%.1f KiB", float64(size)/(1<<10))
	default:
		return fmt.Sprintf("%d B", size)
	}
}

type CenterStateBackupConfig struct {
	Enabled       bool   `json:"enabled"`
	IntervalHours int    `json:"interval_hours"`
	KeepCount     int    `json:"keep_count"`
	LastSeq       uint64 `json:"last_seq,omitempty"`
	LastBackupAt  int64  `json:"last_backup_at,omitempty"`
	LastSizeBytes int64  `json:"last_size_bytes,omitempty"`
	LastSHA256    string `json:"last_sha256,omitempty"`
	LastError     string `json:"last_error,omitempty"`
}

func (s *Server) GetCenterStateBackupConfig() CenterStateBackupConfig {
	var cfg CenterStateBackupConfig
	if raw, err := s.store.GetSetting(centerStateBackupSetting); err == nil {
		if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
			cfg = CenterStateBackupConfig{}
		}
	}
	if cfg.IntervalHours == 0 {
		cfg.IntervalHours = 6
	}
	if cfg.KeepCount == 0 {
		cfg.KeepCount = 7
	}
	return cfg
}

func (s *Server) SaveCenterStateBackupConfig(enabled bool, intervalHours, keepCount int) error {
	switch intervalHours {
	case 1, 6, 12, 24:
	default:
		return errors.New("灾备间隔必须为 1、6、12 或 24 小时")
	}
	if keepCount < 1 || keepCount > 30 {
		return errors.New("灾备保留份数必须在 1 至 30 之间")
	}
	s.stateBackupMu.Lock()
	defer s.stateBackupMu.Unlock()
	if enabled && !s.HasConfiguredRecoveryPassphrase() {
		return errCenterBackupPassphrase
	}
	if enabled && s.currentRemoteSink() == nil {
		return errCenterBackupSink
	}
	cfg := s.GetCenterStateBackupConfig()
	cfg.Enabled, cfg.IntervalHours, cfg.KeepCount = enabled, intervalHours, keepCount
	return s.saveCenterStateBackupConfig(cfg)
}

func (s *Server) saveCenterStateBackupConfig(cfg CenterStateBackupConfig) error {
	data, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	return s.store.SetSetting(centerStateBackupSetting, string(data))
}

func (s *Server) ExportEncryptedCenterBackup(ctx context.Context, dst io.Writer) (string, int64, error) {
	if !s.HasConfiguredRecoveryPassphrase() {
		return "", 0, errCenterBackupPassphrase
	}
	return s.exportEncryptedCenterBackup(ctx, dst, true)
}

func (s *Server) exportEncryptedCenterBackup(ctx context.Context, dst io.Writer, includeLocalBrowserNames bool) (string, int64, error) {
	if err := ctx.Err(); err != nil {
		return "", 0, err
	}
	db, err := os.CreateTemp(s.cfg.Dir, ".center-backup-*.db")
	if err != nil {
		return "", 0, err
	}
	defer os.Remove(db.Name())
	if err := db.Close(); err != nil {
		return "", 0, err
	}
	if err := os.Remove(db.Name()); err != nil {
		return "", 0, err
	}
	if includeLocalBrowserNames {
		err = s.store.BackupVacuumInto(db.Name())
	}
	if !includeLocalBrowserNames {
		err = s.store.BackupVacuumIntoWithoutSetting(db.Name(), deletedBrowserNamesSetting)
	}
	if err != nil {
		return "", 0, err
	}
	input := centerbackup.PackInput{DBPath: db.Name(), CenterVersion: buildinfo.Short()}
	defer func() {
		clear(input.CAJSON)
		clear(input.SecretKey)
		clear(input.VaultKeyJSON)
		clear(input.CASigner)
	}()
	if err := s.readCenterBackupKeys(&input); err != nil {
		return "", 0, err
	}
	if err := ctx.Err(); err != nil {
		return "", 0, err
	}
	return centerbackup.Pack(input, dst)
}

func (s *Server) readCenterBackupKeys(input *centerbackup.PackInput) error {
	s.vaultMu.Lock()
	defer s.vaultMu.Unlock()
	for _, file := range []struct {
		name string
		data *[]byte
	}{
		{"ca.json", &input.CAJSON},
		{"secret.key", &input.SecretKey},
		{"vault_key.json", &input.VaultKeyJSON},
	} {
		data, err := os.ReadFile(filepath.Join(s.cfg.Dir, file.name))
		if err != nil {
			return err
		}
		*file.data = data
	}
	input.Vault = capsule.VaultKeyPair{PublicKey: bytes.Clone(s.vaultKey.PublicKey), PassSlot: s.vaultKey.PassSlot}
	input.EncKeyID = s.encKeyID
	input.CASigner = bytes.Clone(s.ca.privateKey)
	input.CACertPEM = bytes.Clone(s.ca.certificatePEM)
	return nil
}

func (s *Server) RunCenterStateBackupNow(ctx context.Context) (CenterStateBackupConfig, error) {
	return s.runCenterStateBackup(ctx, false)
}

func (s *Server) runCenterStateBackup(ctx context.Context, scheduled bool) (CenterStateBackupConfig, error) {
	s.stateBackupMu.Lock()
	defer s.stateBackupMu.Unlock()
	cfg := s.GetCenterStateBackupConfig()
	if scheduled && (!cfg.Enabled || s.now().Unix()-cfg.LastBackupAt < int64(cfg.IntervalHours)*3600) {
		return cfg, nil
	}
	configured := s.HasConfiguredRecoveryPassphrase()
	sink := s.currentRemoteSink()
	if scheduled && (!configured || sink == nil) {
		return cfg, nil
	}
	var err error
	switch {
	case !configured:
		err = errCenterBackupPassphrase
	case sink == nil:
		err = errCenterBackupSink
	default:
		err = s.uploadCenterStateBackup(ctx, sink, &cfg)
	}
	cfg.LastError = ""
	if err != nil {
		cfg.LastError = err.Error()
	}
	if saveErr := s.saveCenterStateBackupConfig(cfg); saveErr != nil {
		err = errors.Join(err, saveErr)
		cfg.LastError = err.Error()
	}
	s.appendCommandLog("center_state_backup", "", "", err)
	return cfg, err
}

func (s *Server) uploadCenterStateBackup(ctx context.Context, sink backupsink.Sink, cfg *CenterStateBackupConfig) error {
	lastSeq := cfg.LastSeq
	if lister, ok := sink.(backupsink.SeqLister); ok {
		seqs, err := lister.ListSeqs(ctx, centerBackupScopeID)
		if err != nil {
			return fmt.Errorf("list center backups: %w", err)
		}
		for _, seq := range seqs {
			lastSeq = max(lastSeq, seq)
		}
	}
	if lastSeq == math.MaxUint64 {
		return errors.New("center backup sequence exhausted")
	}
	nextSeq := lastSeq + 1
	file, err := os.CreateTemp(s.cfg.Dir, ".center-backup-*.bpcenter")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	digest, size, exportErr := s.exportEncryptedCenterBackup(ctx, file, false)
	if err := errors.Join(exportErr, file.Close()); err != nil {
		return err
	}
	if err := sink.Put(ctx, centerBackupScopeID, nextSeq, file.Name(), digest); err != nil {
		return fmt.Errorf("upload center backup: %w", err)
	}
	cfg.LastSeq, cfg.LastBackupAt = nextSeq, s.now().Unix()
	cfg.LastSizeBytes, cfg.LastSHA256 = size, digest
	if err := sink.Prune(ctx, centerBackupScopeID, cfg.KeepCount); err != nil {
		return fmt.Errorf("prune center backups: %w", err)
	}
	return nil
}

func (s *Server) centerStateBackupLoop() {
	defer s.bgWG.Done()
	ticker := time.NewTicker(s.stateBackupTick)
	defer ticker.Stop()
	for {
		select {
		case <-s.stopBg:
			return
		case <-ticker.C:
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			_, _ = s.runCenterStateBackup(ctx, true)
			cancel()
			s.renewActiveJumpGrants()
		}
	}
}

func (s *Server) saveCenterStateBackupAction(w http.ResponseWriter, r *http.Request, sessionID string) {
	enabled := r.FormValue("enabled")
	interval, _ := strconv.Atoi(r.FormValue("interval_hours"))
	keep, _ := strconv.Atoi(r.FormValue("keep_count"))
	notice, tone := "中心加密灾备配置已保存", "success"
	if err := s.SaveCenterStateBackupConfig(enabled == "1" || enabled == "on", interval, keep); err != nil {
		notice, tone = err.Error(), "danger"
	}
	s.setFlash(sessionID, notice, tone)
	http.Redirect(w, r, "/settings?tab=backup&subtab=center", http.StatusSeeOther)
}

func (s *Server) runCenterStateBackupAction(w http.ResponseWriter, r *http.Request, sessionID string) {
	cfg, err := s.RunCenterStateBackupNow(r.Context())
	if err != nil {
		s.setFlash(sessionID, "中心加密灾备失败："+err.Error(), "danger")
		http.Redirect(w, r, "/settings?tab=backup&subtab=center", http.StatusSeeOther)
		return
	}
	s.setFlash(sessionID, fmt.Sprintf("中心加密灾备 #%d 已完成（%s）", cfg.LastSeq, formatHumanBytes(cfg.LastSizeBytes)), "success")
	http.Redirect(w, r, "/settings?tab=backup&subtab=center", http.StatusSeeOther)
}

func (s *Server) downloadCenterStateBackup(w http.ResponseWriter, r *http.Request, sessionID string) {
	if !s.HasConfiguredRecoveryPassphrase() {
		s.setFlash(sessionID, errCenterBackupPassphrase.Error(), "danger")
		http.Redirect(w, r, "/settings?tab=backup&subtab=center", http.StatusSeeOther)
		return
	}
	file, err := os.CreateTemp(s.cfg.Dir, ".center-backup-*.bpcenter")
	if err != nil {
		http.Error(w, "center backup export failed", http.StatusInternalServerError)
		return
	}
	defer os.Remove(file.Name())
	defer file.Close()
	if _, _, err := s.exportEncryptedCenterBackup(r.Context(), file, true); err != nil {
		s.setFlash(sessionID, "导出中心加密灾备失败："+err.Error(), "danger")
		http.Redirect(w, r, "/settings?tab=backup&subtab=center", http.StatusSeeOther)
		return
	}
	now := s.now().UTC()
	name := "bp-center-backup-" + now.Format("20060102-150405") + ".bpcenter"
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", "attachment; filename=\""+name+"\"")
	w.Header().Set("Cache-Control", "no-store")
	http.ServeContent(w, r, name, now, file)
}

func buildCenterRestoreCommand(backup CenterBackupConfig) string {
	const restore = "BP_RECOVERY_PASSPHRASE=\"<填写恢复主口令>\" bp-center restore --dir /var/lib/bp-center"
	escape := strings.NewReplacer("\\", "\\\\", "\"", "\\\"", "$", "\\$", "`", "\\`").Replace
	switch backup.Kind {
	case "s3":
		cmd := fmt.Sprintf("BP_S3_SECRET_KEY=\"<填写SecretKey>\" %s --s3-endpoint \"%s\" --s3-region \"%s\" --s3-bucket \"%s\"",
			restore, escape(backup.Endpoint), escape(backup.Region), escape(backup.Bucket))
		if backup.Prefix != "" {
			cmd += fmt.Sprintf(" --s3-prefix \"%s\"", escape(backup.Prefix))
		}
		return cmd + fmt.Sprintf(" --s3-access-key \"%s\"", escape(backup.AccessKey))
	case "local":
		return restore + fmt.Sprintf(" --local-dir \"%s\"", escape(backup.LocalDir))
	default:
		return restore + " --file ./bp-center-backup.bpcenter"
	}
}
