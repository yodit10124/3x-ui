package service

import (
	"errors"
	"fmt"
	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/logger"
	"os"
	"time"
)

func (s *CustomGeoService) Create(r *model.CustomGeoResource) error {
	// L-11: the download runs without updateMu; only the commit
	// (file swap + record write + restart) is serialised with Xray
	// updates, other geo updates, and imports.
	if err := s.validateType(r.Type); err != nil {
		return err
	}
	if err := s.validateAlias(r.Alias); err != nil {
		return err
	}
	sanitizedURL, err := s.sanitizeURL(r.Url)
	if err != nil {
		return err
	}
	r.Url = sanitizedURL
	var existing int64
	if err := database.GetDB().Model(&model.CustomGeoResource{}).
		Where("geo_type = ? AND alias = ?", r.Type, r.Alias).Count(&existing).Error; err != nil {
		return err
	}
	if existing > 0 {
		return ErrCustomGeoDuplicateAlias
	}
	if err := s.syncAndSanitizeLocalPath(r); err != nil {
		return err
	}
	skipped, lm, tmpPath, err := s.downloadToTempFull(r.Url, r.LocalPath)
	if err != nil {
		return err
	}

	updateMu.Lock()
	defer updateMu.Unlock()
	// Re-check the duplicate under the lock: two concurrent creates
	// of the same alias both pass the check above.
	if err := database.GetDB().Model(&model.CustomGeoResource{}).
		Where("geo_type = ? AND alias = ?", r.Type, r.Alias).Count(&existing).Error; err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if existing > 0 {
		_ = os.Remove(tmpPath)
		return ErrCustomGeoDuplicateAlias
	}
	// Back up any file already at the destination before the swap,
	// so a failed database insert restores the old content instead
	// of deleting a file the record never owned.
	backupPath, err := backupGeoFile(r.LocalPath)
	if err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if tmpPath != "" {
		if err := os.Rename(tmpPath, r.LocalPath); err != nil {
			_ = os.Remove(tmpPath)
			discardGeoFileBackup(backupPath)
			return err
		}
	}
	now := time.Now().Unix()
	r.LastUpdatedAt = now
	r.LastModified = lm
	if err = database.GetDB().Create(r).Error; err != nil {
		rollbackGeoFile(backupPath, r.LocalPath)
		return err
	}
	// The file and the record are committed, but the backup stays
	// until the restart and readiness check pass: a new Xray that
	// never becomes ready rolls the file and the record back.
	wasRunning, wasManuallyStopped := s.preRestartState()
	commit := &geoCommit{destPath: r.LocalPath, backupPath: backupPath, recordID: int(r.Id)}
	logger.Infof("custom geo created id=%d type=%s alias=%s skipped=%v", r.Id, r.Type, r.Alias, skipped)
	return s.restartAndCommit(commit, wasRunning, wasManuallyStopped)
}

func (s *CustomGeoService) Update(id int, r *model.CustomGeoResource) error {
	// L-11: the download runs without updateMu; only the commit
	// (file swap + record write + restart) is serialised.
	var cur model.CustomGeoResource
	if err := database.GetDB().First(&cur, id).Error; err != nil {
		if database.IsNotFound(err) {
			return ErrCustomGeoNotFound
		}
		return err
	}
	if err := s.validateType(r.Type); err != nil {
		return err
	}
	if err := s.validateAlias(r.Alias); err != nil {
		return err
	}
	sanitizedURL, err := s.sanitizeURL(r.Url)
	if err != nil {
		return err
	}
	r.Url = sanitizedURL
	if cur.Type != r.Type || cur.Alias != r.Alias {
		var cnt int64
		if err := database.GetDB().Model(&model.CustomGeoResource{}).
			Where("geo_type = ? AND alias = ? AND id <> ?", r.Type, r.Alias, id).
			Count(&cnt).Error; err != nil {
			return err
		}
		if cnt > 0 {
			return ErrCustomGeoDuplicateAlias
		}
	}
	oldPath := s.resolveDestPath(&cur)
	r.Id = id
	if err := s.syncAndSanitizeLocalPath(r); err != nil {
		return err
	}
	// Download first, commit last. The old file is deleted only
	// after the download AND the database update succeed: if the
	// new source answers 404, is oversized, or the network drops,
	// the old file and the old record stay untouched, so Xray keeps
	// working. When the source URL changed, the old source's
	// Last-Modified must not be sent to the new source: a 304 there
	// would keep the old source's data while the record is updated
	// to the new URL. Force a full download in that case.
	var lm string
	var tmpPath string
	if r.Url != cur.Url || r.Type != cur.Type || r.Alias != cur.Alias {
		_, lm, tmpPath, err = s.downloadToTempFull(r.Url, r.LocalPath)
	} else {
		_, lm, tmpPath, err = s.downloadToTemp(r.Url, r.LocalPath, cur.LastModified)
	}
	if err != nil {
		return err
	}

	updateMu.Lock()
	defer updateMu.Unlock()
	// Back up whatever file already sits at the destination: if the
	// database update fails after the file was replaced, the old
	// content is restored instead of leaving the file and the
	// record inconsistent (the new content under the old URL and
	// Last-Modified).
	backupPath, err := backupGeoFile(r.LocalPath)
	if err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if tmpPath != "" {
		if err := os.Rename(tmpPath, r.LocalPath); err != nil {
			_ = os.Remove(tmpPath)
			discardGeoFileBackup(backupPath)
			return err
		}
	}
	r.LastUpdatedAt = time.Now().Unix()
	r.LastModified = lm
	err = database.GetDB().Model(&model.CustomGeoResource{}).Where("id = ?", id).Updates(map[string]any{
		"geo_type":        r.Type,
		"alias":           r.Alias,
		"url":             r.Url,
		"local_path":      r.LocalPath,
		"last_updated_at": r.LastUpdatedAt,
		"last_modified":   r.LastModified,
	}).Error
	if err != nil {
		rollbackGeoFile(backupPath, r.LocalPath)
		return err
	}
	// The file and the record are committed, but the backup stays
	// until the restart and readiness check pass: a new Xray that
	// never becomes ready rolls the file and the record back, and
	// only then is the old file removed when the path changed.
	wasRunning, wasManuallyStopped := s.preRestartState()
	commit := &geoCommit{destPath: r.LocalPath, backupPath: backupPath, old: &cur, recordID: id}
	logger.Infof("custom geo updated id=%d", id)
	if err := s.restartAndCommit(commit, wasRunning, wasManuallyStopped); err != nil {
		return err
	}
	// Only now, with the download, the record, and the running
	// service all confirmed, remove the old file when the path
	// changed.
	if oldPath != r.LocalPath && oldPath != "" {
		if err := removeSafePathIfExists(oldPath); err != nil && !errors.Is(err, ErrCustomGeoPathTraversal) {
			logger.Warningf("custom geo remove old path %s: %v", oldPath, err)
		}
	}
	return nil
}

func (s *CustomGeoService) Delete(id int) (displayName string, err error) {
	// Serialised with the other update transactions so a delete
	// cannot interleave another update's file swap.
	updateMu.Lock()
	defer updateMu.Unlock()
	var r model.CustomGeoResource
	if err := database.GetDB().First(&r, id).Error; err != nil {
		if database.IsNotFound(err) {
			return "", ErrCustomGeoNotFound
		}
		return "", err
	}
	displayName = s.fileNameFor(r.Type, r.Alias)
	p := s.resolveDestPath(&r)
	if _, err := sanitizeDestPath(p); err != nil {
		return displayName, err
	}
	if err := database.GetDB().Delete(&model.CustomGeoResource{}, id).Error; err != nil {
		return displayName, err
	}
	if p != "" {
		if err := removeSafePathIfExists(p); err != nil {
			logger.Warningf("custom geo delete file %s: %v", p, err)
		}
	}
	logger.Infof("custom geo deleted id=%d", id)
	if err := s.serverService.RestartXrayService(); err != nil {
		logger.Warning("custom geo delete: restart xray:", err)
	}
	return displayName, nil
}

func (s *CustomGeoService) GetAll() ([]model.CustomGeoResource, error) {
	var list []model.CustomGeoResource
	err := database.GetDB().Order("id asc").Find(&list).Error
	return list, err
}

// geoDownload is a downloaded CustomGeo file waiting to be committed
// (L-11): the network fetch — slow, up to 10 minutes — is done, the
// temp file holds the new content, and the file swap + record update
// still have to happen under updateMu. Splitting the two phases is
// what keeps a slow download from blocking Xray updates, imports,
// and other geo updates for its whole duration.
type geoDownload struct {
	record      model.CustomGeoResource // as loaded (pre-update state)
	displayName string
	destPath    string
	tmpPath     string // "" when the source answered 304
	skipped     bool
	lm          string
}

// prepareGeoDownload loads the record and downloads the new file to
// a temp file. It takes no lock: the download is the slow part and
// touches no shared state (the temp file name is unique per call).
func (s *CustomGeoService) prepareGeoDownload(id int, onStartup bool) (displayName string, prepared *geoDownload, err error) {
	var r model.CustomGeoResource
	if err := database.GetDB().First(&r, id).Error; err != nil {
		if database.IsNotFound(err) {
			return "", nil, ErrCustomGeoNotFound
		}
		return "", nil, err
	}
	displayName = s.fileNameFor(r.Type, r.Alias)
	if err := s.syncAndSanitizeLocalPath(&r); err != nil {
		return displayName, nil, err
	}
	sanitizedURL, sanitizeErr := s.sanitizeURL(r.Url)
	if sanitizeErr != nil {
		return displayName, nil, sanitizeErr
	}
	skipped, lm, tmpPath, err := s.downloadToTemp(sanitizedURL, r.LocalPath, r.LastModified)
	if err != nil {
		if onStartup {
			logger.Warningf("custom geo startup download id=%d: %v", id, err)
		} else {
			logger.Warningf("custom geo manual update id=%d: %v", id, err)
		}
		return displayName, nil, err
	}
	return displayName, &geoDownload{
		record: r, displayName: displayName, destPath: r.LocalPath,
		tmpPath: tmpPath, skipped: skipped, lm: lm,
	}, nil
}

// commitGeoDownload swaps a prepared download into place and updates
// the record. The caller must hold updateMu: the backup, the rename,
// and the record write are one atomic step, so a concurrent update
// cannot interleave them and leave the file and the record
// inconsistent. The returned commit owns the backup until the
// service restart and readiness check pass.
func (s *CustomGeoService) commitGeoDownload(prepared *geoDownload, onStartup bool) (displayName string, commit *geoCommit, err error) {
	r := prepared.record
	displayName = prepared.displayName
	// The download ran lock-free; the record may have been updated or
	// deleted meanwhile. Committing stale content over a newer record
	// (or resurrecting a deleted file) is refused.
	var current model.CustomGeoResource
	if err := database.GetDB().First(&current, r.Id).Error; err != nil {
		_ = os.Remove(prepared.tmpPath)
		if database.IsNotFound(err) {
			return displayName, nil, ErrCustomGeoNotFound
		}
		return displayName, nil, err
	}
	if current.Type != r.Type || current.Alias != r.Alias || current.Url != r.Url {
		_ = os.Remove(prepared.tmpPath)
		return displayName, nil, fmt.Errorf("custom geo resource %d changed during download; retry the update", r.Id)
	}
	// Back up the current file before the download replaces it, so
	// a failed metadata update restores the old content instead of
	// leaving the file and the record inconsistent.
	backupPath, err := backupGeoFile(prepared.destPath)
	if err != nil {
		_ = os.Remove(prepared.tmpPath)
		return displayName, nil, err
	}
	if prepared.tmpPath != "" {
		if err := os.Rename(prepared.tmpPath, prepared.destPath); err != nil {
			_ = os.Remove(prepared.tmpPath)
			discardGeoFileBackup(backupPath)
			return displayName, nil, err
		}
	}
	now := time.Now().Unix()
	updates := map[string]any{
		"last_modified":   prepared.lm,
		"local_path":      prepared.destPath,
		"last_updated_at": now,
	}
	res := database.GetDB().Model(&model.CustomGeoResource{}).Where("id = ?", r.Id).Updates(updates)
	if res.Error == nil && res.RowsAffected == 0 {
		res.Error = ErrCustomGeoNotFound
	}
	if err = res.Error; err != nil {
		rollbackGeoFile(backupPath, prepared.destPath)
		if onStartup {
			logger.Warningf("custom geo startup id=%d: persist metadata: %v", r.Id, err)
		} else {
			logger.Warningf("custom geo manual update id=%d: persist metadata: %v", r.Id, err)
		}
		return displayName, nil, err
	}
	if prepared.skipped {
		if onStartup {
			logger.Infof("custom geo startup download skipped (not modified) id=%d", r.Id)
		} else {
			logger.Infof("custom geo manual update skipped (not modified) id=%d", r.Id)
		}
	} else {
		if onStartup {
			logger.Infof("custom geo startup download ok id=%d", r.Id)
		} else {
			logger.Infof("custom geo manual update ok id=%d", r.Id)
		}
	}
	return displayName, &geoCommit{destPath: prepared.destPath, backupPath: backupPath, old: &r, recordID: r.Id}, nil
}

// applyDownloadAndPersist downloads and commits one resource. It is
// the self-contained form used by EnsureOnStartup (which holds no
// lock): the download runs lock-free and the commit takes updateMu.
func (s *CustomGeoService) applyDownloadAndPersist(id int, onStartup bool) (displayName string, commit *geoCommit, err error) {
	displayName, prepared, err := s.prepareGeoDownload(id, onStartup)
	if err != nil {
		return displayName, nil, err
	}
	updateMu.Lock()
	defer updateMu.Unlock()
	return s.commitGeoDownload(prepared, onStartup)
}

func (s *CustomGeoService) TriggerUpdate(id int) (string, error) {
	// L-11: the download runs without updateMu; only the commit and
	// the restart are serialised.
	displayName, prepared, err := s.prepareGeoDownload(id, false)
	if err != nil {
		return displayName, err
	}
	updateMu.Lock()
	defer updateMu.Unlock()
	wasRunning, wasManuallyStopped := s.preRestartState()
	displayName, commit, err := s.commitGeoDownload(prepared, false)
	if err != nil {
		return displayName, err
	}
	if err := s.restartAndCommit(commit, wasRunning, wasManuallyStopped); err != nil {
		return displayName, err
	}
	return displayName, nil
}

func (s *CustomGeoService) TriggerUpdateAll() (*CustomGeoUpdateAllResult, error) {
	var list []model.CustomGeoResource
	var err error
	if s.updateAllGetAll != nil {
		list, err = s.updateAllGetAll()
	} else {
		list, err = s.GetAll()
	}
	if err != nil {
		return nil, err
	}
	res := &CustomGeoUpdateAllResult{}
	if len(list) == 0 {
		return res, nil
	}
	// L-11: download every resource first, without the lock — a slow
	// source no longer blocks Xray updates, imports, or other geo
	// updates for up to 10 minutes per file. Only the file swaps,
	// the record writes, and the single restart run under updateMu.
	prepare := s.updateAllPrepare
	if prepare == nil {
		prepare = s.prepareGeoDownload
	}
	type preparedItem struct {
		r        model.CustomGeoResource
		prepared *geoDownload
	}
	var preparedItems []preparedItem
	for _, r := range list {
		_, prepared, prepErr := prepare(r.Id, false)
		if prepErr != nil {
			res.Failed = append(res.Failed, CustomGeoUpdateAllFailure{
				Id: r.Id, Alias: r.Alias, FileName: s.fileNameFor(r.Type, r.Alias), Err: prepErr.Error(),
			})
			continue
		}
		preparedItems = append(preparedItems, preparedItem{r: r, prepared: prepared})
	}

	// The batch commit — the per-resource swaps, the single restart,
	// and the readiness check — is one serialised update transaction.
	updateMu.Lock()
	defer updateMu.Unlock()
	wasRunning, wasManuallyStopped := s.preRestartState()
	var commits []*geoCommit
	apply := s.updateAllApply
	if apply == nil {
		apply = s.commitGeoDownload
	}
	for _, item := range preparedItems {
		var name string
		var commit *geoCommit
		var applyErr error
		name, commit, applyErr = apply(item.prepared, false)
		if applyErr != nil {
			res.Failed = append(res.Failed, CustomGeoUpdateAllFailure{
				Id: item.r.Id, Alias: item.r.Alias, FileName: name, Err: applyErr.Error(),
			})
			continue
		}
		res.Succeeded = append(res.Succeeded, CustomGeoUpdateAllItem{
			Id: item.r.Id, Alias: item.r.Alias, FileName: name,
		})
		commits = append(commits, commit)
	}
	if len(res.Succeeded) > 0 {
		// The batch commits only when the restart AND the
		// readiness check pass. On either failure, every item the
		// batch already applied rolls its file and record back,
		// the candidate process is stopped, the pre-update running
		// state is restored, and the error is returned instead of
		// a success with a half-applied batch.
		rollBackBatch := func() {
			if s.serverService != nil && s.serverService.IsXrayRunning() {
				_ = s.serverService.StopXrayService()
			}
			for _, c := range commits {
				if c != nil {
					c.rollback()
				}
			}
			if s.serverService != nil {
				s.serverService.restoreXrayState(wasRunning, wasManuallyStopped)
			}
			for _, item := range res.Succeeded {
				res.Failed = append(res.Failed, CustomGeoUpdateAllFailure{
					Id: item.Id, Alias: item.Alias, FileName: item.FileName,
				})
			}
			res.Succeeded = nil
		}
		var restartErr error
		if s.updateAllRestart != nil {
			restartErr = s.updateAllRestart()
		} else {
			restartErr = s.serverService.RestartXrayService()
		}
		if restartErr != nil {
			rollBackBatch()
			for i := range res.Failed {
				if res.Failed[i].Err == "" {
					res.Failed[i].Err = restartErr.Error()
				}
			}
			return res, restartErr
		}
		var readyErr error
		if s.updateAllWaitReady != nil {
			readyErr = s.updateAllWaitReady()
		} else if s.serverService != nil {
			readyErr = s.serverService.WaitReady(10 * time.Second)
		}
		if readyErr != nil {
			rollBackBatch()
			for i := range res.Failed {
				if res.Failed[i].Err == "" {
					res.Failed[i].Err = readyErr.Error()
				}
			}
			return res, readyErr
		}
		for _, c := range commits {
			if c != nil {
				c.discard()
			}
		}
	}
	return res, nil
}

type CustomGeoAliasItem struct {
	Alias      string `json:"alias"`
	Type       string `json:"type"`
	FileName   string `json:"fileName"`
	ExtExample string `json:"extExample"`
}

type CustomGeoAliasesResponse struct {
	Geosite []CustomGeoAliasItem `json:"geosite"`
	Geoip   []CustomGeoAliasItem `json:"geoip"`
}

func (s *CustomGeoService) GetAliasesForUI() (CustomGeoAliasesResponse, error) {
	list, err := s.GetAll()
	if err != nil {
		logger.Warning("custom geo GetAliasesForUI:", err)
		return CustomGeoAliasesResponse{}, err
	}
	var out CustomGeoAliasesResponse
	for _, r := range list {
		fn := s.fileNameFor(r.Type, r.Alias)
		ex := fmt.Sprintf("ext:%s:tag", fn)
		item := CustomGeoAliasItem{
			Alias:      r.Alias,
			Type:       r.Type,
			FileName:   fn,
			ExtExample: ex,
		}
		if r.Type == customGeoTypeGeoip {
			out.Geoip = append(out.Geoip, item)
		} else {
			out.Geosite = append(out.Geosite, item)
		}
	}
	return out, nil
}
