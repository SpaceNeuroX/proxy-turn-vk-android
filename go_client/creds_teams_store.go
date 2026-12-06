package main

// Кэш кредов VK Teams на диске: приложение перезапускает клиент при каждом
// переподключении, и без него каждый раз регистрировались бы новые гости.
// Файл лежит в приватной папке приложения, права 0600.
//
// Креды берутся из файла почти до конца срока (~8 ч). Чтобы нерабочий TURN не
// залипал на всё это время, туннель помечает запись «на проверке», когда
// начинает её использовать, и снимает пометку, как только поток на ней
// поднялся. Запись, которая осталась на проверке с прошлого запуска, ни разу
// не дала рабочего потока — её выбрасываем и регистрируем нового гостя.

import (
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"
)

type teamsStored struct {
	Creds   TurnCredentials
	Pending bool `json:",omitempty"`
}

var (
	teamsStoreMu   sync.Mutex
	teamsCacheFile string // пусто — на диск не пишем
	// teamsTrackUse включает пометки «на проверке»: только в процессе туннеля.
	// Пинг и диагностика потоков не поднимают и подтвердить креды не могут.
	teamsTrackUse bool
	// teamsOwnPending — записи, которые на проверку поставил этот процесс.
	teamsOwnPending = map[string]bool{}
)

// enableTeamsUseTracking вызывается перед запуском воркеров туннеля.
func enableTeamsUseTracking() {
	teamsStoreMu.Lock()
	defer teamsStoreMu.Unlock()
	teamsTrackUse = true
}

func setTeamsCacheFile(path string) {
	teamsStoreMu.Lock()
	defer teamsStoreMu.Unlock()
	teamsCacheFile = path
}

// readTeamsStoreLocked: повреждённый или отсутствующий файл — пустой кэш.
func readTeamsStoreLocked() map[string]teamsStored {
	entries := map[string]teamsStored{}
	if teamsCacheFile == "" {
		return entries
	}
	raw, err := os.ReadFile(teamsCacheFile)
	if err != nil {
		return entries
	}
	if err := json.Unmarshal(raw, &entries); err != nil || entries == nil {
		return map[string]teamsStored{}
	}
	return entries
}

func writeTeamsStoreLocked(entries map[string]teamsStored) {
	if teamsCacheFile == "" {
		return
	}
	err := func() error {
		raw, err := json.Marshal(entries)
		if err != nil {
			return err
		}
		// Временный файл + rename: пинг и диагностика — отдельные процессы.
		tmp, err := os.CreateTemp(filepath.Dir(teamsCacheFile), "teams-*.tmp")
		if err != nil {
			return err
		}
		defer os.Remove(tmp.Name())
		_, err = tmp.Write(raw)
		if closeErr := tmp.Close(); err == nil {
			err = closeErr
		}
		if err != nil {
			return err
		}
		return os.Rename(tmp.Name(), teamsCacheFile)
	}()
	if err != nil {
		log.Printf("[VK Teams] Кэш кредов не сохранён: %v", err)
	}
}

func loadTeamsStored(cacheID int, now time.Time) (TurnCredentials, bool) {
	teamsStoreMu.Lock()
	defer teamsStoreMu.Unlock()
	entries := readTeamsStoreLocked()
	key := strconv.Itoa(cacheID)
	e, ok := entries[key]
	if !ok || !now.Add(teamsReuseMinLeft).Before(e.Creds.ExpiresAt) ||
		e.Creds.Username == "" || e.Creds.Password == "" || len(e.Creds.ServerAddrs) == 0 {
		return TurnCredentials{}, false
	}
	if e.Pending && !teamsOwnPending[key] {
		log.Printf("[VK Teams] На сохранённых кредах в прошлый раз не поднялся ни один поток — беру новые")
		delete(entries, key)
		writeTeamsStoreLocked(entries)
		return TurnCredentials{}, false
	}
	if teamsTrackUse && !e.Pending {
		e.Pending = true
		entries[key] = e
		writeTeamsStoreLocked(entries)
		teamsOwnPending[key] = true
	}
	return e.Creds, true
}

func saveTeamsStored(cacheID int, creds TurnCredentials) {
	teamsStoreMu.Lock()
	defer teamsStoreMu.Unlock()
	entries := readTeamsStoreLocked()
	key := strconv.Itoa(cacheID)
	entries[key] = teamsStored{Creds: creds, Pending: teamsTrackUse}
	writeTeamsStoreLocked(entries)
	if teamsTrackUse {
		teamsOwnPending[key] = true
	}
}

// confirmTeamsStored снимает пометку «на проверке»: на этих кредах поднялся поток.
func confirmTeamsStored(cacheID int) {
	teamsStoreMu.Lock()
	defer teamsStoreMu.Unlock()
	key := strconv.Itoa(cacheID)
	if !teamsOwnPending[key] {
		return
	}
	delete(teamsOwnPending, key)
	entries := readTeamsStoreLocked()
	if e, ok := entries[key]; ok && e.Pending {
		e.Pending = false
		entries[key] = e
		writeTeamsStoreLocked(entries)
	}
}

func dropTeamsStored(cacheID int) {
	teamsStoreMu.Lock()
	defer teamsStoreMu.Unlock()
	entries := readTeamsStoreLocked()
	key := strconv.Itoa(cacheID)
	delete(teamsOwnPending, key)
	if _, ok := entries[key]; ok {
		delete(entries, key)
		writeTeamsStoreLocked(entries)
	}
}
