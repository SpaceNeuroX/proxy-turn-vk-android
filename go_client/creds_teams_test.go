package main

import (
	"context"
	"encoding/json"
	"errors"
	neturl "net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// fakeTeams отвечает как живой сервис и проверяет, что токен каждого шага
// доходит до следующего.
func fakeTeams(t *testing.T, serverNow time.Time, lastReply string) teamsPost {
	return func(_ context.Context, url, _, body string, headers map[string]string) (map[string]interface{}, string, error) {
		form, _ := neturl.ParseQuery(body)
		want := func(got, expected string) {
			t.Helper()
			if got != expected {
				t.Errorf("%s: got %q, want %q", url, got, expected)
			}
		}
		var reply string
		switch {
		case strings.HasSuffix(url, "/auth/guest"):
			reply = `{"status":{"code":20000},"results":{"sn":"x@guest","token":"G"}}`
		case strings.HasSuffix(url, "/startSession"):
			want(form.Get("a"), "G")
			want(form.Get("userSn"), "x@guest")
			reply = `{"response":{"statusCode":200,"data":{"aimsid":"AIM"}}}`
		case strings.HasSuffix(url, "/getAuthToken"):
			want(headers["X-Teams-Aimsid"], "AIM")
			reply = `{"results":{"token":"AUTH"}}`
		case form.Get("method") == "auth.anonymLogin":
			var data map[string]interface{}
			_ = json.Unmarshal([]byte(form.Get("session_data")), &data)
			if data["auth_token"] != "AUTH" {
				t.Errorf("auth_token = %v", data["auth_token"])
			}
			reply = `{"session_key":"SK"}`
		case form.Get("method") == "vchat.startConversation":
			want(form.Get("session_key"), "SK")
			want(form.Get("anonymToken"), "AUTH")
			reply = lastReply
		default:
			t.Fatalf("unexpected request %s", url)
		}
		var out map[string]interface{}
		if err := json.Unmarshal([]byte(reply), &out); err != nil {
			t.Fatal(err)
		}
		return out, serverNow.UTC().Format("Mon, 02 Jan 2006 15:04:05 GMT"), nil
	}
}

func TestMintTeamsCredentials(t *testing.T) {
	serverNow := time.Date(2030, 1, 1, 12, 0, 0, 0, time.UTC)
	// Часы устройства отстают на сутки: остаток жизни не должен измениться.
	deviceNow := serverNow.Add(-24 * time.Hour)
	reply := `{"turn_server":{"urls":["turn:192.0.2.1:19302","turn:192.0.2.2:19302?transport=udp"],` +
		`"username":"` + "1893528000" + `:u","credential":"p"}}` // serverNow + 8h

	creds, err := mintTeamsCredentials(context.Background(), fakeTeams(t, serverNow, reply), func() time.Time { return deviceNow })
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(creds.ServerAddrs, " "); got != "192.0.2.1:19302 192.0.2.2:19302" {
		t.Errorf("addresses = %q", got)
	}
	if got := creds.ExpiresAt.Sub(deviceNow); got != 8*time.Hour-teamsExpiryMargin {
		t.Errorf("lifetime = %v", got)
	}
}

func TestMintTeamsErrorHidesTokens(t *testing.T) {
	post := fakeTeams(t, time.Now(), `{"error_code":4,"error_msg":"Rate limit","secret_token":"LEAK"}`)
	_, err := mintTeamsCredentials(context.Background(), post, time.Now)
	if err == nil || !strings.Contains(err.Error(), "Rate limit") || strings.Contains(err.Error(), "LEAK") {
		t.Fatalf("err = %v", err)
	}
}

func TestTeamsAuthModeSurvivesNormalization(t *testing.T) {
	previous := getVkAuthMode()
	defer setVkAuthMode(previous)
	for in, want := range map[string]string{"Teams": "teams", "anonymous": "anonymous", "account": "account", "": "account"} {
		if got := setVkAuthMode(in); got != want {
			t.Errorf("setVkAuthMode(%q) = %q, want %q", in, got, want)
		}
	}
}

// withFakeSource подменяет сеть и сбрасывает ограничения между тестами.
func withFakeSource(t *testing.T, post teamsPost) *int {
	t.Helper()
	mints := 0
	previousPost, previousDelay := teamsNewPost, teamsRetryDelay
	reset := func() {
		teamsLastFetch, teamsLockedUntil, teamsRecent = time.Time{}, time.Time{}, nil
		setTeamsCacheFile("")
		teamsStoreMu.Lock()
		teamsTrackUse, teamsOwnPending = false, map[string]bool{}
		teamsStoreMu.Unlock()
	}
	reset()
	teamsRetryDelay = time.Millisecond
	teamsNewPost = func() (teamsPost, error) { mints++; return post, nil }
	t.Cleanup(func() {
		teamsNewPost, teamsRetryDelay = previousPost, previousDelay
		reset()
	})
	return &mints
}

func goodTurnReply() string {
	return `{"turn_server":{"urls":["turn:192.0.2.1:19302"],"username":"` +
		strconv.FormatInt(time.Now().Add(8*time.Hour).Unix(), 10) + `:u","credential":"p"}}`
}

func TestTeamsDiskCacheSurvivesRestartAndDrop(t *testing.T) {
	mints := withFakeSource(t, fakeTeams(t, time.Now(), goodTurnReply()))
	setTeamsCacheFile(filepath.Join(t.TempDir(), "creds.json"))
	fetch := func(streamID int) {
		t.Helper()
		if _, err := fetchTeamsCredentials(context.Background(), teamsLinkPlaceholder, streamID); err != nil {
			t.Fatal(err)
		}
	}
	fetch(100)
	fetch(100) // как после перезапуска процесса: из файла
	if *mints != 1 {
		t.Fatalf("mints = %d, want 1", *mints)
	}
	fetch(200) // другая группа — свои креды
	dropTeamsStored(getCacheID(100))
	fetch(100)
	if *mints != 3 {
		t.Fatalf("mints = %d, want 3", *mints)
	}
	if _, ok := loadTeamsStored(getCacheID(100), time.Now().Add(7*time.Hour)); !ok {
		t.Error("entry with 50 min left not reused")
	}
	if _, ok := loadTeamsStored(getCacheID(100), time.Now().Add(8*time.Hour-teamsExpiryMargin-teamsReuseMinLeft)); ok {
		t.Error("entry about to expire reused")
	}
	info, err := os.Stat(teamsCacheFile)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("cache file mode: %v %v", info, err)
	}
}

// Креды, на которых за запуск не поднялся ни один поток, следующий запуск
// выбрасывает; подтверждённые — берёт снова.
func TestTeamsPendingCredsDroppedNextRun(t *testing.T) {
	mints := withFakeSource(t, fakeTeams(t, time.Now(), goodTurnReply()))
	setTeamsCacheFile(filepath.Join(t.TempDir(), "creds.json"))
	fetch := func() {
		t.Helper()
		if _, err := fetchTeamsCredentials(context.Background(), teamsLinkPlaceholder, 100); err != nil {
			t.Fatal(err)
		}
	}
	newRun := func() {
		teamsStoreMu.Lock()
		teamsTrackUse, teamsOwnPending = true, map[string]bool{}
		teamsStoreMu.Unlock()
		teamsLastFetch = time.Time{}
	}

	newRun()
	fetch() // новый гость, запись на проверке
	fetch() // тот же запуск: своя запись, не выбрасываем
	if *mints != 1 {
		t.Fatalf("mints = %d, want 1", *mints)
	}

	newRun()
	fetch() // прошлый запуск поток не поднял — новый гость
	if *mints != 2 {
		t.Fatalf("mints = %d, want 2", *mints)
	}
	confirmTeamsStored(getCacheID(100))

	newRun()
	fetch() // подтверждённые креды берём снова
	if *mints != 2 {
		t.Fatalf("mints = %d, want 2 after confirmed run", *mints)
	}
}

func TestTeamsRetriesTransientErrors(t *testing.T) {
	good := fakeTeams(t, time.Now(), goodTurnReply())
	failures := 2
	withFakeSource(t, func(ctx context.Context, url, ct, body string, h map[string]string) (map[string]interface{}, string, error) {
		if failures > 0 {
			failures--
			return nil, "", errors.New("connection reset")
		}
		return good(ctx, url, ct, body, h)
	})
	if _, err := fetchTeamsCredentials(context.Background(), teamsLinkPlaceholder, 0); err != nil {
		t.Fatal(err)
	}
}

func TestTeamsStopsOnRateLimitAndBudget(t *testing.T) {
	mints := withFakeSource(t, fakeTeams(t, time.Now(), `{"error_code":4,"error_msg":"Rate limit"}`))
	for i := 0; i < 3; i++ {
		if _, err := fetchTeamsCredentials(context.Background(), teamsLinkPlaceholder, 0); err == nil {
			t.Fatal("want error")
		}
	}
	if *mints != 1 {
		t.Fatalf("mints during lockout = %d, want 1", *mints)
	}

	teamsLockedUntil, teamsRecent = time.Time{}, nil
	for i := 0; i < teamsBudget; i++ {
		teamsRecent = append(teamsRecent, time.Now())
	}
	if err := teamsWait(context.Background(), 1); err == nil {
		t.Fatal("budget not enforced")
	}
}

// Живая проверка: TEAMS_LIVE=1 go test -run TeamsLive -v
// Создаёт одного гостя и один звонок.
func TestTeamsLive(t *testing.T) {
	if os.Getenv("TEAMS_LIVE") != "1" {
		t.Skip("нужен TEAMS_LIVE=1")
	}
	creds, err := fetchTeamsCredentials(context.Background(), teamsLinkPlaceholder, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("TURN %v, expires in %v", creds.ServerAddrs, time.Until(creds.ExpiresAt))
}
