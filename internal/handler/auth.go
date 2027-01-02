
package handler

import (
	"errors"
	"net/http"
	"strings"
	"sync"
	"time"

	"onprem_release/internal/auth"
	"onprem_release/internal/httpx"
	"onprem_release/internal/model"
	"onprem_release/internal/store"
)

const (
	maxLoginFailures = 5
	lockoutDuration  = 15 * time.Minute

	// Hash bcrypt dummy untuk menjaga proses pemeriksaan password
	// tetap berjalan ketika username tidak ditemukan.
	dummyPasswordHash = "$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy"
)

var (
	loginMu      sync.Mutex
	loginFails   = make(map[string]int)
	lockedUntil  = make(map[string]time.Time)
)

func (h *Handler) Login(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}

	if err := httpx.DecodeJSON(w, r, &req); err != nil {
		httpx.Error(w, http.StatusBadRequest, "invalid request body")
		return
	}

	if strings.TrimSpace(req.Username) == "" || req.Password == "" {
		httpx.Error(w, http.StatusBadRequest, "username and password are required")
		return
	}

	username := req.Username

	// Berikan username percobaan kepada audit middleware.
	if info := model.AuditInfoFromContext(r.Context()); info != nil {
		info.Username = username
	}

	// Periksa lockout sebelum memeriksa password.
	loginMu.Lock()
	until, isLocked := lockedUntil[username]

	if isLocked && time.Now().Before(until) {
		loginMu.Unlock()
		httpx.Error(w, http.StatusTooManyRequests, "account temporarily locked")
		return
	}

	if isLocked {
		delete(lockedUntil, username)
		delete(loginFails, username)
	}
	loginMu.Unlock()

	// Cari user berdasarkan username.
	user, err := h.Store.GetUserByUsername(r.Context(), username)

	if err != nil && !errors.Is(err, store.ErrNotFound) {
		httpx.ServerError(w, err)
		return
	}

	// Selalu jalankan pemeriksaan bcrypt, termasuk untuk username
	// yang tidak ditemukan.
	passwordHash := dummyPasswordHash
	if user != nil {
		passwordHash = user.PasswordHash
	}

	passwordOK := auth.CheckPassword(req.Password, passwordHash)

	if user == nil || !passwordOK {
		loginMu.Lock()
		loginFails[username]++

		if loginFails[username] >= maxLoginFailures {
			lockedUntil[username] = time.Now().Add(lockoutDuration)
		}
		loginMu.Unlock()

		httpx.Error(w, http.StatusUnauthorized, "invalid credentials")
		return
	}

	// Login berhasil: reset jumlah kegagalan.
	loginMu.Lock()
	delete(loginFails, username)
	delete(lockedUntil, username)
	loginMu.Unlock()

	token, err := auth.GenerateToken(user, h.Cfg.JWTTTL)
	if err != nil {
		httpx.ServerError(w, err)
		return
	}

	if info := model.AuditInfoFromContext(r.Context()); info != nil {
		info.UserID = &user.ID
	}

	httpx.JSON(w, http.StatusOK, map[string]string{
		"token": token,
	})
}
