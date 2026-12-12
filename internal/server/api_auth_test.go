package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestConsoleAuth_LoginMFAQuickLoginPushAndLogout(t *testing.T) {
	t.Setenv("WARRANT_CLUSTER_DRIVER", "simulator")
	t.Setenv("WARRANT_FEED_MODE", "offline")

	orch := &ControlPlaneOrchestrator{}
	mux := http.NewServeMux()
	orch.registerConsoleAuthRoutes(mux)

	// 1. Unauthenticated status
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/auth/status", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on status, got %d", rec.Code)
	}
	var st map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &st)
	if st["authenticated"] != false || st["demo_accounts_enabled"] != true {
		t.Fatalf("unexpected initial status: %+v", st)
	}

	// 2. Reject invalid MFA code
	rec = httptest.NewRecorder()
	body := `{"email":"ops@g1163rt.ai","password":"G1WarrantDemo2026!","mfa_code":"000000"}`
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", bytes.NewBufferString(body)))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on bad MFA code, got %d", rec.Code)
	}

	// 3. Valid PBKDF2 + TOTP login issues HttpOnly SameSite=Strict cookie
	rec = httptest.NewRecorder()
	body = `{"email":"ops@g1163rt.ai","password":"G1WarrantDemo2026!","mfa_code":"482910"}`
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", bytes.NewBufferString(body)))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on valid login, got %d: %s", rec.Code, rec.Body.String())
	}
	cookies := rec.Result().Cookies()
	if len(cookies) == 0 || cookies[0].Name != consoleSessionCookieName || !cookies[0].HttpOnly || cookies[0].SameSite != http.SameSiteStrictMode {
		t.Fatalf("expected HttpOnly SameSite=Strict session cookie, got %+v", cookies)
	}

	// 4. Authenticated status with cookie
	req := httptest.NewRequest(http.MethodGet, "/api/v1/auth/status", nil)
	req.AddCookie(cookies[0])
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	_ = json.Unmarshal(rec.Body.Bytes(), &st)
	if st["authenticated"] != true {
		t.Fatalf("expected authenticated=true with valid cookie, got %+v", st)
	}

	// 5. Push 2FA challenge + verify
	rec = httptest.NewRecorder()
	body = `{"email":"sre@g1163rt.ai","password":"G1ServiceOwner2026!","provider":"okta"}`
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/auth/push-challenge", bytes.NewBufferString(body)))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on push-challenge, got %d: %s", rec.Code, rec.Body.String())
	}
	var ch map[string]string
	_ = json.Unmarshal(rec.Body.Bytes(), &ch)
	verifyBody, _ := json.Marshal(map[string]string{
		"challenge_id": ch["challenge_id"],
		"match_number": ch["match_number"],
	})
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/auth/push-verify", bytes.NewReader(verifyBody)))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on push-verify, got %d: %s", rec.Code, rec.Body.String())
	}

	// 6. Demo quick-login works in simulator mode
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/auth/dev-quick-login", bytes.NewBufferString(`{"email":"mac@g1163rt.ai"}`)))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on dev-quick-login in sandbox mode, got %d", rec.Code)
	}

	// 7. Logout clears cookie
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/auth/logout", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on logout, got %d", rec.Code)
	}
}

func TestConsoleAuth_DisablesDemoAccountsInKubernetesProductionMode(t *testing.T) {
	t.Setenv("WARRANT_CLUSTER_DRIVER", "kubernetes")
	t.Setenv("WARRANT_ENABLE_DEMO_ACCOUNTS", "true")

	orch := &ControlPlaneOrchestrator{}
	mux := http.NewServeMux()
	orch.registerConsoleAuthRoutes(mux)

	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/auth/dev-quick-login", bytes.NewBufferString(`{}`)))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on dev-quick-login in kubernetes mode, got %d", rec.Code)
	}
}

func TestConsoleAuth_SessionAuthenticatesFeedsAndIntakeInLiveFeedModeWithoutSpecialToken(t *testing.T) {
	t.Setenv("WARRANT_CLUSTER_DRIVER", "simulator")
	t.Setenv("WARRANT_FEED_MODE", "live")

	orch := &ControlPlaneOrchestrator{
		intakeToken:     "in_live_test_token_1234567890",
		automationToken: "au_live_test_token_1234567890",
	}
	mux := http.NewServeMux()
	orch.registerConsoleAuthRoutes(mux)

	// 1. Login as ops@g1163rt.ai in live feed mode
	rec := httptest.NewRecorder()
	body := `{"email":"ops@g1163rt.ai","password":"G1WarrantDemo2026!","mfa_code":"482910"}`
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", bytes.NewBufferString(body)))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 login in live feed mode, got %d: %s", rec.Code, rec.Body.String())
	}
	opCookie := rec.Result().Cookies()[0]

	// 2. Logged-in operator session can sync feeds and submit intake with zero token/DSSE
	feedReq := httptest.NewRequest(http.MethodPost, "/api/v1/feeds/sync/kev", bytes.NewBufferString(`{}`))
	feedReq.AddCookie(opCookie)
	if _, _, code, err := orch.VerifyAutomationOrPrincipalAuth(feedReq.Context(), feedReq, "FEED_MUTATION", []byte(`{}`)); err != nil || code != http.StatusOK {
		t.Fatalf("expected logged-in Console session to authorize /api/v1/feeds/sync/kev without token, got code=%d err=%v", code, err)
	}

	intakeReq := httptest.NewRequest(http.MethodPost, "/api/v1/intake/sarif", bytes.NewBufferString(`{}`))
	intakeReq.AddCookie(opCookie)
	if code, err := orch.VerifyIntakeAuth(intakeReq); err != nil || code != http.StatusOK {
		t.Fatalf("expected logged-in Console session to authorize /api/v1/intake/sarif without token, got code=%d err=%v", code, err)
	}

	// 3. Unauthenticated headless requests still fail closed (401) unless X-Warrant-Intake-Token is provided
	unauthIntake := httptest.NewRequest(http.MethodPost, "/api/v1/intake/sarif", bytes.NewBufferString(`{}`))
	if code, err := orch.VerifyIntakeAuth(unauthIntake); err == nil || code != http.StatusUnauthorized {
		t.Fatalf("expected unauthenticated intake without cookie or token to return 401, got code=%d err=%v", code, err)
	}

	// 4. Read-only 3PAO AUDITOR session is still rejected (403) on feed & intake mutations
	audRec := httptest.NewRecorder()
	audBody := `{"email":"auditor@g1163rt.ai","password":"G1Auditor2026!","mfa_code":"654321"}`
	mux.ServeHTTP(audRec, httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", bytes.NewBufferString(audBody)))
	audCookie := audRec.Result().Cookies()[0]

	audIntake := httptest.NewRequest(http.MethodPost, "/api/v1/intake/sarif", bytes.NewBufferString(`{}`))
	audIntake.AddCookie(audCookie)
	if code, err := orch.VerifyIntakeAuth(audIntake); err == nil || code != http.StatusForbidden {
		t.Fatalf("expected AUDITOR session to return 403 on intake, got code=%d err=%v", code, err)
	}
}
