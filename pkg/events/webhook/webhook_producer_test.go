package webhook_producer

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"
)

func capture(t *testing.T, secret string, body []byte, times int) []http.Header {
	t.Helper()
	var got []http.Header
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received, _ := io.ReadAll(r.Body)
		if string(received) != string(body) {
			t.Errorf("corpo alterado: %q", received)
		}
		got = append(got, r.Header.Clone())
	}))
	defer srv.Close()

	p := &webhookProducer{signingSecret: secret}
	for i := 0; i < times; i++ {
		if err, _, _ := p.sendWebhook(srv.URL, body, "id"); err != nil {
			t.Fatal(err)
		}
	}
	return got
}

func TestSendWebhookSigned(t *testing.T) {
	body := []byte(`{"event":"Message","data":{"texto":"olá"}}`)
	got := capture(t, "segredo", body, 2)

	mac := hmac.New(sha256.New, []byte("segredo"))
	mac.Write(body)
	if want := hex.EncodeToString(mac.Sum(nil)); got[0].Get("x-evolution-signature") != want {
		t.Fatalf("assinatura = %q, esperado %q", got[0].Get("x-evolution-signature"), want)
	}
	ts, err := strconv.ParseInt(got[0].Get("x-evolution-timestamp"), 10, 64)
	if err != nil || time.Since(time.Unix(ts, 0)).Abs() > time.Minute {
		t.Fatalf("timestamp inválido: %v %v", ts, err)
	}
	first, second := got[0].Get("x-evolution-nonce"), got[1].Get("x-evolution-nonce")
	if first == "" || first == second {
		t.Fatalf("nonce precisa ser novo a cada tentativa: %q %q", first, second)
	}
}

func TestSendWebhookUnsignedWithoutSecret(t *testing.T) {
	h := capture(t, "", []byte(`{}`), 1)[0]
	for _, name := range []string{"x-evolution-signature", "x-evolution-timestamp", "x-evolution-nonce"} {
		if h.Get(name) != "" {
			t.Errorf("%s não deveria ser enviado sem segredo", name)
		}
	}
}
