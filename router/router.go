// pkg/router/router.go
package router

import (
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/rs/zerolog"
)

// EncryptionState stores the encryption state during the session.
type EncryptionState struct {
	nnRsa     *big.Int
	eeRsa     int
	seq       string
	keyAes    string
	ivAes     string
	aesString string
	token     string
}

// TplinkC80Router represents a client for the TP-Link C80 router.
type TplinkC80Router struct {
	host       string
	password   string
	username   string
	httpClient *http.Client
	encryption *EncryptionState
	logger     zerolog.Logger
}

// NewTplinkC80Router creates a new instance of the router client.
func NewTplinkC80Router(host, password string, logger zerolog.Logger) *TplinkC80Router {
	if !strings.HasPrefix(host, "http") {
		host = "http://" + host
	}

	return &TplinkC80Router{
		host:     host,
		password: password,
		username: "admin",
		httpClient: &http.Client{
			Timeout: 30 * time.Second,
		},
		encryption: &EncryptionState{},
		logger:     logger,
	}
}

// request performs a POST request to the router.
func (r *TplinkC80Router) request(code, asyn int, useToken bool, data string) (string, error) {
	fullURL := fmt.Sprintf("%s/?code=%d&asyn=%d", r.host, code, asyn)
	if useToken {
		fullURL += "&id=" + r.encryption.token
	}

	var reqBody io.Reader
	if data != "" {
		reqBody = strings.NewReader(data)
	}

	req, err := http.NewRequest("POST", fullURL, reqBody)
	if err != nil {
		return "", fmt.Errorf("error creating request: %w", err)
	}

	resp, err := r.httpClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("http request error: %w", err)
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)

	if resp.StatusCode >= 400 {
		if !(code == 2 && asyn == 1 && !useToken && data == "") {
			return "", fmt.Errorf("error in router response, status: %s", resp.Status)
		}
	}
	return string(body), nil
}

// Authorize performs the complete authentication process.
func (r *TplinkC80Router) Authorize() error {
	r.logger.Info().Msg("Starting authorization...")

	// 1. Encrypt the password with the default key and encoding.
	encodedPassword := encryptPassword(r.password, routerConfigKey, routerConfigEncoding)
	r.logger.Info().Msg("Password encrypted (first step).")

	// 2. Get the strings to encrypt the token.
	body, err := r.request(2, 1, false, "")
	if err != nil {
		return fmt.Errorf("step 2 failed (get token strings): %w", err)
	}

	lines := strings.Split(strings.TrimSpace(body), "\n")

	if len(lines) < authTokenIndex2+1 {
		return fmt.Errorf("router response does not contain the expected authentication data")
	}
	authInfo1 := strings.TrimSpace(lines[authTokenIndex1])
	authInfo2 := strings.TrimSpace(lines[authTokenIndex2])

	// 3. Create and encode the final token.
	encodedToken := encryptPassword(encodedPassword, authInfo1, authInfo2)
	r.encryption.token = url.QueryEscape(encodedToken)
	r.logger.Info().Msg("Authorization token generated.")

	// 4. Get RSA parameters (exponent, modulus, and sequence).
	body, err = r.request(16, 0, true, "get")
	if err != nil {
		return fmt.Errorf("step 4 failed (get rsa keys): %w", err)
	}

	lines = strings.Split(strings.TrimSpace(body), "\n")
	if len(lines) < 4 {
		return fmt.Errorf("invalid RSA response from router")
	}

	r.encryption.eeRsa = 65537 // This is the standard value for '010001' in hex
	r.encryption.nnRsa = new(big.Int)
	r.encryption.nnRsa.SetString(strings.TrimSpace(lines[2]), 16) // nn_rsa is the modulus in hexadecimal
	r.encryption.seq = strings.TrimSpace(lines[3])
	r.logger.Info().Msg("RSA keys and sequence obtained.")

	// 5. Generate and register the AES key for the session.
	r.encryption.keyAes = defaultAESValue
	r.encryption.ivAes = defaultAESValue
	r.encryption.aesString = fmt.Sprintf("k=%s&i=%s", r.encryption.keyAes, r.encryption.ivAes)

	aesStringEncrypted, err := rsaEncrypt(r.encryption.aesString, r.encryption.nnRsa, r.encryption.eeRsa)
	if err != nil {
		return fmt.Errorf("step 5 failed (encrypt aes string): %w", err)
	}

	// 6. Register the AES key with the router.
	_, err = r.request(16, 0, true, "set "+aesStringEncrypted)
	if err != nil {
		return fmt.Errorf("step 6 failed (register aes string): %w", err)
	}
	r.logger.Info().Msg("AES session key registered with the router.")

	// 7. Final authorization request.
	_, err = r.request(7, 0, true, "")
	if err != nil {
		return fmt.Errorf("step 7 failed (final auth): %w", err)
	}

	r.logger.Info().Msg("Authorization completed successfully!")
	return nil
}

// Logout ends the session with the router.
func (r *TplinkC80Router) Logout() error {
	r.logger.Info().Msg("Logging out...")
	_, err := r.request(11, 0, true, "")
	if err != nil {
		r.logger.Error().Err(err).Msg("Error logging out, session may have already been closed")
		return err
	}
	r.logger.Info().Msg("Session closed.")
	return nil
}

// Reboot restarts the router.
func (r *TplinkC80Router) Reboot() error {
	r.logger.Info().Msg("Sending reboot command...")
	_, err := r.request(6, 1, true, "")
	if err != nil {
		return fmt.Errorf("failed to send reboot command: %w", err)
	}
	r.logger.Info().Msg("Reboot command sent. The router is restarting now.")
	return nil
}
