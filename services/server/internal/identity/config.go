package identity

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/url"
	"os"
	"strconv"
	"time"

	"github.com/alexedwards/argon2id"
	"github.com/jackc/pgx/v5/pgxpool"
)

type Server struct {
	db                                     *pgxpool.Pool
	key                                    cipher.AEAD
	origin, issuer, clientID, clientSecret string
	ttl                                    time.Duration
	limit                                  int
	mfaAll, loadTiming                     bool
	dummyHash                              string
	hashSlots                              chan struct{}
}

var hashParams = &argon2id.Params{Memory: 32 * 1024, Iterations: 3, Parallelism: 1, SaltLength: 16, KeyLength: 32}

func New(db *pgxpool.Pool) (*Server, error) {
	invalid := errors.New("invalid identity configuration")
	key, err := base64.StdEncoding.DecodeString(os.Getenv("MASTER_KEY"))
	if err != nil || len(key) != 32 {
		return nil, invalid
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, invalid
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, invalid
	}
	s := &Server{db: db, loadTiming: os.Getenv("POINTER_LOAD_TIMING") == "1", key: aead, origin: os.Getenv("PUBLIC_ORIGIN"), ttl: 8 * time.Hour, limit: 5,
		issuer: os.Getenv("OIDC_ISSUER"), clientID: os.Getenv("OIDC_CLIENT_ID"), clientSecret: os.Getenv("OIDC_CLIENT_SECRET"), hashSlots: make(chan struct{}, 4)}
	if !validURL(s.origin, true) {
		return nil, invalid
	}
	if s.issuer != "" || s.clientID != "" || s.clientSecret != "" {
		if !validURL(s.issuer, false) || s.clientID == "" || s.clientSecret == "" {
			return nil, invalid
		}
	}
	if v := os.Getenv("SESSION_TTL"); v != "" {
		s.ttl, err = time.ParseDuration(v)
		if err != nil || s.ttl < time.Second || s.ttl > 30*24*time.Hour {
			return nil, invalid
		}
	}
	if v := os.Getenv("LOGIN_LIMIT"); v != "" {
		s.limit, err = strconv.Atoi(v)
		if err != nil || s.limit < 1 || s.limit > 100 {
			return nil, invalid
		}
	}
	if v := os.Getenv("REQUIRE_MFA"); v != "" {
		s.mfaAll, err = strconv.ParseBool(v)
		if err != nil {
			return nil, invalid
		}
	}
	s.dummyHash, err = argon2id.CreateHash(rand.Text(), hashParams)
	return s, err
}

func validURL(value string, origin bool) bool {
	u, err := url.Parse(value)
	return err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && u.RawQuery == "" && u.Fragment == "" && (!origin || u.Path == "")
}

func digest(v string) []byte {
	sum := sha256.Sum256([]byte(v))
	return sum[:]
}

func (s *Server) seal(value, label string) []byte {
	return s.key.Seal(nil, nil, []byte(value), []byte(label))
}
func (s *Server) open(value []byte, label string) (string, error) {
	b, err := s.key.Open(nil, nil, value, []byte(label))
	return string(b), err
}
