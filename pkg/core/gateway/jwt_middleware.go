package gateway

import (
	"context"
	"crypto/rsa"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/bhangun/iket/pkg/config"
	"github.com/bhangun/iket/pkg/core/authcontext"
	"github.com/bhangun/iket/pkg/logging"
	"github.com/golang-jwt/jwt/v4"
)

func (g *Gateway) jwtAuthMiddleware(cfg config.JWTConfig) func(http.Handler) http.Handler {
	var introspector *numouIntrospector
	var introspectionInitErr error
	if cfg.NumouAccessTokens && cfg.Introspection.Enabled {
		introspector, introspectionInitErr = newNumouIntrospector(cfg.Introspection)
		if introspector != nil && g.metrics != nil { introspector.recordObservation = g.metrics.RecordNumouIntrospection }
		if introspectionInitErr != nil {
			g.logger.Warn("Numou online introspection initialization failed", logging.Error(introspectionInitErr))
		}
	}
	var pubKey *rsa.PublicKey
	var jwksResolver *numouJWKSResolver
	var jwksInitErr error
	var useRS256 bool
	resolvedSecret := cfg.Secret
	if ref := strings.TrimSpace(cfg.SecretRef); ref != "" {
		if secret, err := config.ResolveSecretRef(ref); err == nil {
			resolvedSecret = secret
		} else {
			g.logger.Warn("Failed to resolve JWT secret ref", logging.Error(err))
		}
	}
	resolvedPublicKeyFile := cfg.PublicKeyFile
	var resolvedPublicKeyPEM []byte
	if ref := strings.TrimSpace(cfg.PublicKeyRef); ref != "" {
		if pemValue, err := config.ResolveSecretRef(ref); err == nil {
			resolvedPublicKeyPEM = []byte(pemValue)
		} else {
			g.logger.Warn("Failed to resolve JWT public key ref", logging.Error(err))
		}
	}
	if cfg.Enabled && cfg.NumouAccessTokens && cfg.JWKSURL != "" {
		jwksResolver, jwksInitErr = newNumouJWKSResolver(cfg)
		if jwksInitErr != nil {
			g.logger.Warn("Numou JWKS resolver initialization failed", logging.Error(jwksInitErr))
		} else {
			useRS256 = true
		}
	} else if cfg.Enabled && contains(cfg.Algorithms, "RS256") && resolvedPublicKeyFile != "" {
		k, err := loadRSAPublicKey(resolvedPublicKeyFile)
		if err == nil {
			pubKey = k
			useRS256 = true
		} else {
			g.logger.Warn("Failed to load RS256 public key", logging.Error(err))
		}
	} else if cfg.Enabled && contains(cfg.Algorithms, "RS256") && len(resolvedPublicKeyPEM) > 0 {
		k, err := config.LoadRSAPublicKeyPEM(resolvedPublicKeyPEM)
		if err == nil {
			pubKey = k
			useRS256 = true
		} else {
			g.logger.Warn("Failed to load RS256 public key", logging.Error(err))
		}
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			clientIP := GetClientIP(r)
			if route, ok := g.matchRoute(r); ok {
				if !route.RequireJwt {
					next.ServeHTTP(w, r)
					return
				}
			}
			if !cfg.Enabled {
				next.ServeHTTP(w, r)
				return
			}
			auth := r.Header.Get("Authorization")
			if !strings.HasPrefix(auth, "Bearer ") {
				g.logger.Warn("401 Unauthorized",
					logging.String("reason", "Missing or invalid JWT"),
					logging.String("method", r.Method),
					logging.String("path", r.URL.Path),
					logging.String("remote_addr", r.RemoteAddr),
					logging.String("client_ip", clientIP),
				)
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte("Missing or invalid JWT"))
				return
			}
			tokenStr := strings.TrimPrefix(auth, "Bearer ")
			var token *jwt.Token
			var err error
			if cfg.NumouAccessTokens && cfg.JWKSURL != "" && jwksInitErr != nil {
				http.Error(w, "Authentication service unavailable", http.StatusServiceUnavailable)
				return
			}
			if useRS256 && (pubKey != nil || jwksResolver != nil) {
				token, err = jwt.Parse(tokenStr, func(token *jwt.Token) (interface{}, error) {
					if token.Method.Alg() != "RS256" {
						return nil, errors.New("unexpected signing method")
					}
					if jwksResolver != nil {
						kid, _ := token.Header["kid"].(string)
						return jwksResolver.key(r.Context(), kid)
					}
					return pubKey, nil
				})
			} else if cfg.NumouAccessTokens {
				err = errors.New("Numou machine tokens require an RS256 public key")
			} else {
				token, err = jwt.Parse(tokenStr, func(token *jwt.Token) (interface{}, error) {
					if token.Method.Alg() != "HS256" {
						return nil, errors.New("unexpected signing method")
					}
					return []byte(resolvedSecret), nil
				})
			}
			if err != nil || !token.Valid {
				if errors.Is(err, errJWKSUnavailable) {
					g.logger.Warn("Numou JWKS unavailable", logging.Error(err))
					http.Error(w, "Authentication service unavailable", http.StatusServiceUnavailable)
					return
				}
				g.logger.Warn("401 Unauthorized",
					logging.String("reason", "Invalid JWT"),
					logging.String("method", r.Method),
					logging.String("path", r.URL.Path),
					logging.String("remote_addr", r.RemoteAddr),
					logging.String("client_ip", clientIP),
				)
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte("Invalid JWT"))
				return
			}
			claims, claimsOK := token.Claims.(jwt.MapClaims)
			if !claimsOK && cfg.NumouAccessTokens {
				http.Error(w, "Invalid JWT", http.StatusUnauthorized)
				return
			}
			if claimsOK {
				if cfg.NumouAccessTokens {
					if err := validateNumouAccessTokenClaims(claims, cfg.Issuer, cfg.Audience, time.Now()); err != nil {
						http.Error(w, "Invalid JWT", http.StatusUnauthorized)
						return
					}
					if cfg.Introspection.Enabled {
						if introspectionInitErr != nil || introspector == nil {
							http.Error(w, "Authentication service unavailable", http.StatusServiceUnavailable)
							return
						}
						if err := introspector.validate(r.Context(), tokenStr, claims); err != nil {
							if errors.Is(err, errNumouTokenInactive) {
								http.Error(w, "Invalid JWT", http.StatusUnauthorized)
							} else {
								g.logger.Warn("Numou introspection unavailable", logging.Error(err))
								http.Error(w, "Authentication service unavailable", http.StatusServiceUnavailable)
							}
							return
						}
					}
					r.Header.Set("X-Tenant-ID", stringClaim(claims, "tenant_id"))
					r.Header.Set("X-Application-ID", stringClaim(claims, "application_id"))
				}
				ctx := context.WithValue(r.Context(), jwtClaimsKey, claims)
				ctx = authcontext.WithPrincipal(ctx, principalFromMapClaims(claims))
				r = r.WithContext(ctx)
			}
			next.ServeHTTP(w, r)
		})
	}
}

func contains(arr []string, s string) bool {
	for _, v := range arr {
		if v == s {
			return true
		}
	}
	return false
}

func loadRSAPublicKey(path string) (*rsa.PublicKey, error) {
	return config.LoadRSAPublicKey(path)
}
