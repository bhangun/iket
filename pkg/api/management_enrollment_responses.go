package api

import "time"

type enrollmentTokenCreateResponseData struct {
	ID                string    `json:"id"`
	Name              string    `json:"name"`
	Token             string    `json:"token"`
	ExpiresAt         time.Time `json:"expires_at"`
	ServerURL         string    `json:"server_url"`
	EnrollURL         string    `json:"enroll_url"`
	ClientCN          string    `json:"client_cn"`
	CAPEM             string    `json:"ca_pem"`
	InstanceID        string    `json:"instance_id"`
	ServerFingerprint string    `json:"server_fingerprint"`
}

type enrollmentTokenRedeemResponseData struct {
	CertPEM           string    `json:"cert_pem"`
	CAPEM             string    `json:"ca_pem"`
	ServerURL         string    `json:"server_url"`
	Subject           string    `json:"subject"`
	ValidUntil        time.Time `json:"valid_until"`
	InstanceID        string    `json:"instance_id"`
	ServerFingerprint string    `json:"server_fingerprint"`
}

type enrollmentTokenListResponseData struct {
	Tokens            []enrollmentTokenListRecordResponseData `json:"tokens"`
	InstanceID        string                                  `json:"instance_id"`
	ServerFingerprint string                                  `json:"server_fingerprint"`
	ActiveCount       int                                     `json:"active_count"`
	MaxActiveAllowed  int                                     `json:"max_active_allowed"`
}

type enrollmentTokenListRecordResponseData struct {
	ID                string    `json:"id"`
	Name              string    `json:"name"`
	CreatedAt         time.Time `json:"created_at"`
	ExpiresAt         time.Time `json:"expires_at"`
	UsedAt            time.Time `json:"used_at"`
	ServerURL         string    `json:"server_url"`
	EnrollURL         string    `json:"enroll_url"`
	ClientCN          string    `json:"client_cn"`
	Active            bool      `json:"active"`
	InstanceID        string    `json:"instance_id"`
	ServerFingerprint string    `json:"server_fingerprint"`
}

type enrollmentTokenRevokeResponseData struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}
