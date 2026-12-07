package ledger

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/cgilbert61/G1-Warrant/internal/crypto"
)

// StandingClassRecord is a dual-signed standing authorization class record.
type StandingClassRecord struct {
	ClassID        string   `json:"class_id"`
	SigningProfile string   `json:"signing_profile,omitempty"`
	Name           string   `json:"name"`
	AllowedActions []string `json:"allowed_actions"`
	MaxBlastRadius int      `json:"max_blast_radius"`
	IssuedAt       string   `json:"issued_at"`
}

// ReleaseAttestation is a dual-signed release attestation output.
type ReleaseAttestation struct {
	ReleaseID      string `json:"release_id"`
	SigningProfile string `json:"signing_profile,omitempty"`
	ServiceID      string `json:"service_id"`
	ArtifactDigest string `json:"artifact_digest"`
	WarrantID      string `json:"warrant_id"`
	IssuedAt       string `json:"issued_at"`
}

// VerdictAttestation is a dual-signed verification verdict attestation output.
type VerdictAttestation struct {
	VerdictID      string `json:"verdict_id"`
	SigningProfile string `json:"signing_profile,omitempty"`
	RemediationID  string `json:"remediation_id"`
	AssuranceTier  string `json:"assurance_tier"`
	Outcome        string `json:"outcome"`
	IssuedAt       string `json:"issued_at"`
}

// SignStandingClass dual-signs a standing authorization class record with Ed25519 + ML-DSA-65.
func SignStandingClass(ctx context.Context, signer crypto.EnvelopeSigner, rec StandingClassRecord) (*crypto.Envelope, error) {
	rec.SigningProfile = crypto.SigningProfileDual
	if rec.IssuedAt == "" {
		rec.IssuedAt = time.Now().UTC().Format(time.RFC3339)
	}
	env, _, err := crypto.NewUnsignedEnvelope(crypto.PayloadTypeStandingClass, rec)
	if err != nil {
		return nil, err
	}
	if err := signer.SignEnvelope(ctx, 1, env); err != nil {
		return nil, err
	}
	return env, nil
}

// SignReleaseAttestation dual-signs a release attestation with Ed25519 + ML-DSA-65.
func SignReleaseAttestation(ctx context.Context, signer crypto.EnvelopeSigner, rec ReleaseAttestation) (*crypto.Envelope, error) {
	rec.SigningProfile = crypto.SigningProfileDual
	if rec.IssuedAt == "" {
		rec.IssuedAt = time.Now().UTC().Format(time.RFC3339)
	}
	env, _, err := crypto.NewUnsignedEnvelope(crypto.PayloadTypeReleaseAttestation, rec)
	if err != nil {
		return nil, err
	}
	if err := signer.SignEnvelope(ctx, 1, env); err != nil {
		return nil, err
	}
	return env, nil
}

// SignVerdictAttestation dual-signs a verdict attestation with Ed25519 + ML-DSA-65.
func SignVerdictAttestation(ctx context.Context, signer crypto.EnvelopeSigner, rec VerdictAttestation) (*crypto.Envelope, error) {
	rec.SigningProfile = crypto.SigningProfileDual
	if rec.IssuedAt == "" {
		rec.IssuedAt = time.Now().UTC().Format(time.RFC3339)
	}
	env, _, err := crypto.NewUnsignedEnvelope(crypto.PayloadTypeVerdictAttestation, rec)
	if err != nil {
		return nil, err
	}
	if err := signer.SignEnvelope(ctx, 1, env); err != nil {
		return nil, err
	}
	return env, nil
}

// WORMAttestationLink represents one hash-chained WORM ledger entry carrying a DSSE envelope.
type WORMAttestationLink struct {
	Seq       int64           `json:"seq"`
	PrevHash  string          `json:"prev_hash"`
	EntryHash string          `json:"entry_hash"`
	Envelope  crypto.Envelope `json:"envelope"`
}

// ComputeWORMLinkHash computes the deterministic SHA-256 chain hash for a WORM link.
func ComputeWORMLinkHash(seq int64, prevHash string, env crypto.Envelope) (string, error) {
	rawEnv, err := json.Marshal(env)
	if err != nil {
		return "", err
	}
	return crypto.SHA256Hex([]byte(fmt.Sprintf("%d|%s|%s", seq, prevHash, string(rawEnv)))), nil
}

// VerifyWORMChainWithPolicy verifies a hash-chained WORM sequence containing mixed legacy single-signed
// and dual-signed entries end-to-end, returning each link's signature_basis.
func VerifyWORMChainWithPolicy(links []WORMAttestationLink, resolver crypto.KeyResolver, requireDual bool) ([]string, error) {
	const genesis = "0000000000000000000000000000000000000000000000000000000000000000"
	prev := genesis
	bases := make([]string, 0, len(links))
	for _, l := range links {
		if l.PrevHash != prev {
			return bases, fmt.Errorf("worm prev_hash mismatch at seq %d", l.Seq)
		}
		expected, err := ComputeWORMLinkHash(l.Seq, l.PrevHash, l.Envelope)
		if err != nil || expected != l.EntryHash {
			return bases, fmt.Errorf("worm entry_hash mismatch at seq %d", l.Seq)
		}
		res, err := crypto.VerifyEnvelopeWithPolicy(&l.Envelope, resolver, crypto.DefaultWebAuthnConfig(), requireDual)
		if err != nil {
			return bases, fmt.Errorf("worm seq %d signature verification failed (%s): %w", l.Seq, res.SignatureBasis, err)
		}
		bases = append(bases, res.SignatureBasis)
		prev = l.EntryHash
	}
	return bases, nil
}
