package protocol

// Version is the envelope format version, the first header byte.
const Version uint8 = 1

// SuiteV1 names ML-KEM-1024 / HKDF-SHA3-256 / AES-256-GCM / LSAG-ed25519.
const SuiteV1 uint16 = 0x0001

// Domain-separation tags. Each ends in its own version. The per-item KDF takes
// no tag: k_msg || nonce = HKDF-SHA3-256(ikm = ss) (D26).
const (
	TagLink   = "apocm/link/v1"   // LSAG link scope prefix
	TagSig    = "apocm/sig/v1"    // signed message prefix
	TagPKE    = "apocm/pkE/v1"    // Evaluator key fingerprint
	TagDigest = "apocm/digest/v1" // receipt d
	TagStage  = "apocm/stage/v1"  // keyed staging digest
	TagSKWrap = "apocm/skwrap/v1" // wrapping of x_i
	TagKeph   = "apocm/keph/v1"   // wrapping of k_eph
)

// Sizes in bytes.
const (
	RoundIDSize       = 16
	HashSize          = 32 // SHA3-256
	HeaderSize        = 1 + 2 + RoundIDSize + HashSize
	KEMCiphertextSize = 1568 // ML-KEM-1024 c0
	PaddedSize        = 2048
	MaxMessageSize    = PaddedSize - 1
	AEADTagSize       = 16
	CiphertextSize    = PaddedSize + AEADTagSize
	EnvelopeSize      = HeaderSize + KEMCiphertextSize + CiphertextSize
	EvaluatorKeySize  = 1568 // ML-KEM-1024 encapsulation key
	KeyFileSize       = 64   // the Evaluator key file: the sk_E seed d || z (D7)
	RoundKeySize      = 32   // k_eph, an AES-256 key (D11)
	RecordIDSize      = 16   // rec_id of a staged record, a random UUID
)
