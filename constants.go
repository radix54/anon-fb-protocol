package protocol

// Version is the envelope format version, the first header byte.
const Version uint8 = 1

// SuiteV1 names ML-KEM-768 / HKDF-SHA3-256 / AES-256-GCM / LSAG-ed25519.
const SuiteV1 uint16 = 0x0001

// Domain-separation tags. Each ends in its own version.
const (
	TagLink     = "apocm/link/v1"     // LSAG link scope prefix
	TagSig      = "apocm/sig/v1"      // signed message prefix
	TagFeedback = "apocm/feedback/v1" // HKDF info for the per-item key
	TagPKE      = "apocm/pkE/v1"      // Evaluator key fingerprint
	TagDigest   = "apocm/digest/v1"   // receipt d
	TagStage    = "apocm/stage/v1"    // keyed staging digest
	TagSKWrap   = "apocm/skwrap/v1"   // wrapping of x_i
	TagKeph     = "apocm/keph/v1"     // wrapping of k_eph
	TagKeyFile  = "apocm/keyfile/v1"  // Evaluator key file
)

// Sizes in bytes.
const (
	RoundIDSize       = 16
	HashSize          = 32 // SHA3-256
	HeaderSize        = 1 + 2 + RoundIDSize + HashSize
	KEMCiphertextSize = 1088 // ML-KEM-768 c0
	PaddedSize        = 2048
	MaxMessageSize    = PaddedSize - 1
	AEADTagSize       = 16
	CiphertextSize    = PaddedSize + AEADTagSize
	EnvelopeSize      = HeaderSize + KEMCiphertextSize + CiphertextSize
	EvaluatorKeySize  = 1184 // ML-KEM-768 encapsulation key
)
