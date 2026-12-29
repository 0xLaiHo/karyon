use crate::BrokerError;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use karyon_schema::CapsuleTokenClaims;
use rand::rngs::OsRng;

pub const CAPSULE_TOKEN_PREFIX: &str = "kry_cap_";
pub const BROKER_AUDIENCE: &str = "karyon-broker";

/// Public-key-only Ed25519 verifier for `kry_cap_<JWT>` Capsule Tokens so worker Nodes NEVER
/// need the Control Plane's Ed25519 signing private key (K10).
#[derive(Clone)]
pub struct CapsuleTokenVerifier {
    verifying_key: VerifyingKey,
}

impl CapsuleTokenVerifier {
    pub fn from_public_bytes(public: [u8; 32]) -> Result<Self, BrokerError> {
        let verifying_key = VerifyingKey::from_bytes(&public)
            .map_err(|e| BrokerError::Token(format!("invalid Ed25519 public key: {e}")))?;
        Ok(Self { verifying_key })
    }

    pub fn public_bytes(&self) -> [u8; 32] {
        self.verifying_key.to_bytes()
    }

    pub fn verify(&self, token: &str, now_ms: i64) -> Result<CapsuleTokenClaims, BrokerError> {
        let jwt = token
            .strip_prefix(CAPSULE_TOKEN_PREFIX)
            .ok_or_else(|| BrokerError::Token("missing kry_cap_ prefix".into()))?;
        let mut parts = jwt.split('.');
        let header_b64 = parts
            .next()
            .ok_or_else(|| BrokerError::Token("malformed token header".into()))?;
        let payload_b64 = parts
            .next()
            .ok_or_else(|| BrokerError::Token("malformed token payload".into()))?;
        let sig_b64 = parts
            .next()
            .ok_or_else(|| BrokerError::Token("malformed token signature".into()))?;
        if parts.next().is_some() {
            return Err(BrokerError::Token("unexpected extra JWT segment".into()));
        }

        let signing_input = format!("{header_b64}.{payload_b64}");
        let sig_bytes = URL_SAFE_NO_PAD
            .decode(sig_b64)
            .map_err(|_| BrokerError::Token("invalid signature base64".into()))?;
        let sig = Signature::from_slice(&sig_bytes)
            .map_err(|_| BrokerError::Token("invalid Ed25519 signature length".into()))?;
        self.verifying_key
            .verify(signing_input.as_bytes(), &sig)
            .map_err(|_| BrokerError::Token("invalid Ed25519 signature".into()))?;

        let payload_bytes = URL_SAFE_NO_PAD
            .decode(payload_b64)
            .map_err(|_| BrokerError::Token("invalid payload base64".into()))?;
        let claims: CapsuleTokenClaims = serde_json::from_slice(&payload_bytes)
            .map_err(|e| BrokerError::Token(format!("invalid claims JSON: {e}")))?;

        if claims.aud != BROKER_AUDIENCE {
            return Err(BrokerError::Token(format!(
                "unexpected audience '{}'",
                claims.aud
            )));
        }
        if now_ms >= claims.exp_ms {
            return Err(BrokerError::Token("capsule token expired".into()));
        }
        Ok(claims)
    }
}

/// Ed25519 signer and verifier for short-lived, scoped `kry_cap_<JWT>` Capsule Tokens (ADR-0003).
#[derive(Clone)]
pub struct CapsuleTokenSigner {
    signing_key: SigningKey,
    verifying_key: VerifyingKey,
}

impl CapsuleTokenSigner {
    pub fn generate() -> Self {
        let mut csprng = OsRng;
        let signing_key = SigningKey::generate(&mut csprng);
        let verifying_key = signing_key.verifying_key();
        Self {
            signing_key,
            verifying_key,
        }
    }

    pub fn from_secret_bytes(secret: [u8; 32]) -> Self {
        let signing_key = SigningKey::from_bytes(&secret);
        let verifying_key = signing_key.verifying_key();
        Self {
            signing_key,
            verifying_key,
        }
    }

    pub fn secret_bytes(&self) -> [u8; 32] {
        self.signing_key.to_bytes()
    }

    pub fn public_bytes(&self) -> [u8; 32] {
        self.verifying_key.to_bytes()
    }

    pub fn verifier(&self) -> CapsuleTokenVerifier {
        CapsuleTokenVerifier {
            verifying_key: self.verifying_key,
        }
    }

    pub fn mint(&self, claims: &CapsuleTokenClaims) -> Result<String, BrokerError> {
        let header_b64 = URL_SAFE_NO_PAD.encode(br#"{"alg":"EdDSA","typ":"JWT"}"#);
        let payload_json = serde_json::to_vec(claims)
            .map_err(|e| BrokerError::Token(format!("serialize claims failed: {e}")))?;
        let payload_b64 = URL_SAFE_NO_PAD.encode(payload_json);
        let signing_input = format!("{header_b64}.{payload_b64}");
        let sig: Signature = self.signing_key.sign(signing_input.as_bytes());
        let sig_b64 = URL_SAFE_NO_PAD.encode(sig.to_bytes());
        Ok(format!("{CAPSULE_TOKEN_PREFIX}{signing_input}.{sig_b64}"))
    }

    pub fn verify(&self, token: &str, now_ms: i64) -> Result<CapsuleTokenClaims, BrokerError> {
        self.verifier().verify(token, now_ms)
    }
}
