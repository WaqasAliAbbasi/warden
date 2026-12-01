use ed25519_dalek::{Signer, SigningKey};
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::util::b64url;

/// Access tokens can't be revoked, so they're short-lived; revoking the refresh token cuts a client off within this.
pub const ACCESS_TOKEN_TTL_SECS: u64 = 600;

pub struct Keys {
    signing: SigningKey,
    pub kid: String,
}

#[derive(Serialize)]
pub struct AccessClaims<'a> {
    pub iss: &'a str,
    pub sub: &'a str,
    pub aud: &'a str,
    pub client_id: &'a str,
    pub scope: &'a str,
    pub iat: u64,
    pub exp: u64,
    pub jti: &'a str,
}

impl Keys {
    pub fn new(signing: SigningKey) -> Self {
        let x = b64url(&signing.verifying_key().to_bytes());
        // RFC 7638 thumbprint, so a new key gets a new kid.
        let kid = b64url(&Sha256::digest(format!(
            r#"{{"crv":"Ed25519","kty":"OKP","x":"{x}"}}"#
        )));
        Keys { signing, kid }
    }

    pub fn jwks(&self) -> Value {
        let x = b64url(&self.signing.verifying_key().to_bytes());
        json!({ "keys": [{ "kty": "OKP", "crv": "Ed25519", "x": x, "kid": self.kid, "alg": "EdDSA", "use": "sig" }] })
    }

    /// `typ: at+jwt` (RFC 9068) so it can't pass for any other kind of JWT.
    pub fn sign_access_token(&self, claims: &AccessClaims) -> String {
        let header = json!({ "alg": "EdDSA", "typ": "at+jwt", "kid": self.kid });
        self.sign(
            header.to_string().as_bytes(),
            &serde_json::to_vec(claims).expect("claims serialize"),
        )
    }

    fn sign(&self, header: &[u8], payload: &[u8]) -> String {
        let input = format!("{}.{}", b64url(header), b64url(payload));
        let signature = self.signing.sign(input.as_bytes());
        format!("{input}.{}", b64url(&signature.to_bytes()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;

    /// RFC 8037 appendix A.
    #[test]
    fn matches_rfc_8037() {
        let d = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode("nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A")
            .unwrap();
        let keys = Keys::new(SigningKey::from_bytes(&d.try_into().unwrap()));
        assert_eq!(
            keys.jwks()["keys"][0]["x"],
            "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"
        );
        assert_eq!(keys.kid, "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k");
        assert_eq!(
            keys.sign(br#"{"alg":"EdDSA"}"#, b"Example of Ed25519 signing"),
            "eyJhbGciOiJFZERTQSJ9.RXhhbXBsZSBvZiBFZDI1NTE5IHNpZ25pbmc.hgyY0il_MGCjP0JzlnLWG1PPOt7-09PGcvMg3AIbQR6dWbhijcNR4ki4iylGjg5BhVsPt9g7sVvpAr_MuM0KAg"
        );
    }
}
