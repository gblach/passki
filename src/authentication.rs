// Copyright 2026 Grzegorz Blach
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Passkey authentication functionality.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::attestation::verify_with_key;
use crate::client_data::{ClientData, ClientDataType};
use crate::types::*;
use crate::{Passki, crypto};

/// Challenge sent to the client to begin passkey authentication.
///
/// Serialize this to JSON and hand it to `navigator.credentials.get()`.
#[derive(Serialize, Debug)]
#[non_exhaustive]
pub struct AuthenticationChallenge {
    /// The challenge value (base64url-encoded).
    pub challenge: String,

    /// Timeout for the operation in milliseconds.
    pub timeout: u64,

    /// The relying party identifier.
    #[serde(rename = "rpId")]
    pub rp_id: String,

    /// The credentials the browser may use. Empty lets the user pick any discoverable credential,
    /// so no username is needed up front.
    #[serde(rename = "allowCredentials")]
    pub allow_credentials: Vec<AllowCredential>,

    /// User verification requirement.
    #[serde(rename = "userVerification")]
    pub user_verification: UserVerificationRequirement,

    /// Non-binding guidance about the kind of authenticator to expect. Omitted when empty.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub hints: Vec<PublicKeyCredentialHint>,

    /// WebAuthn extensions to request from the authenticator.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub extensions: Option<AuthenticationExtensions>,
}

/// Server-side half of an authentication in progress.
///
/// Keep it in a session or cache between the two steps; without it the response cannot be verified.
#[derive(Clone, Serialize, Deserialize, Debug)]
#[non_exhaustive]
pub struct AuthenticationState {
    /// The challenge that was sent to the client.
    pub challenge: Vec<u8>,

    /// The credential IDs the client was offered. Empty means any discoverable credential
    /// was acceptable.
    pub allowed_credentials: Vec<Vec<u8>>,

    /// What was asked for when the ceremony started, re-checked against what the authenticator
    /// actually did.
    pub user_verification: UserVerificationRequirement,
}

/// What the client sends back after `navigator.credentials.get()`.
///
/// This is the spec's `AuthenticationResponseJSON`, so a front end can post
/// `credential.toJSON()` unchanged. Members passki does not verify - `id` and `type` - are
/// accepted and ignored.
///
/// Deserialize the request body into it rather than building it field by field, since the type
/// is `#[non_exhaustive]`.
#[derive(Deserialize, Debug)]
#[non_exhaustive]
pub struct AuthenticationCredential {
    /// The credential ID that was used (base64url-encoded).
    #[serde(rename = "rawId")]
    pub raw_id: String,

    /// The authenticator's response.
    pub response: AuthenticationResponse,

    /// Extension results from the client (e.g., PRF outputs).
    #[serde(rename = "clientExtensionResults")]
    pub client_extension_results: Option<ClientExtensionResults>,

    /// Whether the client used a built-in or a separate authenticator. A credential registered
    /// as `Platform` reporting `CrossPlatform` here was used from another device. `None` when
    /// the client did not report.
    #[serde(rename = "authenticatorAttachment")]
    pub authenticator_attachment: Option<AuthenticatorAttachment>,
}

/// The `response` member of an [`AuthenticationCredential`].
#[derive(Deserialize, Debug)]
#[non_exhaustive]
pub struct AuthenticationResponse {
    /// The client data JSON (base64url-encoded).
    #[serde(rename = "clientDataJSON")]
    pub client_data_json: String,

    /// The authenticator data (base64url-encoded).
    #[serde(rename = "authenticatorData")]
    pub authenticator_data: String,

    /// The signature over the authenticator data and client data hash (base64url-encoded).
    pub signature: String,

    /// The `user_id` from registration, base64url-encoded. Only returned for discoverable
    /// credentials, where it is how the server learns who is logging in.
    #[serde(rename = "userHandle")]
    pub user_handle: Option<String>,
}

/// Result of a successful authentication.
///
/// `Debug` hides the PRF outputs and the large blob.
#[non_exhaustive]
pub struct AuthenticationResult {
    /// The credential ID that was used for authentication.
    pub credential_id: Vec<u8>,

    /// The new signature counter. Store it on the passkey, or the next login has nothing to compare
    /// against.
    pub counter: u32,

    /// The decoded `user_id` from registration, if the authenticator returned one. Identifies
    /// the user when no username was given up front.
    pub user_handle: Option<Vec<u8>>,

    /// Decoded first PRF output, if the extension was requested and supported.
    pub prf_first: Option<Vec<u8>>,

    /// Decoded second PRF output, if a second input was requested and supported.
    pub prf_second: Option<Vec<u8>>,

    /// The decoded blob, if [`LargeBlobAuthenticationInput::Read`] was requested
    /// and the authenticator returned one.
    pub large_blob: Option<Vec<u8>>,

    /// Whether a [`LargeBlobAuthenticationInput::Write`] was stored. `None` when no write
    /// was requested or the client did not report.
    pub large_blob_written: Option<bool>,

    /// UV flag: the authenticator verified the user (PIN, biometric) in this ceremony, not just
    /// their presence. Use it to decide whether this sign-in is strong enough for a sensitive
    /// action.
    pub user_verified: bool,

    /// BE flag: the credential may be synced across the user's devices.
    pub be: bool,

    /// BS flag: the credential is currently synced. Can change between sign-ins, so store it on
    /// the passkey each time.
    pub bs: bool,
}

impl fmt::Debug for AuthenticationResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthenticationResult")
            .field("credential_id", &self.credential_id)
            .field("counter", &self.counter)
            .field("user_handle", &self.user_handle)
            .field("prf_first", &redacted(&self.prf_first))
            .field("prf_second", &redacted(&self.prf_second))
            .field("large_blob", &redacted(&self.large_blob))
            .field("large_blob_written", &self.large_blob_written)
            .field("user_verified", &self.user_verified)
            .field("be", &self.be)
            .field("bs", &self.bs)
            .finish()
    }
}

/// Options for starting a passkey authentication ceremony.
///
/// The [`Default`] value uses a 60 second timeout and a `Preferred` user verification requirement.
#[derive(Debug)]
#[non_exhaustive]
pub struct AuthenticationOptions {
    /// Timeout for the operation in milliseconds.
    pub timeout: u64,

    /// User verification requirement.
    pub user_verification: UserVerificationRequirement,

    /// Kinds of authenticator to steer the client's UI toward, most preferred first. Empty leaves
    /// the choice to the client.
    pub hints: Vec<PublicKeyCredentialHint>,

    /// WebAuthn extensions to request from the authenticator.
    pub extensions: Option<AuthenticationExtensions>,
}

impl Default for AuthenticationOptions {
    fn default() -> Self {
        Self {
            timeout: 60000,
            user_verification: UserVerificationRequirement::Preferred,
            hints: Vec::new(),
            extensions: None,
        }
    }
}

impl Passki {
    /// Checks the `prf` extension's per-credential inputs against the credentials the ceremony
    /// offers, which is what the client does before it will run the ceremony.
    fn verify_eval_by_credential(
        eval_by_credential: &BTreeMap<String, PrfEval>,
        allow_credentials: &[AllowCredential],
    ) -> Result<()> {
        if eval_by_credential.is_empty() {
            return Ok(());
        }

        if allow_credentials.is_empty() {
            return Err(PasskiError::PrfEvalByCredentialWithoutAllowCredentials);
        }

        for id in eval_by_credential.keys() {
            if !allow_credentials.iter().any(|cred| &cred.id == id) {
                return Err(PasskiError::PrfEvalByCredentialUnknownKey { id: id.clone() });
            }
        }

        Ok(())
    }

    /// Makes a stand-in passkey for a username that has no account, so that
    /// [`Passki::start_passkey_authentication`] answers it like a real one and nobody can probe
    /// which usernames exist.
    ///
    /// The credential ID is HMAC-SHA256 of `username` under `secret`, so asking twice for the same
    /// name gives the same ID, as it would for a real account. `secret` must be random, at least
    /// 32 bytes, and kept across restarts; otherwise the IDs change and give the decoy away. No
    /// authenticator holds the ID, so the ceremony can only fail.
    pub fn decoy_passkey(secret: &[u8], username: &str) -> StoredPasskey {
        StoredPasskey {
            credential_id: crypto::hmac_sha256(secret, username.as_bytes()).to_vec(),
            // What a phone or laptop passkey reports, the most common kind; an empty list would
            // stand out against real accounts.
            transports: vec![
                AuthenticatorTransport::Hybrid,
                AuthenticatorTransport::Internal,
            ],
            ..StoredPasskey::default()
        }
    }

    /// Starts a passkey authentication: generates a random challenge and returns it alongside
    /// the state needed to finish.
    ///
    /// # Arguments
    ///
    /// * `passkeys` - The passkeys the client may use; empty allows any
    ///   discoverable credential, for logins without a username
    /// * `options` - Ceremony options; see [`AuthenticationOptions`]
    ///
    /// # Returns
    ///
    /// The challenge to send to the client, and the state to keep on the server.
    ///
    /// # Errors
    ///
    /// Returns an error if [`PrfAuthenticationInput::eval_by_credential`] names a credential
    /// that is not among `passkeys`, or is given at all when `passkeys` is empty.
    pub fn start_passkey_authentication(
        &self,
        passkeys: &[StoredPasskey],
        options: AuthenticationOptions,
    ) -> Result<(AuthenticationChallenge, AuthenticationState)> {
        let allow_credentials: Vec<AllowCredential> = passkeys
            .iter()
            .map(|pk| AllowCredential {
                id: Self::base64_encode(&pk.credential_id),
                type_: "public-key",
                transports: pk.transports.clone(),
            })
            .collect();

        if let Some(prf) = options.extensions.as_ref().and_then(|ext| ext.prf.as_ref()) {
            Self::verify_eval_by_credential(&prf.eval_by_credential, &allow_credentials)?;
        }

        let challenge = Self::generate_challenge();

        let challenge_response = AuthenticationChallenge {
            challenge: Self::base64_encode(&challenge),
            timeout: options.timeout,
            rp_id: self.rp_id.clone(),
            allow_credentials,
            user_verification: options.user_verification,
            hints: options.hints,
            extensions: options.extensions,
        };

        let state = AuthenticationState {
            challenge: challenge.clone(),
            allowed_credentials: passkeys.iter().map(|pk| pk.credential_id.clone()).collect(),
            user_verification: options.user_verification,
        };

        Ok((challenge_response, state))
    }

    /// Completes a passkey authentication by verifying the signature and authenticator data
    /// the client returned.
    ///
    /// # Arguments
    ///
    /// * `credential` - The credential data returned by the client
    /// * `state` - The authentication state stored on the server
    /// * `stored_passkey` - The stored passkey for the credential being used
    ///
    /// # Returns
    ///
    /// An `AuthenticationResult` containing the credential ID and updated counter.
    ///
    /// # Errors
    ///
    /// * [`PasskiError::Base64Decode`] - a field of `credential` is not valid base64url
    /// * [`PasskiError::CredentialNotAllowed`] - the credential is not one `state` offered
    /// * [`PasskiError::CredentialIdMismatch`] - the credential is not `stored_passkey`
    /// * [`PasskiError::InvalidClientDataJson`], [`PasskiError::MissingClientDataField`],
    ///   [`PasskiError::InvalidClientDataType`] - the client data is malformed
    /// * [`PasskiError::ClientDataTypeMismatch`] - the client data is not from an authentication
    /// * [`PasskiError::ChallengeMismatch`] - the challenge is not the one in `state`
    /// * [`PasskiError::OriginMismatch`] - the origin is not one of the accepted origins
    /// * [`PasskiError::CrossOriginNotAllowed`], [`PasskiError::TopOriginMismatch`] - the ceremony
    ///   ran in an iframe whose page may not embed it; see [`Passki::with_embedding_origins`]
    /// * [`PasskiError::InvalidAuthenticatorData`], [`PasskiError::InvalidBackupFlags`] - the
    ///   authenticator data is malformed
    /// * [`PasskiError::RpIdHashMismatch`] - the assertion is for another relying party
    /// * [`PasskiError::CborDecode`], [`PasskiError::InvalidCoseKey`],
    ///   [`PasskiError::UnsupportedAlgorithm`] - the public key in `stored_passkey` is malformed
    ///   or uses an unsupported algorithm
    /// * [`PasskiError::SignatureVerificationFailed`] - the signature is invalid
    /// * [`PasskiError::UserNotPresent`] - the authenticator did not confirm the user was present
    /// * [`PasskiError::UserVerificationRequired`] - `state` or the credential's `credProtect`
    ///   policy required user verification and the authenticator did not perform it
    /// * [`PasskiError::CounterRegression`] - the counter did not increase, so the credential
    ///   may have been cloned
    pub fn finish_passkey_authentication(
        &self,
        credential: &AuthenticationCredential,
        state: &AuthenticationState,
        stored_passkey: &StoredPasskey,
    ) -> Result<AuthenticationResult> {
        // An empty list means the caller accepted any discoverable credential.
        let credential_id = Self::base64_decode(&credential.raw_id)?;
        if !state.allowed_credentials.is_empty()
            && !state.allowed_credentials.contains(&credential_id)
        {
            return Err(PasskiError::CredentialNotAllowed);
        }
        if credential_id != stored_passkey.credential_id {
            return Err(PasskiError::CredentialIdMismatch);
        }

        let client_data_bytes = Self::base64_decode(&credential.response.client_data_json)?;
        let client_data = ClientData::from_bytes(&client_data_bytes)?;
        client_data.verify_embedded(
            ClientDataType::Get,
            &state.challenge,
            &self.rp_origins,
            &self.embedding_origins,
        )?;

        let authenticator_data = Self::base64_decode(&credential.response.authenticator_data)?;
        let (flags, counter) = self.parse_auth_data_header(&authenticator_data)?;

        let signature = Self::base64_decode(&credential.response.signature)?;
        let client_data_hash = crypto::sha256(&client_data_bytes);

        // The authenticator signed authData || SHA-256(clientDataJSON).
        let mut signed_data = authenticator_data.clone();
        signed_data.extend_from_slice(client_data_hash.as_ref());

        Self::verify_signature(
            &stored_passkey.public_key,
            stored_passkey.algorithm,
            &signed_data,
            &signature,
        )?;

        // The flags and the counter are only worth acting on once the signature proves
        // the authenticator wrote them. Checked earlier, anyone who knows a credential ID could
        // forge a low counter and make a valid passkey look cloned.
        if (flags & FLAG_UP) == 0 {
            return Err(PasskiError::UserNotPresent);
        }

        // A credential protected at the strictest level is unusable without user verification,
        // whatever this ceremony asked for, so an assertion lacking UV means its authenticator
        // ignored its own policy.
        let uv_required = state.user_verification == UserVerificationRequirement::Required
            || stored_passkey.cred_protect
                == Some(CredentialProtectionPolicy::UserVerificationRequired);
        if uv_required && (flags & FLAG_UV) == 0 {
            return Err(PasskiError::UserVerificationRequired);
        }

        // Two zeros mean the authenticator does not count at all, which the spec allows and synced
        // passkeys (e.g. Google Password Manager) do.
        if (counter != 0 || stored_passkey.counter != 0) && counter <= stored_passkey.counter {
            return Err(PasskiError::CounterRegression);
        }

        let prf_results = credential
            .client_extension_results
            .as_ref()
            .and_then(|ext| ext.prf.as_ref())
            .and_then(|prf| prf.results.as_ref());

        let prf_first = prf_results
            .and_then(|r| r.first.as_deref())
            .map(Self::base64_decode)
            .transpose()?;
        let prf_second = prf_results
            .and_then(|r| r.second.as_deref())
            .map(Self::base64_decode)
            .transpose()?;

        let large_blob_result = credential
            .client_extension_results
            .as_ref()
            .and_then(|ext| ext.large_blob.as_ref());

        let large_blob = large_blob_result
            .and_then(|lb| lb.blob.as_deref())
            .map(Self::base64_decode)
            .transpose()?;
        let large_blob_written = large_blob_result.and_then(|lb| lb.written);

        let user_handle = credential
            .response
            .user_handle
            .as_deref()
            .map(Self::base64_decode)
            .transpose()?;

        Ok(AuthenticationResult {
            credential_id,
            counter,
            user_handle,
            prf_first,
            prf_second,
            large_blob,
            large_blob_written,
            user_verified: (flags & FLAG_UV) != 0,
            be: (flags & FLAG_BE) != 0,
            bs: (flags & FLAG_BS) != 0,
        })
    }

    /// Verifies a signature with the verifier for the credential's algorithm.
    #[inline]
    pub(crate) fn verify_signature(
        cose_key_bytes: &[u8],
        algorithm: i32,
        signed_data: &[u8],
        signature: &[u8],
    ) -> Result<()> {
        match algorithm {
            ALG_EDDSA => Self::verify_eddsa(cose_key_bytes, signed_data, signature),
            ALG_ES256 => {
                Self::verify_ecdsa(ALG_ES256, CRV_P256, cose_key_bytes, signed_data, signature)
            }
            ALG_ES384 => {
                Self::verify_ecdsa(ALG_ES384, CRV_P384, cose_key_bytes, signed_data, signature)
            }
            ALG_RS256 | ALG_RS384 => {
                Self::verify_rsa(algorithm, cose_key_bytes, signed_data, signature)
            }
            _ => Err(PasskiError::UnsupportedAlgorithm(algorithm)),
        }
    }

    /// Parses a COSE key, the CBOR map WebAuthn encodes public keys as, into its entries.
    /// Its fields are keyed by small integers rather than by name.
    pub(crate) fn cose_parse(
        cose_key_bytes: &[u8],
    ) -> Result<Vec<(ciborium::Value, ciborium::Value)>> {
        let cose_key_value: ciborium::Value = ciborium::from_reader(cose_key_bytes)?;

        match cose_key_value {
            ciborium::Value::Map(map) => Ok(map),
            _ => Err(PasskiError::InvalidCoseKey("not a map".to_string())),
        }
    }

    /// Looks up a byte-string field in a COSE key map by its integer label.
    pub(crate) fn cose_field<'a>(
        cose_map: &'a [(ciborium::Value, ciborium::Value)],
        label: i64,
        name: &str,
    ) -> Result<&'a [u8]> {
        cbor_int(cose_map, label)
            .and_then(ciborium::Value::as_bytes)
            .map(Vec::as_slice)
            .ok_or_else(|| PasskiError::InvalidCoseKey(format!("Missing {}", name)))
    }

    /// Looks up an integer field in a COSE key map by its integer label.
    pub(crate) fn cose_int(
        cose_map: &[(ciborium::Value, ciborium::Value)],
        label: i64,
        name: &str,
    ) -> Result<i64> {
        cbor_int(cose_map, label)
            .and_then(ciborium::Value::as_integer)
            .and_then(|i| i.try_into().ok())
            .ok_or_else(|| PasskiError::InvalidCoseKey(format!("Missing {}", name)))
    }

    fn cose_expect(
        cose_map: &[(ciborium::Value, ciborium::Value)],
        label: i64,
        name: &str,
        expected: i64,
    ) -> Result<()> {
        let value = Self::cose_int(cose_map, label, name)?;

        if value != expected {
            return Err(PasskiError::InvalidCoseKey(format!(
                "Invalid {}: expected {}, got {}",
                name, expected, value
            )));
        }

        Ok(())
    }

    fn check_ec_key(
        cose_map: &[(ciborium::Value, ciborium::Value)],
        crv: i64,
        coordinate_len: usize,
    ) -> Result<()> {
        Self::cose_expect(cose_map, 1, "kty", KTY_EC2)?;
        Self::cose_expect(cose_map, -1, "crv", crv)?;
        let x = Self::cose_field(cose_map, -2, "x coordinate")?;
        let y = Self::cose_field(cose_map, -3, "y coordinate")?;

        if x.len() != coordinate_len || y.len() != coordinate_len {
            return Err(PasskiError::InvalidCoseKey(
                "Invalid EC coordinate length".to_string(),
            ));
        }

        Ok(())
    }

    /// Checks at registration that a credential key is one a later authentication can verify:
    /// a supported algorithm, the key type and curve that algorithm calls for, and fields
    /// of the right size.
    ///
    /// Without this a key passki cannot use would be stored, and the user would only find out
    /// at their first sign-in. It does not prove an EC point lies on its curve; the crypto backends
    /// check that when they verify a signature.
    pub(crate) fn validate_cose_key(cose_key_bytes: &[u8], algorithm: i32) -> Result<()> {
        let cose_map = Self::cose_parse(cose_key_bytes)?;

        match algorithm {
            ALG_EDDSA => {
                Self::cose_expect(&cose_map, 1, "kty", KTY_OKP)?;
                Self::cose_expect(&cose_map, -1, "crv", CRV_ED25519)?;
                if Self::cose_field(&cose_map, -2, "x coordinate")?.len() != 32 {
                    return Err(PasskiError::InvalidCoseKey(
                        "Invalid Ed25519 public key length".to_string(),
                    ));
                }
                Ok(())
            }
            ALG_ES256 => Self::check_ec_key(&cose_map, CRV_P256, 32),
            ALG_ES384 => Self::check_ec_key(&cose_map, CRV_P384, 48),
            ALG_RS256 | ALG_RS384 => {
                Self::cose_expect(&cose_map, 1, "kty", KTY_RSA)?;
                let n = Self::cose_field(&cose_map, -1, "n (modulus)")?;
                Self::cose_field(&cose_map, -2, "e (exponent)")?;

                // The same bounds the crypto backends enforce when verifying.
                let first = n.iter().position(|&byte| byte != 0).unwrap_or(n.len());
                let n = &n[first..];
                let bits = n.len() * 8 - n.first().map_or(0, |byte| byte.leading_zeros() as usize);
                if !(2048..=8192).contains(&bits) {
                    return Err(PasskiError::InvalidCoseKey(
                        "RSA modulus must be 2048 to 8192 bits".to_string(),
                    ));
                }
                Ok(())
            }
            _ => Err(PasskiError::UnsupportedAlgorithm(algorithm)),
        }
    }

    /// Verifies an EdDSA (Ed25519) signature.
    pub(crate) fn verify_eddsa(
        cose_key_bytes: &[u8],
        signed_data: &[u8],
        signature: &[u8],
    ) -> Result<()> {
        let cose_map = Self::cose_parse(cose_key_bytes)?;
        Self::cose_expect(&cose_map, 1, "kty", KTY_OKP)?;
        Self::cose_expect(&cose_map, -1, "crv", CRV_ED25519)?;
        let x = Self::cose_field(&cose_map, -2, "x coordinate")?;

        if x.len() != 32 {
            return Err(PasskiError::InvalidCoseKey(
                "Invalid Ed25519 public key length".to_string(),
            ));
        }

        verify_with_key(ALG_EDDSA, x, signed_data, signature)
    }

    /// Verifies an ECDSA signature (ES256 or ES384).
    pub(crate) fn verify_ecdsa(
        algorithm: i32,
        crv: i64,
        cose_key_bytes: &[u8],
        signed_data: &[u8],
        signature: &[u8],
    ) -> Result<()> {
        let cose_map = Self::cose_parse(cose_key_bytes)?;
        Self::cose_expect(&cose_map, 1, "kty", KTY_EC2)?;
        Self::cose_expect(&cose_map, -1, "crv", crv)?;
        let x = Self::cose_field(&cose_map, -2, "x coordinate")?;
        let y = Self::cose_field(&cose_map, -3, "y coordinate")?;

        // Uncompressed point encoding: 0x04 || x || y
        let mut public_key_bytes = vec![0x04];
        public_key_bytes.extend_from_slice(x);
        public_key_bytes.extend_from_slice(y);

        // signed_data goes in unhashed; the algorithm hashes it itself.
        verify_with_key(algorithm, &public_key_bytes, signed_data, signature)
    }

    /// Verifies an RSA PKCS#1 v1.5 signature (RS256 or RS384).
    pub(crate) fn verify_rsa(
        algorithm: i32,
        cose_key_bytes: &[u8],
        signed_data: &[u8],
        signature: &[u8],
    ) -> Result<()> {
        let cose_map = Self::cose_parse(cose_key_bytes)?;
        Self::cose_expect(&cose_map, 1, "kty", KTY_RSA)?;
        let n = Self::cose_field(&cose_map, -1, "n (modulus)")?;
        let e = Self::cose_field(&cose_map, -2, "e (exponent)")?;

        // signed_data goes in unhashed; the algorithm hashes it itself.
        crypto::verify_rsa(algorithm, n, e, signed_data, signature)
    }
}
