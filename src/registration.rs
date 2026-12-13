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

//! Passkey registration functionality.

use serde::{Deserialize, Serialize};

use crate::client_data::{ClientData, ClientDataType};
use crate::types::*;
use crate::{Passki, crypto};

/// Challenge sent to the client to begin passkey registration.
///
/// Serialize this to JSON and hand it to `navigator.credentials.create()`.
#[derive(Serialize, Debug)]
#[non_exhaustive]
pub struct RegistrationChallenge {
    /// Information about the relying party.
    pub rp: RelyingParty,

    /// Information about the user.
    pub user: UserInfo,

    /// The challenge value (base64url-encoded).
    pub challenge: String,

    /// List of acceptable public key credential parameters.
    #[serde(rename = "pubKeyCredParams")]
    pub pub_key_cred_params: Vec<PubKeyCredParam>,

    /// Timeout for the operation in milliseconds.
    pub timeout: u64,

    /// Attestation conveyance preference.
    pub attestation: AttestationConveyancePreference,

    /// Attestation statement formats to ask for, most preferred first. Omitted when empty.
    #[serde(rename = "attestationFormats", skip_serializing_if = "Vec::is_empty")]
    pub attestation_formats: Vec<AttestationStatementFormat>,

    /// Authenticator selection criteria.
    #[serde(rename = "authenticatorSelection")]
    pub authenticator_selection: AuthenticatorSelection,

    /// Credentials the user already has, which the authenticator must refuse to register a second
    /// time.
    #[serde(rename = "excludeCredentials")]
    pub exclude_credentials: Vec<ExcludeCredential>,

    /// Non-binding guidance about the kind of authenticator to expect. Omitted when empty.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub hints: Vec<PublicKeyCredentialHint>,

    /// WebAuthn extensions to request from the authenticator.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub extensions: Option<RegistrationExtensions>,
}

/// Server-side half of a registration in progress.
///
/// Keep it in a session or cache between the two steps; without it the response cannot be verified.
#[derive(Clone, Serialize, Deserialize, Debug)]
#[non_exhaustive]
pub struct RegistrationState {
    /// The challenge that was sent to the client.
    pub challenge: Vec<u8>,

    /// The user information.
    pub user: UserInfo,

    /// What was asked for when the ceremony started, re-checked against what the authenticator
    /// actually did.
    pub user_verification: UserVerificationRequirement,

    /// The `credProtect` policy the authenticator must have applied. Set only when
    /// `enforceCredentialProtectionPolicy` was requested with one of the two stricter levels.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub required_cred_protect: Option<CredentialProtectionPolicy>,
}

/// What the client sends back after `navigator.credentials.create()`.
///
/// This is the spec's `RegistrationResponseJSON`, so a front end can post
/// `credential.toJSON()` unchanged. Members passki does not verify - `id`, `type`, and
/// the response's `publicKey` and `publicKeyAlgorithm` - are accepted and ignored.
///
/// Deserialize the request body into it rather than building it field by field, since the type
/// is `#[non_exhaustive]`.
#[derive(Deserialize, Debug)]
#[non_exhaustive]
pub struct RegistrationCredential {
    /// The credential ID (base64url-encoded).
    #[serde(rename = "rawId")]
    pub raw_id: String,

    /// The authenticator's response.
    pub response: RegistrationResponse,

    /// Extension results from the client (e.g., PRF support flag).
    #[serde(rename = "clientExtensionResults")]
    pub client_extension_results: Option<ClientExtensionResults>,

    /// Whether the client used a built-in or a separate authenticator. `None` when
    /// it did not report.
    #[serde(rename = "authenticatorAttachment")]
    pub authenticator_attachment: Option<AuthenticatorAttachment>,
}

/// The `response` member of a [`RegistrationCredential`].
#[derive(Deserialize, Debug)]
#[non_exhaustive]
pub struct RegistrationResponse {
    /// The client data JSON (base64url-encoded).
    #[serde(rename = "clientDataJSON")]
    pub client_data_json: String,

    /// The attestation object, which carries the new public key (base64url-encoded).
    #[serde(rename = "attestationObject")]
    pub attestation_object: String,

    /// What `getTransports()` reported. Empty when the client sent nothing, and also when the front
    /// end simply does not forward the list.
    #[serde(default, deserialize_with = "deserialize_transports")]
    pub transports: Vec<AuthenticatorTransport>,
}

/// Options for starting a passkey registration ceremony.
///
/// The [`Default`] value uses a 60 second timeout, no attestation, and `Preferred` resident
/// key and user verification requirements.
#[derive(Debug)]
#[non_exhaustive]
pub struct RegistrationOptions<'a> {
    /// Timeout for the operation in milliseconds.
    pub timeout: u64,

    /// Attestation conveyance preference.
    pub attestation: AttestationConveyancePreference,

    /// Attestation statement formats to steer the authenticator toward, most preferred first.
    /// A hint only: the client may ignore it, and the response is not checked against it. Empty
    /// leaves the choice to the authenticator.
    pub attestation_formats: Vec<AttestationStatementFormat>,

    /// Resident key requirement.
    pub resident_key: ResidentKeyRequirement,

    /// User verification requirement.
    pub user_verification: UserVerificationRequirement,

    /// Restricts registration to platform or roaming authenticators. `None` lets the client offer
    /// both.
    pub authenticator_attachment: Option<AuthenticatorAttachment>,

    /// Existing credentials to exclude from registration.
    pub exclude_credentials: Option<&'a [StoredPasskey]>,

    /// Kinds of authenticator to steer the client's UI toward, most preferred first. Empty leaves
    /// the choice to the client.
    pub hints: Vec<PublicKeyCredentialHint>,

    /// WebAuthn extensions to request from the authenticator.
    pub extensions: Option<RegistrationExtensions>,
}

impl Default for RegistrationOptions<'_> {
    fn default() -> Self {
        Self {
            timeout: 60000,
            attestation: AttestationConveyancePreference::None,
            attestation_formats: Vec::new(),
            resident_key: ResidentKeyRequirement::Preferred,
            user_verification: UserVerificationRequirement::Preferred,
            authenticator_attachment: None,
            exclude_credentials: None,
            hints: Vec::new(),
            extensions: None,
        }
    }
}

/// Authenticator data parsed from a CBOR attestation object.
#[derive(Debug)]
pub(crate) struct ParsedAttestation {
    /// The credential ID from the attested credential data.
    pub credential_id: Vec<u8>,

    /// The raw COSE public key bytes.
    pub public_key: Vec<u8>,

    /// The COSE algorithm identifier.
    pub algorithm: i32,

    /// The authenticator data flags byte.
    pub flags: u8,

    /// The signature counter at registration time.
    pub counter: u32,

    /// Identifies the authenticator model.
    pub aaguid: [u8; 16],

    /// The authenticator extension outputs, empty when the ED flag is clear.
    pub extensions: Vec<(ciborium::Value, ciborium::Value)>,

    /// Left at [`AttestationType::None`] here, since parsing authenticator data sees no attestation
    /// statement; `verify_attestation` fills it in.
    pub attestation_type: AttestationType,
}

impl Passki {
    /// Starts a passkey registration: generates a random challenge and returns it alongside
    /// the state needed to finish.
    ///
    /// # Arguments
    ///
    /// * `user_id` - Unique identifier for the user (must be at least 16 bytes)
    /// * `username` - Username or account identifier
    /// * `display_name` - Human-readable display name for the user
    /// * `options` - Ceremony options; see [`RegistrationOptions`]
    ///
    /// # Returns
    ///
    /// The challenge to send to the client, and the state to keep on the server.
    ///
    /// # Errors
    ///
    /// Returns an error if `user_id` is less than 16 bytes.
    pub fn start_passkey_registration(
        &self,
        user_id: &[u8],
        username: &str,
        display_name: &str,
        options: RegistrationOptions<'_>,
    ) -> Result<(RegistrationChallenge, RegistrationState)> {
        if user_id.len() < 16 {
            return Err(PasskiError::UserIdTooShort);
        }

        let challenge = Self::generate_challenge();
        let user_id_bytes = user_id.to_vec();

        let exclude_credentials = options
            .exclude_credentials
            .unwrap_or(&[])
            .iter()
            .map(|pk| ExcludeCredential {
                id: Self::base64_encode(&pk.credential_id),
                type_: "public-key",
                transports: pk.transports.clone(),
            })
            .collect();

        // The spec gives enforcement meaning only for the two stricter levels, since the lowest
        // one is what every credential gets anyway.
        let required_cred_protect = options
            .extensions
            .as_ref()
            .filter(|ext| ext.enforce_credential_protection_policy == Some(true))
            .and_then(|ext| ext.credential_protection_policy)
            .filter(|&policy| policy > CredentialProtectionPolicy::UserVerificationOptional);

        let user = UserInfo {
            id: Self::base64_encode(&user_id_bytes),
            name: username.to_string(),
            display_name: display_name.to_string(),
        };

        let challenge_response = RegistrationChallenge {
            rp: RelyingParty {
                name: self.rp_name.clone(),
                id: self.rp_id.clone(),
            },
            user: user.clone(),
            challenge: Self::base64_encode(&challenge),
            pub_key_cred_params: [ALG_EDDSA, ALG_ES256, ALG_ES384, ALG_RS256, ALG_RS384]
                .into_iter()
                .map(|alg| PubKeyCredParam {
                    alg,
                    type_: "public-key",
                })
                .collect(),
            timeout: options.timeout,
            attestation: options.attestation,
            attestation_formats: options.attestation_formats,
            authenticator_selection: AuthenticatorSelection {
                authenticator_attachment: options.authenticator_attachment,
                resident_key: options.resident_key,
                user_verification: options.user_verification,
            },
            exclude_credentials,
            hints: options.hints,
            extensions: options.extensions,
        };

        let state = RegistrationState {
            challenge: challenge.clone(),
            user,
            user_verification: options.user_verification,
            required_cred_protect,
        };

        Ok((challenge_response, state))
    }

    /// Reads an authenticator extension output that is a small unsigned integer.
    ///
    /// Both outputs read this way - a `credProtect` level and a PIN length, which CTAP caps
    /// at 63 - are well under 256, so a value that does not fit a u8 is malformed.
    fn extension_u8(
        extensions: &[(ciborium::Value, ciborium::Value)],
        name: &str,
    ) -> Result<Option<u8>> {
        let Some(value) = cbor_text(extensions, name) else {
            return Ok(None);
        };

        value
            .as_integer()
            .and_then(|i| u8::try_from(i).ok())
            .map(Some)
            .ok_or(PasskiError::InvalidAuthenticatorData)
    }

    /// Reads the `credProtect` level from the authenticator extension outputs.
    ///
    /// It can be there even when the relying party asked for nothing, since Chrome requests
    /// a level on its own for discoverable credentials on security keys.
    fn cred_protect_output(
        extensions: &[(ciborium::Value, ciborium::Value)],
    ) -> Result<Option<CredentialProtectionPolicy>> {
        match Self::extension_u8(extensions, "credProtect")? {
            None => Ok(None),
            Some(1) => Ok(Some(CredentialProtectionPolicy::UserVerificationOptional)),
            Some(2) => Ok(Some(
                CredentialProtectionPolicy::UserVerificationOptionalWithCredentialIdList,
            )),
            Some(3) => Ok(Some(CredentialProtectionPolicy::UserVerificationRequired)),
            _ => Err(PasskiError::InvalidAuthenticatorData),
        }
    }

    /// Completes a passkey registration by verifying what the client returned.
    ///
    /// # Arguments
    ///
    /// * `credential` - The credential data returned by the client
    /// * `state` - The registration state stored on the server
    ///
    /// # Returns
    ///
    /// A `StoredPasskey` to save in the database.
    ///
    /// # Errors
    ///
    /// * [`PasskiError::Base64Decode`] - a field of `credential` is not valid base64url
    /// * [`PasskiError::InvalidClientDataJson`], [`PasskiError::MissingClientDataField`],
    ///   [`PasskiError::InvalidClientDataType`] - the client data is malformed
    /// * [`PasskiError::ClientDataTypeMismatch`] - the client data is not from a registration
    /// * [`PasskiError::ChallengeMismatch`] - the challenge is not the one in `state`
    /// * [`PasskiError::OriginMismatch`] - the origin is not one of the accepted origins
    /// * [`PasskiError::CrossOriginNotAllowed`], [`PasskiError::TopOriginMismatch`] - the ceremony
    ///   ran in an iframe whose page may not embed it; see [`Passki::with_embedding_origins`]
    /// * [`PasskiError::CborDecode`], [`PasskiError::InvalidAttestationObject`] - the attestation
    ///   object is malformed
    /// * [`PasskiError::InvalidAuthenticatorData`], [`PasskiError::InvalidBackupFlags`],
    ///   [`PasskiError::NoAttestedCredentialData`] - the authenticator data is malformed
    /// * [`PasskiError::RpIdHashMismatch`] - the credential belongs to another relying party
    /// * [`PasskiError::UnsupportedAlgorithm`], [`PasskiError::InvalidCoseKey`] - the credential
    ///   key uses an unsupported algorithm or is malformed
    /// * [`PasskiError::UnsupportedAttestationFormat`], [`PasskiError::MissingAttStmtField`],
    ///   [`PasskiError::InvalidAttestation`], [`PasskiError::InvalidCertificate`],
    ///   [`PasskiError::SignatureVerificationFailed`] - the attestation statement does not verify
    /// * [`PasskiError::MissingAttestationChain`], [`PasskiError::InvalidCertificateChain`],
    ///   [`PasskiError::UntrustedAttestation`] - the attestation fails the policy set with
    ///   [`Passki::with_attestation_trust`]
    /// * [`PasskiError::UserNotPresent`] - the authenticator did not confirm the user was present
    /// * [`PasskiError::UserVerificationRequired`] - `state` required user verification and the
    ///   authenticator did not perform it
    /// * [`PasskiError::CredentialProtectionNotApplied`] - an enforced `credProtect` policy was
    ///   not applied
    /// * [`PasskiError::CredentialIdMismatch`] - `credential.raw_id` differs from the ID in
    ///   the authenticator data
    pub fn finish_passkey_registration(
        &self,
        credential: &RegistrationCredential,
        state: &RegistrationState,
    ) -> Result<StoredPasskey> {
        let client_data_bytes = Self::base64_decode(&credential.response.client_data_json)?;
        let client_data = ClientData::from_bytes(&client_data_bytes)?;
        client_data.verify_embedded(
            ClientDataType::Create,
            &state.challenge,
            &self.rp_origins,
            &self.embedding_origins,
        )?;
        let client_data_hash = crypto::sha256(&client_data_bytes);

        let attestation_bytes = Self::base64_decode(&credential.response.attestation_object)?;
        let parsed = self.verify_attestation(&attestation_bytes, client_data_hash.as_ref())?;
        Self::validate_cose_key(&parsed.public_key, parsed.algorithm)?;

        if (parsed.flags & FLAG_UP) == 0 {
            return Err(PasskiError::UserNotPresent);
        }
        if state.user_verification == UserVerificationRequirement::Required
            && (parsed.flags & FLAG_UV) == 0
        {
            return Err(PasskiError::UserVerificationRequired);
        }

        // An authenticator may apply a stricter policy than requested, so only a weaker one fails.
        let cred_protect = Self::cred_protect_output(&parsed.extensions)?;
        if let Some(required) = state.required_cred_protect
            && cred_protect.is_none_or(|applied| applied < required)
        {
            return Err(PasskiError::CredentialProtectionNotApplied {
                required,
                applied: cred_protect,
            });
        }

        let min_pin_length = Self::extension_u8(&parsed.extensions, "minPinLength")?;

        // The signed authenticator data is authoritative; the ID the client sent alongside it must
        // agree.
        let credential_id = Self::base64_decode(&credential.raw_id)?;
        if credential_id != parsed.credential_id {
            return Err(PasskiError::CredentialIdMismatch);
        }

        let rk = credential
            .client_extension_results
            .as_ref()
            .and_then(|ext| ext.cred_props.as_ref())
            .and_then(|cp| cp.rk);

        let large_blob_supported = credential
            .client_extension_results
            .as_ref()
            .and_then(|ext| ext.large_blob.as_ref())
            .and_then(|lb| lb.supported);

        Ok(StoredPasskey {
            credential_id: parsed.credential_id,
            public_key: parsed.public_key,
            counter: parsed.counter,
            algorithm: parsed.algorithm,
            aaguid: parsed.aaguid,
            attestation_type: parsed.attestation_type,
            transports: credential.response.transports.clone(),
            rk,
            large_blob_supported,
            cred_protect,
            min_pin_length,
            be: (parsed.flags & FLAG_BE) != 0,
            bs: (parsed.flags & FLAG_BS) != 0,
        })
    }

    /// Splits a CBOR attestation object into its `fmt`, raw `authData`, and `attStmt`.
    pub(crate) fn split_attestation_object(
        attestation_bytes: &[u8],
    ) -> Result<(Option<String>, Vec<u8>, ciborium::Value)> {
        let attestation: ciborium::Value = ciborium::from_reader(attestation_bytes)?;

        let map = attestation
            .as_map()
            .ok_or_else(|| PasskiError::InvalidAttestationObject("not a map".to_string()))?;

        let auth_data = cbor_text(map, "authData")
            .and_then(ciborium::Value::as_bytes)
            .ok_or_else(|| PasskiError::InvalidAttestationObject("Missing authData".to_string()))?
            .to_vec();

        let fmt = cbor_text(map, "fmt")
            .and_then(ciborium::Value::as_text)
            .map(str::to_string);

        let att_stmt = cbor_text(map, "attStmt")
            .cloned()
            .unwrap_or_else(|| ciborium::Value::Map(Vec::new()));

        Ok((fmt, auth_data, att_stmt))
    }

    /// Parses an attestation object without verifying its attestation statement.
    #[cfg(test)]
    pub(crate) fn parse_attestation_object(
        &self,
        attestation_bytes: &[u8],
    ) -> Result<ParsedAttestation> {
        let (_, auth_data, _) = Self::split_attestation_object(attestation_bytes)?;
        self.parse_auth_data(&auth_data)
    }

    /// Parses the authenticator extension outputs, the CBOR map that closes out authenticator data.
    ///
    /// These are the results of extensions the authenticator itself handled, as opposed
    /// to the client extension results, which arrive beside the credential rather than inside
    /// the signed bytes.
    ///
    /// The block is present exactly when the ED flag is set, so trailing bytes without the flag,
    /// and a missing, non-map or over-long block with it, all mean the authenticator data
    /// is malformed.
    fn parse_extensions(rest: &[u8], flags: u8) -> Result<Vec<(ciborium::Value, ciborium::Value)>> {
        if (flags & FLAG_ED) == 0 {
            if !rest.is_empty() {
                return Err(PasskiError::InvalidAuthenticatorData);
            }
            return Ok(Vec::new());
        }

        let mut reader = std::io::Cursor::new(rest);
        let value: ciborium::Value = ciborium::from_reader(&mut reader)?;

        if reader.position() as usize != rest.len() {
            return Err(PasskiError::InvalidAuthenticatorData);
        }

        match value {
            ciborium::Value::Map(map) => Ok(map),
            _ => Err(PasskiError::InvalidAuthenticatorData),
        }
    }

    /// Checks and decodes the fixed 37-byte header every authenticator data blob starts with,
    /// returning the flags byte and the signature counter.
    ///
    /// Shared with authentication, which sees the same header without anything after it.
    pub(crate) fn parse_auth_data_header(&self, auth_data_bytes: &[u8]) -> Result<(u8, u32)> {
        if auth_data_bytes.len() < 37 {
            return Err(PasskiError::InvalidAuthenticatorData);
        }

        // Bytes 0-31 bind the credential to our domain.
        let rp_id_hash = crypto::sha256(self.rp_id.as_bytes());
        if auth_data_bytes[..32] != rp_id_hash[..] {
            return Err(PasskiError::RpIdHashMismatch);
        }

        let flags = auth_data_bytes[32];

        if (flags & FLAG_BS) != 0 && (flags & FLAG_BE) == 0 {
            return Err(PasskiError::InvalidBackupFlags);
        }

        let counter = u32::from_be_bytes([
            auth_data_bytes[33],
            auth_data_bytes[34],
            auth_data_bytes[35],
            auth_data_bytes[36],
        ]);

        Ok((flags, counter))
    }

    /// Parses authenticator data, whose layout is a fixed 37-byte header (rpIdHash, flags, counter)
    /// followed by the attested credential data and then the authenticator extension outputs.
    pub(crate) fn parse_auth_data(&self, auth_data_bytes: &[u8]) -> Result<ParsedAttestation> {
        let (flags, counter) = self.parse_auth_data_header(auth_data_bytes)?;

        if (flags & FLAG_AT) == 0 {
            return Err(PasskiError::NoAttestedCredentialData);
        }

        // Header (37) + aaguid (16) + credential ID length (2) = 55 bytes
        if auth_data_bytes.len() < 55 {
            return Err(PasskiError::InvalidAuthenticatorData);
        }

        let mut aaguid = [0u8; 16];
        aaguid.copy_from_slice(&auth_data_bytes[37..53]);

        let cred_id_len = u16::from_be_bytes([auth_data_bytes[53], auth_data_bytes[54]]) as usize;
        // The length field allows 65535, but WebAuthn caps credential IDs at 1023 bytes.
        if cred_id_len > 1023 {
            return Err(PasskiError::InvalidAuthenticatorData);
        }
        let cose_key_offset = 55 + cred_id_len;

        if auth_data_bytes.len() < cose_key_offset {
            return Err(PasskiError::InvalidAuthenticatorData);
        }

        let credential_id = auth_data_bytes[55..cose_key_offset].to_vec();

        let cose_key_bytes = &auth_data_bytes[cose_key_offset..];
        let mut reader = std::io::Cursor::new(cose_key_bytes);
        let cose_key_value: ciborium::Value = ciborium::from_reader(&mut reader)?;
        let cose_key_len = reader.position() as usize;

        let algorithm = cose_key_value
            .as_map()
            .and_then(|map| cbor_int(map, 3))
            .and_then(ciborium::Value::as_integer)
            .and_then(|i| i.try_into().ok())
            .ok_or_else(|| {
                PasskiError::InvalidCoseKey("Missing or invalid algorithm".to_string())
            })?;

        // Re-serialize the key rather than slicing it out, so that only the key itself is stored
        // and not whatever the authenticator appended after it.
        let mut public_key = Vec::new();
        ciborium::into_writer(&cose_key_value, &mut public_key)?;

        let extensions = Self::parse_extensions(&cose_key_bytes[cose_key_len..], flags)?;

        Ok(ParsedAttestation {
            credential_id,
            public_key,
            algorithm,
            flags,
            counter,
            aaguid,
            extensions,
            attestation_type: AttestationType::None,
        })
    }
}
