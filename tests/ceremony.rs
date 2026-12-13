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

//! Full ceremonies driven only through the public API, the way an application uses passki: options
//! and credentials cross the wire as JSON, and passkeys are stored as JSON between ceremonies.

use ciborium::Value;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{DerSignature, SigningKey};
use p256::elliptic_curve::Generate;
use passki::{
    AuthenticationCredential, AuthenticationOptions, Passki, PasskiError, RegistrationCredential,
    RegistrationOptions, StoredPasskey, UserVerificationRequirement,
};
use serde_json::json;
use sha2::{Digest, Sha256};

const RP_ID: &str = "example.com";
const ORIGIN: &str = "https://example.com";
const USER_ID: &[u8] = b"user-0123456789abcdef";

const FLAG_UP: u8 = 0x01;
const FLAG_UV: u8 = 0x04;
const FLAG_AT: u8 = 0x40;

/// A software authenticator holding one ES256 credential.
struct Authenticator {
    key: SigningKey,
    credential_id: Vec<u8>,
    counter: u32,
}

impl Authenticator {
    fn new() -> Self {
        Self {
            key: SigningKey::generate(),
            credential_id: vec![7u8; 32],
            counter: 0,
        }
    }

    fn cose_key(&self) -> Vec<u8> {
        let point = self.key.verifying_key().to_sec1_point(false);
        let bytes = point.as_bytes();
        let key = Value::Map(vec![
            (1.into(), 2.into()),    // kty: EC2
            (3.into(), (-7).into()), // alg: ES256
            ((-1).into(), 1.into()), // crv: P-256
            ((-2).into(), Value::Bytes(bytes[1..33].to_vec())),
            ((-3).into(), Value::Bytes(bytes[33..65].to_vec())),
        ]);
        let mut out = Vec::new();
        ciborium::into_writer(&key, &mut out).unwrap();
        out
    }

    fn auth_data_header(&self, rp_id: &str, flags: u8) -> Vec<u8> {
        let mut data = Sha256::digest(rp_id.as_bytes()).to_vec();
        data.push(flags);
        data.extend_from_slice(&self.counter.to_be_bytes());
        data
    }

    /// Answers `navigator.credentials.create()` and returns `credential.toJSON()`.
    fn create(&self, options: &serde_json::Value, origin: &str) -> String {
        let rp_id = options["rp"]["id"].as_str().unwrap();
        let client_data = client_data("webauthn.create", options, origin);

        let mut auth_data = self.auth_data_header(rp_id, FLAG_UP | FLAG_UV | FLAG_AT);
        auth_data.extend_from_slice(&[0u8; 16]); // AAGUID
        auth_data.extend_from_slice(&(self.credential_id.len() as u16).to_be_bytes());
        auth_data.extend_from_slice(&self.credential_id);
        auth_data.extend_from_slice(&self.cose_key());

        let attestation = Value::Map(vec![
            ("fmt".into(), "none".into()),
            ("attStmt".into(), Value::Map(Vec::new())),
            ("authData".into(), Value::Bytes(auth_data)),
        ]);
        let mut attestation_object = Vec::new();
        ciborium::into_writer(&attestation, &mut attestation_object).unwrap();

        let id = Passki::base64_encode(&self.credential_id);
        json!({
            "id": id,
            "rawId": id,
            "type": "public-key",
            "response": {
                "clientDataJSON": Passki::base64_encode(&client_data),
                "attestationObject": Passki::base64_encode(&attestation_object),
                "transports": ["internal"],
            },
            "clientExtensionResults": {},
            "authenticatorAttachment": "platform",
        })
        .to_string()
    }

    /// Answers `navigator.credentials.get()` and returns `credential.toJSON()`.
    fn get(&mut self, options: &serde_json::Value, origin: &str) -> String {
        self.counter += 1;
        let rp_id = options["rpId"].as_str().unwrap();
        let client_data = client_data("webauthn.get", options, origin);

        let auth_data = self.auth_data_header(rp_id, FLAG_UP | FLAG_UV);
        let mut signed = auth_data.clone();
        signed.extend_from_slice(&Sha256::digest(&client_data));
        let signature: DerSignature = self.key.sign(&signed);

        let id = Passki::base64_encode(&self.credential_id);
        json!({
            "id": id,
            "rawId": id,
            "type": "public-key",
            "response": {
                "clientDataJSON": Passki::base64_encode(&client_data),
                "authenticatorData": Passki::base64_encode(&auth_data),
                "signature": Passki::base64_encode(signature.as_ref()),
                "userHandle": Passki::base64_encode(USER_ID),
            },
            "clientExtensionResults": {},
            "authenticatorAttachment": "platform",
        })
        .to_string()
    }
}

fn client_data(type_: &str, options: &serde_json::Value, origin: &str) -> Vec<u8> {
    json!({
        "type": type_,
        "challenge": options["challenge"],
        "origin": origin,
        "crossOrigin": false,
    })
    .to_string()
    .into_bytes()
}

fn passki() -> Passki {
    Passki::new(RP_ID, &[ORIGIN], "Example")
}

/// Registers the authenticator and returns the passkey as the database would hold it.
fn register(passki: &Passki, authenticator: &Authenticator) -> String {
    let (challenge, state) = passki
        .start_passkey_registration(USER_ID, "alice", "Alice", RegistrationOptions::default())
        .unwrap();
    let options = serde_json::to_value(&challenge).unwrap();

    let response = authenticator.create(&options, ORIGIN);
    let credential: RegistrationCredential = serde_json::from_str(&response).unwrap();
    let passkey = passki
        .finish_passkey_registration(&credential, &state)
        .unwrap();
    serde_json::to_string(&passkey).unwrap()
}

#[test]
fn test_register_then_authenticate_twice() {
    let passki = passki();
    let mut authenticator = Authenticator::new();
    let mut passkey: StoredPasskey =
        serde_json::from_str(&register(&passki, &authenticator)).unwrap();
    assert_eq!(passkey.credential_id, authenticator.credential_id);
    assert_eq!(passkey.algorithm, -7);

    for expected_counter in 1..=2 {
        let mut options = AuthenticationOptions::default();
        options.user_verification = UserVerificationRequirement::Required;
        let (challenge, state) = passki
            .start_passkey_authentication(std::slice::from_ref(&passkey), options)
            .unwrap();
        let options = serde_json::to_value(&challenge).unwrap();

        let response = authenticator.get(&options, ORIGIN);
        let credential: AuthenticationCredential = serde_json::from_str(&response).unwrap();
        let result = passki
            .finish_passkey_authentication(&credential, &state, &passkey)
            .unwrap();

        assert_eq!(result.counter, expected_counter);
        assert_eq!(result.user_handle.as_deref(), Some(USER_ID));
        assert!(result.user_verified);
        passkey.counter = result.counter;
    }
}

#[test]
fn test_registration_from_wrong_origin_fails() {
    let passki = passki();
    let (challenge, state) = passki
        .start_passkey_registration(USER_ID, "alice", "Alice", RegistrationOptions::default())
        .unwrap();
    let options = serde_json::to_value(&challenge).unwrap();

    let response = Authenticator::new().create(&options, "https://evil.example");
    let credential: RegistrationCredential = serde_json::from_str(&response).unwrap();
    let err = passki
        .finish_passkey_registration(&credential, &state)
        .unwrap_err();
    assert!(matches!(err, PasskiError::OriginMismatch { .. }), "{err}");
}

#[test]
fn test_cloned_authenticator_is_rejected() {
    let passki = passki();
    let mut authenticator = Authenticator::new();
    let stored = register(&passki, &authenticator);
    let mut passkey: StoredPasskey = serde_json::from_str(&stored).unwrap();
    passkey.counter = 5;

    let (challenge, state) = passki
        .start_passkey_authentication(&[], AuthenticationOptions::default())
        .unwrap();
    let options = serde_json::to_value(&challenge).unwrap();

    let response = authenticator.get(&options, ORIGIN);
    let credential: AuthenticationCredential = serde_json::from_str(&response).unwrap();
    let err = passki
        .finish_passkey_authentication(&credential, &state, &passkey)
        .unwrap_err();
    assert!(matches!(err, PasskiError::CounterRegression), "{err}");
}

#[test]
fn test_response_to_another_challenge_fails() {
    let passki = passki();
    let mut authenticator = Authenticator::new();
    let passkey: StoredPasskey = serde_json::from_str(&register(&passki, &authenticator)).unwrap();

    let passkeys = std::slice::from_ref(&passkey);
    let (first, _) = passki
        .start_passkey_authentication(passkeys, AuthenticationOptions::default())
        .unwrap();
    let (_, second_state) = passki
        .start_passkey_authentication(passkeys, AuthenticationOptions::default())
        .unwrap();

    let response = authenticator.get(&serde_json::to_value(&first).unwrap(), ORIGIN);
    let credential: AuthenticationCredential = serde_json::from_str(&response).unwrap();
    let err = passki
        .finish_passkey_authentication(&credential, &second_state, &passkey)
        .unwrap_err();
    assert!(matches!(err, PasskiError::ChallengeMismatch), "{err}");
}
