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

//! Responses captured from real authenticators, so that parser and verifier are checked against
//! data neither of them produced. The fixtures in `captured/` are copied from the py_webauthn test
//! suite; see `captured/LICENSE`.

use crate::*;
use ciborium::Value;
use serde::Deserialize;

#[derive(Deserialize)]
struct Fixture<T> {
    rp_id: String,
    origin: String,
    challenge: String,
    public_key: Option<String>,
    counter: Option<u32>,
    credential: T,
}

impl<T> Fixture<T> {
    fn passki(&self) -> Passki {
        Passki::new(&self.rp_id, &[&self.origin], "Test")
    }

    fn challenge(&self) -> Vec<u8> {
        Passki::base64_decode(&self.challenge).unwrap()
    }
}

fn cose_algorithm(cose_key: &[u8]) -> i32 {
    let key: Value = ciborium::from_reader(cose_key).unwrap();
    key.as_map()
        .unwrap()
        .iter()
        .find(|(label, _)| label.as_integer() == Some(3.into()))
        .and_then(|(_, alg)| alg.as_integer())
        .and_then(|alg| i32::try_from(alg).ok())
        .unwrap()
}

fn register(json: &str) -> StoredPasskey {
    let fixture: Fixture<RegistrationCredential> = serde_json::from_str(json).unwrap();
    let state = RegistrationState {
        challenge: fixture.challenge(),
        user: UserInfo {
            id: "dXNlcl9pZA".to_string(),
            name: "alice@example.com".to_string(),
            display_name: "Alice".to_string(),
        },
        user_verification: UserVerificationRequirement::Preferred,
        required_cred_protect: None,
    };

    let passkey = fixture
        .passki()
        .finish_passkey_registration(&fixture.credential, &state)
        .unwrap();

    assert_eq!(
        passkey.credential_id,
        Passki::base64_decode(&fixture.credential.raw_id).unwrap()
    );
    // No trust anchors are configured, so a certificate chain is checked but not trusted.
    assert_eq!(passkey.attestation_type, AttestationType::Unverified);
    passkey
}

fn authenticate(json: &str) -> AuthenticationResult {
    let fixture: Fixture<AuthenticationCredential> = serde_json::from_str(json).unwrap();
    let public_key = Passki::base64_decode(fixture.public_key.as_deref().unwrap()).unwrap();
    let stored_passkey = StoredPasskey {
        credential_id: Passki::base64_decode(&fixture.credential.raw_id).unwrap(),
        algorithm: cose_algorithm(&public_key),
        public_key,
        counter: fixture.counter.unwrap(),
        ..StoredPasskey::default()
    };
    let state = AuthenticationState {
        challenge: fixture.challenge(),
        allowed_credentials: vec![stored_passkey.credential_id.clone()],
        user_verification: UserVerificationRequirement::Preferred,
    };

    fixture
        .passki()
        .finish_passkey_authentication(&fixture.credential, &state, &stored_passkey)
        .unwrap()
}

#[test]
fn test_yubikey_5_packed_registration() {
    let passkey = register(include_str!("captured/registration_yubikey_5_packed.json"));
    assert_eq!(passkey.algorithm, -7);
}

#[test]
#[ignore = "Windows TPMs sign the attestation statement with RS1 (SHA-1), which passki rejects"]
fn test_windows_hello_tpm_registration() {
    let passkey = register(include_str!("captured/registration_windows_hello_tpm.json"));
    assert_eq!(passkey.algorithm, -257);
}

#[test]
fn test_pixel_8a_android_key_registration() {
    let passkey = register(include_str!(
        "captured/registration_pixel_8a_android_key.json"
    ));
    assert_eq!(passkey.algorithm, -7);
}

#[test]
fn test_apple_passkey_registration() {
    let passkey = register(include_str!("captured/registration_apple_passkey.json"));
    assert_eq!(passkey.algorithm, -7);
}

#[test]
fn test_es256_authentication() {
    let result = authenticate(include_str!("captured/authentication_es256.json"));
    assert_eq!(result.counter, 78);
    assert!(!result.user_verified);
}

#[test]
fn test_rs256_authentication() {
    let result = authenticate(include_str!("captured/authentication_rs256.json"));
    assert_eq!(result.counter, 1);
    assert!(result.user_verified);
}

#[test]
fn test_eddsa_authentication() {
    let result = authenticate(include_str!("captured/authentication_eddsa.json"));
    assert_eq!(result.counter, 7);
}
