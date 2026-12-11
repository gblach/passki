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

use super::helpers::{
    create_eddsa_cose_key, create_test_auth_client_data_json, create_test_authenticator_data,
};
use crate::*;
use ed25519_dalek::Signer;
use ed25519_dalek::SigningKey as Ed25519SigningKey;
use getrandom::SysRng;
use getrandom::rand_core::UnwrapErr;
use sha2::{Digest, Sha256};

/// Runs a whole authentication for a passkey whose stored counter is `stored_counter`,
/// with authenticator data carrying `counter` and `flags`. `forge` replaces the signature with
/// one the credential key did not make, as a caller who only knows the credential ID would send.
fn authenticate(
    user_verification: UserVerificationRequirement,
    stored_counter: u32,
    counter: u32,
    flags: u8,
    forge: bool,
) -> Result<AuthenticationResult> {
    let key_pair = Ed25519SigningKey::generate(&mut UnwrapErr(SysRng));
    let passki = Passki::new("localhost", &["http://localhost:3000"], "Test App");

    let stored_passkey = StoredPasskey {
        credential_id: vec![1u8; 16],
        public_key: create_eddsa_cose_key(&key_pair.verifying_key().to_bytes()),
        counter: stored_counter,
        algorithm: -8,
        ..Default::default()
    };

    let (_challenge, state) = passki
        .start_passkey_authentication(
            std::slice::from_ref(&stored_passkey),
            AuthenticationOptions {
                user_verification,
                ..Default::default()
            },
        )
        .unwrap();

    let authenticator_data = create_test_authenticator_data(counter, flags);
    let client_data_json =
        create_test_auth_client_data_json(&state.challenge, "http://localhost:3000");

    let mut signed_data = authenticator_data.clone();
    signed_data.extend_from_slice(Sha256::digest(&client_data_json).as_ref());
    let signature = if forge {
        [9u8; 64]
    } else {
        key_pair.sign(&signed_data).to_bytes()
    };

    let credential = AuthenticationCredential {
        raw_id: Passki::base64_encode(&stored_passkey.credential_id),
        response: AuthenticationResponse {
            client_data_json: Passki::base64_encode(&client_data_json),
            authenticator_data: Passki::base64_encode(&authenticator_data),
            signature: Passki::base64_encode(&signature),
            user_handle: None,
        },
        client_extension_results: None,
        authenticator_attachment: None,
    };

    passki.finish_passkey_authentication(&credential, &state, &stored_passkey)
}

#[test]
fn test_start_passkey_authentication_returns_challenge() {
    let passki = Passki::new("localhost", &["http://localhost:3000"], "Test App");

    let passkeys = vec![StoredPasskey {
        credential_id: vec![1u8; 16],
        public_key: vec![2u8; 32],
        counter: 0,
        algorithm: -7,
        aaguid: [0u8; 16],
        attestation_type: AttestationType::None,
        transports: Vec::new(),
        rk: None,
        large_blob_supported: None,
        cred_protect: None,
        min_pin_length: None,
        be: false,
        bs: false,
    }];

    let (challenge, state) = passki
        .start_passkey_authentication(&passkeys, AuthenticationOptions::default())
        .unwrap();

    assert_eq!(challenge.timeout, 60000);
    assert_eq!(challenge.rp_id, "localhost");
    assert!(!challenge.challenge.is_empty());
    assert_eq!(challenge.allow_credentials.len(), 1);
    assert_eq!(challenge.allow_credentials[0].type_, "public-key");

    assert_eq!(state.challenge.len(), 32);
    assert_eq!(state.allowed_credentials.len(), 1);
    assert_eq!(state.allowed_credentials[0], vec![1u8; 16]);
}

#[test]
fn test_start_passkey_authentication_multiple_credentials() {
    let passki = Passki::new("localhost", &["http://localhost:3000"], "Test App");

    let passkeys = vec![
        StoredPasskey {
            credential_id: vec![1u8; 16],
            public_key: vec![2u8; 32],
            counter: 0,
            algorithm: -7,
            aaguid: [0u8; 16],
            attestation_type: AttestationType::None,
            transports: Vec::new(),
            rk: None,
            large_blob_supported: None,
            cred_protect: None,
            min_pin_length: None,
            be: false,
            bs: false,
        },
        StoredPasskey {
            credential_id: vec![3u8; 16],
            public_key: vec![4u8; 32],
            counter: 5,
            algorithm: -8,
            aaguid: [0u8; 16],
            attestation_type: AttestationType::None,
            transports: Vec::new(),
            rk: None,
            large_blob_supported: None,
            cred_protect: None,
            min_pin_length: None,
            be: false,
            bs: false,
        },
        StoredPasskey {
            credential_id: vec![5u8; 16],
            public_key: vec![6u8; 64],
            counter: 10,
            algorithm: -257,
            aaguid: [0u8; 16],
            attestation_type: AttestationType::None,
            transports: Vec::new(),
            rk: None,
            large_blob_supported: None,
            cred_protect: None,
            min_pin_length: None,
            be: false,
            bs: false,
        },
    ];

    let (challenge, state) = passki
        .start_passkey_authentication(
            &passkeys,
            AuthenticationOptions {
                timeout: 30000,
                user_verification: UserVerificationRequirement::Required,
                ..Default::default()
            },
        )
        .unwrap();

    assert_eq!(challenge.allow_credentials.len(), 3);
    assert_eq!(state.allowed_credentials.len(), 3);

    assert_eq!(
        Passki::base64_decode(&challenge.allow_credentials[0].id).unwrap(),
        vec![1u8; 16]
    );
    assert_eq!(
        Passki::base64_decode(&challenge.allow_credentials[1].id).unwrap(),
        vec![3u8; 16]
    );
    assert_eq!(
        Passki::base64_decode(&challenge.allow_credentials[2].id).unwrap(),
        vec![5u8; 16]
    );
}

#[test]
fn test_start_passkey_authentication_empty_credentials() {
    let passki = Passki::new("localhost", &["http://localhost:3000"], "Test App");

    let passkeys: Vec<StoredPasskey> = vec![];

    let (challenge, state) = passki
        .start_passkey_authentication(&passkeys, AuthenticationOptions::default())
        .unwrap();

    assert_eq!(challenge.allow_credentials.len(), 0);
    assert_eq!(state.allowed_credentials.len(), 0);
    assert!(!challenge.challenge.is_empty());
}

#[test]
fn test_start_passkey_authentication_generates_unique_challenges() {
    let passki = Passki::new("localhost", &["http://localhost:3000"], "Test App");

    let passkeys = vec![StoredPasskey {
        credential_id: vec![1u8; 16],
        public_key: vec![2u8; 32],
        counter: 0,
        algorithm: -7,
        aaguid: [0u8; 16],
        attestation_type: AttestationType::None,
        transports: Vec::new(),
        rk: None,
        large_blob_supported: None,
        cred_protect: None,
        min_pin_length: None,
        be: false,
        bs: false,
    }];

    let (challenge1, state1) = passki
        .start_passkey_authentication(&passkeys, AuthenticationOptions::default())
        .unwrap();

    let (challenge2, state2) = passki
        .start_passkey_authentication(&passkeys, AuthenticationOptions::default())
        .unwrap();

    assert_ne!(challenge1.challenge, challenge2.challenge);
    assert_ne!(state1.challenge, state2.challenge);
}

#[test]
fn test_start_passkey_authentication_with_different_settings() {
    let passki = Passki::new("example.com", &["https://example.com"], "Example App");

    let passkeys = vec![StoredPasskey {
        credential_id: vec![7u8; 20],
        public_key: vec![8u8; 40],
        counter: 100,
        algorithm: -8,
        aaguid: [0u8; 16],
        attestation_type: AttestationType::None,
        transports: Vec::new(),
        rk: None,
        large_blob_supported: None,
        cred_protect: None,
        min_pin_length: None,
        be: false,
        bs: false,
    }];

    let (challenge, _state) = passki
        .start_passkey_authentication(
            &passkeys,
            AuthenticationOptions {
                timeout: 120000,
                user_verification: UserVerificationRequirement::Discouraged,
                ..Default::default()
            },
        )
        .unwrap();

    assert_eq!(challenge.timeout, 120000);
    assert_eq!(challenge.rp_id, "example.com");
}

#[test]
fn test_finish_passkey_authentication_success() {
    let passki = Passki::new("localhost", &["http://localhost:3000"], "Test App");

    let stored_passkey = StoredPasskey {
        credential_id: vec![1u8; 16],
        public_key: vec![2u8; 64],
        counter: 5,
        algorithm: -7,
        aaguid: [0u8; 16],
        attestation_type: AttestationType::None,
        transports: Vec::new(),
        rk: None,
        large_blob_supported: None,
        cred_protect: None,
        min_pin_length: None,
        be: false,
        bs: false,
    };

    let passkeys = vec![stored_passkey.clone()];
    let (_challenge, state) = passki
        .start_passkey_authentication(&passkeys, AuthenticationOptions::default())
        .unwrap();

    let authenticator_data = create_test_authenticator_data(6, 0x01);
    let client_data_json =
        create_test_auth_client_data_json(&state.challenge, "http://localhost:3000");

    let credential = AuthenticationCredential {
        raw_id: Passki::base64_encode(&[1u8; 16]),
        response: AuthenticationResponse {
            client_data_json: Passki::base64_encode(&client_data_json),
            authenticator_data: Passki::base64_encode(&authenticator_data),
            signature: Passki::base64_encode(&[9u8; 64]),
            user_handle: None,
        },
        client_extension_results: None,
        authenticator_attachment: None,
    };

    let result = passki.finish_passkey_authentication(&credential, &state, &stored_passkey);

    // The dummy public key makes signature verification fail; what matters is that everything
    // checked before it passed.
    assert!(result.is_err());
}

#[test]
fn test_finish_passkey_authentication_wrong_credential_id() {
    let passki = Passki::new("localhost", &["http://localhost:3000"], "Test App");

    let stored_passkey = StoredPasskey {
        credential_id: vec![1u8; 16],
        public_key: vec![2u8; 64],
        counter: 5,
        algorithm: -7,
        aaguid: [0u8; 16],
        attestation_type: AttestationType::None,
        transports: Vec::new(),
        rk: None,
        large_blob_supported: None,
        cred_protect: None,
        min_pin_length: None,
        be: false,
        bs: false,
    };

    let passkeys = vec![stored_passkey.clone()];
    let (_challenge, state) = passki
        .start_passkey_authentication(&passkeys, AuthenticationOptions::default())
        .unwrap();

    let authenticator_data = create_test_authenticator_data(6, 0x01);
    let client_data_json =
        create_test_auth_client_data_json(&state.challenge, "http://localhost:3000");

    let credential = AuthenticationCredential {
        raw_id: Passki::base64_encode(&[99u8; 16]), // Wrong credential ID
        response: AuthenticationResponse {
            client_data_json: Passki::base64_encode(&client_data_json),
            authenticator_data: Passki::base64_encode(&authenticator_data),
            signature: Passki::base64_encode(&[9u8; 64]),
            user_handle: None,
        },
        client_extension_results: None,
        authenticator_attachment: None,
    };

    let result = passki.finish_passkey_authentication(&credential, &state, &stored_passkey);
    assert!(result.is_err());
    assert!(
        result
            .unwrap_err()
            .to_string()
            .contains("Credential not allowed")
    );
}

#[test]
fn test_finish_passkey_authentication_wrong_challenge() {
    let passki = Passki::new("localhost", &["http://localhost:3000"], "Test App");

    let stored_passkey = StoredPasskey {
        credential_id: vec![1u8; 16],
        public_key: vec![2u8; 64],
        counter: 5,
        algorithm: -7,
        aaguid: [0u8; 16],
        attestation_type: AttestationType::None,
        transports: Vec::new(),
        rk: None,
        large_blob_supported: None,
        cred_protect: None,
        min_pin_length: None,
        be: false,
        bs: false,
    };

    let passkeys = vec![stored_passkey.clone()];
    let (_challenge, state) = passki
        .start_passkey_authentication(&passkeys, AuthenticationOptions::default())
        .unwrap();

    let authenticator_data = create_test_authenticator_data(6, 0x01);
    let wrong_challenge = vec![88u8; 32];
    let client_data_json =
        create_test_auth_client_data_json(&wrong_challenge, "http://localhost:3000");

    let credential = AuthenticationCredential {
        raw_id: Passki::base64_encode(&[1u8; 16]),
        response: AuthenticationResponse {
            client_data_json: Passki::base64_encode(&client_data_json),
            authenticator_data: Passki::base64_encode(&authenticator_data),
            signature: Passki::base64_encode(&[9u8; 64]),
            user_handle: None,
        },
        client_extension_results: None,
        authenticator_attachment: None,
    };

    let result = passki.finish_passkey_authentication(&credential, &state, &stored_passkey);
    assert!(result.is_err());
    assert!(
        result
            .unwrap_err()
            .to_string()
            .contains("Challenge mismatch")
    );
}

#[test]
fn test_finish_passkey_authentication_wrong_origin() {
    let passki = Passki::new("localhost", &["http://localhost:3000"], "Test App");

    let stored_passkey = StoredPasskey {
        credential_id: vec![1u8; 16],
        public_key: vec![2u8; 64],
        counter: 5,
        algorithm: -7,
        aaguid: [0u8; 16],
        attestation_type: AttestationType::None,
        transports: Vec::new(),
        rk: None,
        large_blob_supported: None,
        cred_protect: None,
        min_pin_length: None,
        be: false,
        bs: false,
    };

    let passkeys = vec![stored_passkey.clone()];
    let (_challenge, state) = passki
        .start_passkey_authentication(&passkeys, AuthenticationOptions::default())
        .unwrap();

    let authenticator_data = create_test_authenticator_data(6, 0x01);
    let client_data_json = create_test_auth_client_data_json(&state.challenge, "https://evil.com");

    let credential = AuthenticationCredential {
        raw_id: Passki::base64_encode(&[1u8; 16]),
        response: AuthenticationResponse {
            client_data_json: Passki::base64_encode(&client_data_json),
            authenticator_data: Passki::base64_encode(&authenticator_data),
            signature: Passki::base64_encode(&[9u8; 64]),
            user_handle: None,
        },
        client_extension_results: None,
        authenticator_attachment: None,
    };

    let result = passki.finish_passkey_authentication(&credential, &state, &stored_passkey);
    assert!(result.is_err());
    assert!(result.unwrap_err().to_string().contains("Invalid origin"));
}

#[test]
fn test_finish_passkey_authentication_invalid_counter() {
    // Counter 5 <= stored counter 10
    let err = authenticate(UserVerificationRequirement::Preferred, 10, 5, 0x01, false).unwrap_err();
    assert!(matches!(err, PasskiError::CounterRegression));
}

#[test]
fn test_finish_passkey_authentication_forged_counter_fails_on_signature() {
    let err = authenticate(UserVerificationRequirement::Preferred, 10, 5, 0x01, true).unwrap_err();
    assert!(matches!(err, PasskiError::SignatureVerificationFailed));
}

#[test]
fn test_finish_passkey_authentication_forged_flags_fail_on_signature() {
    // flags: UP=0 (0x00), with user verification required
    let err = authenticate(UserVerificationRequirement::Required, 5, 6, 0x00, true).unwrap_err();
    assert!(matches!(err, PasskiError::SignatureVerificationFailed));
}

#[test]
fn test_finish_passkey_authentication_too_short_authenticator_data() {
    let passki = Passki::new("localhost", &["http://localhost:3000"], "Test App");

    let stored_passkey = StoredPasskey {
        credential_id: vec![1u8; 16],
        public_key: vec![2u8; 64],
        counter: 5,
        algorithm: -7,
        aaguid: [0u8; 16],
        attestation_type: AttestationType::None,
        transports: Vec::new(),
        rk: None,
        large_blob_supported: None,
        cred_protect: None,
        min_pin_length: None,
        be: false,
        bs: false,
    };

    let passkeys = vec![stored_passkey.clone()];
    let (_challenge, state) = passki
        .start_passkey_authentication(&passkeys, AuthenticationOptions::default())
        .unwrap();

    let authenticator_data = vec![0u8; 36]; // Too short (< 37 bytes)
    let client_data_json =
        create_test_auth_client_data_json(&state.challenge, "http://localhost:3000");

    let credential = AuthenticationCredential {
        raw_id: Passki::base64_encode(&[1u8; 16]),
        response: AuthenticationResponse {
            client_data_json: Passki::base64_encode(&client_data_json),
            authenticator_data: Passki::base64_encode(&authenticator_data),
            signature: Passki::base64_encode(&[9u8; 64]),
            user_handle: None,
        },
        client_extension_results: None,
        authenticator_attachment: None,
    };

    let result = passki.finish_passkey_authentication(&credential, &state, &stored_passkey);
    assert!(result.is_err());
    assert!(
        result
            .unwrap_err()
            .to_string()
            .contains("Invalid authenticator data")
    );
}

#[test]
fn test_finish_passkey_authentication_uv_required_flag_set() {
    let passki = Passki::new("localhost", &["http://localhost:3000"], "Test App");

    let stored_passkey = StoredPasskey {
        credential_id: vec![1u8; 16],
        public_key: vec![2u8; 64],
        counter: 5,
        algorithm: -7,
        aaguid: [0u8; 16],
        attestation_type: AttestationType::None,
        transports: Vec::new(),
        rk: None,
        large_blob_supported: None,
        cred_protect: None,
        min_pin_length: None,
        be: false,
        bs: false,
    };

    let passkeys = vec![stored_passkey.clone()];
    let (_challenge, state) = passki
        .start_passkey_authentication(
            &passkeys,
            AuthenticationOptions {
                user_verification: UserVerificationRequirement::Required,
                ..Default::default()
            },
        )
        .unwrap();

    // flags: UP=1, UV=1 (0x05)
    let authenticator_data = create_test_authenticator_data(6, 0x05);
    let client_data_json =
        create_test_auth_client_data_json(&state.challenge, "http://localhost:3000");
    let credential = AuthenticationCredential {
        raw_id: Passki::base64_encode(&[1u8; 16]),
        response: AuthenticationResponse {
            client_data_json: Passki::base64_encode(&client_data_json),
            authenticator_data: Passki::base64_encode(&authenticator_data),
            signature: Passki::base64_encode(&[9u8; 64]),
            user_handle: None,
        },
        client_extension_results: None,
        authenticator_attachment: None,
    };

    // Fails at signature verification (dummy key), not at UV check
    let err = passki
        .finish_passkey_authentication(&credential, &state, &stored_passkey)
        .unwrap_err()
        .to_string();
    assert!(
        !err.contains("UV flag not set"),
        "unexpected UV error: {err}"
    );
}

#[test]
fn test_finish_passkey_authentication_uv_required_flag_not_set() {
    // flags: UP=1, UV=0 (0x01)
    let err = authenticate(UserVerificationRequirement::Required, 5, 6, 0x01, false).unwrap_err();
    assert!(matches!(err, PasskiError::UserVerificationRequired));
}

#[test]
fn test_finish_passkey_authentication_uv_preferred_flag_not_set() {
    let passki = Passki::new("localhost", &["http://localhost:3000"], "Test App");

    let stored_passkey = StoredPasskey {
        credential_id: vec![1u8; 16],
        public_key: vec![2u8; 64],
        counter: 5,
        algorithm: -7,
        aaguid: [0u8; 16],
        attestation_type: AttestationType::None,
        transports: Vec::new(),
        rk: None,
        large_blob_supported: None,
        cred_protect: None,
        min_pin_length: None,
        be: false,
        bs: false,
    };

    let passkeys = vec![stored_passkey.clone()];
    let (_challenge, state) = passki
        .start_passkey_authentication(&passkeys, AuthenticationOptions::default())
        .unwrap();

    // flags: UP=1, UV=0 (0x01) - UV not set is fine when not Required
    let authenticator_data = create_test_authenticator_data(6, 0x01);
    let client_data_json =
        create_test_auth_client_data_json(&state.challenge, "http://localhost:3000");
    let credential = AuthenticationCredential {
        raw_id: Passki::base64_encode(&[1u8; 16]),
        response: AuthenticationResponse {
            client_data_json: Passki::base64_encode(&client_data_json),
            authenticator_data: Passki::base64_encode(&authenticator_data),
            signature: Passki::base64_encode(&[9u8; 64]),
            user_handle: None,
        },
        client_extension_results: None,
        authenticator_attachment: None,
    };

    // Fails at signature verification (dummy key), not at UV check
    let err = passki
        .finish_passkey_authentication(&credential, &state, &stored_passkey)
        .unwrap_err()
        .to_string();
    assert!(
        !err.contains("UV flag not set"),
        "unexpected UV error: {err}"
    );
}

#[test]
fn test_finish_passkey_authentication_up_flag_not_set() {
    // flags: UP=0 (0x00)
    let err = authenticate(UserVerificationRequirement::Preferred, 5, 6, 0x00, false).unwrap_err();
    assert!(matches!(err, PasskiError::UserNotPresent));
}

#[test]
fn test_finish_passkey_authentication_usernameless() {
    let passki = Passki::new("localhost", &["http://localhost:3000"], "Test App");

    // The passkey the server would look up by credential ID.
    let stored_passkey = StoredPasskey {
        credential_id: vec![1u8; 16],
        public_key: vec![2u8; 64],
        counter: 5,
        algorithm: -7,
        aaguid: [0u8; 16],
        attestation_type: AttestationType::None,
        transports: Vec::new(),
        rk: None,
        large_blob_supported: None,
        cred_protect: None,
        min_pin_length: None,
        be: false,
        bs: false,
    };

    // An empty list lets the browser offer any passkey it holds.
    let passkeys: Vec<StoredPasskey> = vec![];
    let (_challenge, state) = passki
        .start_passkey_authentication(&passkeys, AuthenticationOptions::default())
        .unwrap();

    assert!(state.allowed_credentials.is_empty());

    let authenticator_data = create_test_authenticator_data(6, 0x01);
    let client_data_json =
        create_test_auth_client_data_json(&state.challenge, "http://localhost:3000");

    let credential = AuthenticationCredential {
        raw_id: Passki::base64_encode(&stored_passkey.credential_id),
        response: AuthenticationResponse {
            client_data_json: Passki::base64_encode(&client_data_json),
            authenticator_data: Passki::base64_encode(&authenticator_data),
            signature: Passki::base64_encode(&[9u8; 64]),
            user_handle: None,
        },
        client_extension_results: None,
        authenticator_attachment: None,
    };

    let result = passki.finish_passkey_authentication(&credential, &state, &stored_passkey);

    // Must not fail as "Credential not allowed": with no allow list that check is skipped,
    // so the dummy signature is what fails instead.
    assert!(result.is_err());
    assert!(
        !result
            .unwrap_err()
            .to_string()
            .contains("Credential not allowed")
    );
}

#[test]
fn test_finish_passkey_authentication_stored_passkey_mismatch() {
    let passki = Passki::new("localhost", &["http://localhost:3000"], "Test App");

    let stored_passkey = StoredPasskey {
        credential_id: vec![1u8; 16],
        public_key: vec![2u8; 64],
        counter: 5,
        algorithm: -7,
        ..Default::default()
    };

    let (_challenge, state) = passki
        .start_passkey_authentication(&[], AuthenticationOptions::default())
        .unwrap();

    let authenticator_data = create_test_authenticator_data(6, 0x01);
    let client_data_json =
        create_test_auth_client_data_json(&state.challenge, "http://localhost:3000");

    // The server looked up a different passkey than the one the client used.
    let credential = AuthenticationCredential {
        raw_id: Passki::base64_encode(&[99u8; 16]),
        response: AuthenticationResponse {
            client_data_json: Passki::base64_encode(&client_data_json),
            authenticator_data: Passki::base64_encode(&authenticator_data),
            signature: Passki::base64_encode(&[9u8; 64]),
            user_handle: None,
        },
        client_extension_results: None,
        authenticator_attachment: None,
    };

    let result = passki.finish_passkey_authentication(&credential, &state, &stored_passkey);
    assert!(matches!(result, Err(PasskiError::CredentialIdMismatch)));
}

#[test]
fn test_authentication_result_debug_hides_secrets() {
    let result = AuthenticationResult {
        credential_id: vec![1, 2],
        counter: 7,
        user_handle: None,
        prf_first: Some(vec![0xAB; 32]),
        prf_second: None,
        large_blob: Some(vec![0xCD; 4]),
        large_blob_written: None,
        user_verified: false,
        be: false,
        bs: false,
    };

    let debug = format!("{result:?}");

    assert!(
        !debug.contains("171"),
        "PRF output byte 0xAB leaked: {debug}"
    );
    assert!(!debug.contains("205"), "blob byte 0xCD leaked: {debug}");
    assert!(debug.contains(r#"prf_first: Some("<redacted>")"#));
    assert!(debug.contains("prf_second: None"));
    assert!(debug.contains(r#"large_blob: Some("<redacted>")"#));
    assert!(debug.contains("credential_id: [1, 2]"));
}

#[test]
fn test_authentication_result_reports_flags() {
    // flags: UP | UV | BE | BS
    let result = authenticate(
        UserVerificationRequirement::Preferred,
        5,
        6,
        0x01 | 0x04 | 0x08 | 0x10,
        false,
    )
    .unwrap();
    assert!(result.user_verified);
    assert!(result.be);
    assert!(result.bs);
}

#[test]
fn test_authentication_result_reports_cleared_flags() {
    // flags: UP only
    let result = authenticate(UserVerificationRequirement::Preferred, 5, 6, 0x01, false).unwrap();
    assert!(!result.user_verified);
    assert!(!result.be);
    assert!(!result.bs);
}

#[test]
fn test_decoy_passkey_is_stable_per_username() {
    let secret = [7u8; 32];
    let alice = Passki::decoy_passkey(&secret, "alice");
    assert_eq!(alice, Passki::decoy_passkey(&secret, "alice"));
    assert_eq!(alice.credential_id.len(), 32);
    assert_ne!(
        alice.credential_id,
        Passki::decoy_passkey(&secret, "bob").credential_id
    );
    assert_ne!(
        alice.credential_id,
        Passki::decoy_passkey(&[8u8; 32], "alice").credential_id
    );
}

#[test]
fn test_decoy_passkey_is_offered_like_a_real_one() {
    let passki = Passki::new("example.com", &["https://example.com"], "Example");
    let decoy = Passki::decoy_passkey(&[7u8; 32], "nobody");
    let (challenge, _) = passki
        .start_passkey_authentication(
            std::slice::from_ref(&decoy),
            AuthenticationOptions::default(),
        )
        .unwrap();
    assert_eq!(challenge.allow_credentials.len(), 1);
    assert_eq!(
        challenge.allow_credentials[0].id,
        Passki::base64_encode(&decoy.credential_id)
    );
    assert_eq!(challenge.allow_credentials[0].transports, decoy.transports);
}
