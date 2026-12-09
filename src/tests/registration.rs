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
    create_eddsa_cose_key, create_es256_cose_key, create_es384_cose_key, create_rs256_cose_key,
    create_test_attestation_object, create_test_attestation_object_with_counter,
    create_test_client_data_json, rp_id_hash,
};
use crate::*;

#[test]
fn test_passki_new() {
    let passki = Passki::new("localhost", &["http://localhost:3000"], "Test App");

    assert_eq!(passki.rp_id, "localhost");
    assert_eq!(passki.rp_origins, ["http://localhost:3000"]);
    assert_eq!(passki.rp_name, "Test App");
}

#[test]
fn test_start_passkey_registration_returns_challenge() {
    let passki = Passki::new("localhost", &["http://localhost:3000"], "Test App");

    let user_id = b"user123_16_bytes";
    let (challenge, state) = passki
        .start_passkey_registration(
            user_id,
            "testuser",
            "Test User",
            RegistrationOptions::default(),
        )
        .unwrap();

    assert_eq!(challenge.rp.id, "localhost");
    assert_eq!(challenge.rp.name, "Test App");
    assert_eq!(challenge.user.name, "testuser");
    assert_eq!(challenge.user.display_name, "Test User");
    assert_eq!(challenge.timeout, 60000);
    assert!(!challenge.challenge.is_empty());

    assert_eq!(challenge.pub_key_cred_params.len(), 5);
    assert_eq!(challenge.pub_key_cred_params[0].alg, -8); // EdDSA
    assert_eq!(challenge.pub_key_cred_params[1].alg, -7); // ES256
    assert_eq!(challenge.pub_key_cred_params[2].alg, -35); // ES384
    assert_eq!(challenge.pub_key_cred_params[3].alg, -257); // RS256
    assert_eq!(challenge.pub_key_cred_params[4].alg, -258); // RS384

    assert_eq!(state.challenge.len(), 32);
    assert!(!state.user.id.is_empty());
}

#[test]
fn test_start_passkey_registration_with_different_settings() {
    let passki = Passki::new("example.com", &["https://example.com"], "Example App");

    let user_id = b"admin_user_id_16";
    let (challenge, _state) = passki
        .start_passkey_registration(
            user_id,
            "adminuser",
            "Admin User",
            RegistrationOptions {
                timeout: 30000,
                attestation: AttestationConveyancePreference::Direct,
                resident_key: ResidentKeyRequirement::Required,
                user_verification: UserVerificationRequirement::Required,
                ..Default::default()
            },
        )
        .unwrap();

    assert_eq!(challenge.timeout, 30000);
    assert_eq!(challenge.user.name, "adminuser");
    assert_eq!(challenge.user.display_name, "Admin User");
}

#[test]
fn test_start_passkey_registration_generates_unique_challenges() {
    let passki = Passki::new("localhost", &["http://localhost:3000"], "Test App");

    let user_id1 = b"user1_identifier";
    let (challenge1, state1) = passki
        .start_passkey_registration(user_id1, "user1", "User 1", RegistrationOptions::default())
        .unwrap();

    let user_id2 = b"user2_identifier";
    let (challenge2, state2) = passki
        .start_passkey_registration(user_id2, "user2", "User 2", RegistrationOptions::default())
        .unwrap();

    // Every challenge must differ.
    assert_ne!(challenge1.challenge, challenge2.challenge);
    assert_ne!(state1.challenge, state2.challenge);
}

#[test]
fn test_start_passkey_registration_user_id_stored_as_bytes() {
    let passki = Passki::new("localhost", &["http://localhost:3000"], "Test App");

    let user_id = b"testuser_16bytes";
    let (challenge, state) = passki
        .start_passkey_registration(
            user_id,
            "testuser",
            "Test User",
            RegistrationOptions::default(),
        )
        .unwrap();

    assert_eq!(state.user.id, challenge.user.id);
    assert_eq!(state.user.name, "testuser");

    let decoded_user_id = Passki::base64_decode(&state.user.id).unwrap();
    assert_eq!(decoded_user_id, user_id);
}

#[test]
fn test_start_passkey_registration_with_single_existing_credential() {
    let passki = Passki::new("localhost", &["http://localhost:3000"], "Test App");

    let existing_passkey = StoredPasskey {
        credential_id: vec![1u8; 16],
        public_key: vec![2u8; 32],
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

    let user_id = b"user123_16bytes_";
    let (challenge, state) = passki
        .start_passkey_registration(
            user_id,
            "testuser",
            "Test User",
            RegistrationOptions {
                exclude_credentials: Some(std::slice::from_ref(&existing_passkey)),
                ..Default::default()
            },
        )
        .unwrap();

    assert_eq!(challenge.exclude_credentials.len(), 1);
    assert_eq!(challenge.exclude_credentials[0].type_, "public-key");

    let decoded_id = Passki::base64_decode(&challenge.exclude_credentials[0].id).unwrap();
    assert_eq!(decoded_id, existing_passkey.credential_id);

    assert_eq!(state.challenge.len(), 32);
    assert!(!state.user.id.is_empty());
}

#[test]
fn test_start_passkey_registration_with_multiple_existing_credentials() {
    let passki = Passki::new("localhost", &["http://localhost:3000"], "Test App");

    let existing_passkeys = vec![
        StoredPasskey {
            credential_id: vec![1u8; 16],
            public_key: vec![2u8; 32],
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
        },
        StoredPasskey {
            credential_id: vec![3u8; 16],
            public_key: vec![4u8; 32],
            counter: 10,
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
            counter: 15,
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

    let user_id = b"user123_16bytes_";
    let (challenge, state) = passki
        .start_passkey_registration(
            user_id,
            "testuser",
            "Test User",
            RegistrationOptions {
                exclude_credentials: Some(&existing_passkeys),
                ..Default::default()
            },
        )
        .unwrap();

    assert_eq!(challenge.exclude_credentials.len(), 3);

    for (i, excluded) in challenge.exclude_credentials.iter().enumerate() {
        assert_eq!(excluded.type_, "public-key");
        let decoded_id = Passki::base64_decode(&excluded.id).unwrap();
        assert_eq!(decoded_id, existing_passkeys[i].credential_id);
    }

    assert_eq!(state.challenge.len(), 32);
    assert!(!state.user.id.is_empty());
}

#[test]
fn test_start_passkey_registration_none_vs_empty_slice() {
    let passki = Passki::new("localhost", &["http://localhost:3000"], "Test App");

    let user_id = b"user123_16bytes_";

    // No exclusion list at all.
    let (challenge_none, _state_none) = passki
        .start_passkey_registration(
            user_id,
            "testuser",
            "Test User",
            RegistrationOptions::default(),
        )
        .unwrap();

    // An empty one.
    let empty_slice: Vec<StoredPasskey> = vec![];
    let (challenge_empty, _state_empty) = passki
        .start_passkey_registration(
            user_id,
            "testuser",
            "Test User",
            RegistrationOptions {
                exclude_credentials: Some(&empty_slice),
                ..Default::default()
            },
        )
        .unwrap();

    assert_eq!(challenge_none.exclude_credentials.len(), 0);
    assert_eq!(challenge_empty.exclude_credentials.len(), 0);
}

#[test]
fn test_start_passkey_registration_user_id_validation_success() {
    let passki = Passki::new("localhost", &["http://localhost:3000"], "Test App");

    // The minimum accepted length.
    let user_id = b"1234567890123456";
    let result = passki.start_passkey_registration(
        user_id,
        "testuser",
        "Test User",
        RegistrationOptions::default(),
    );

    assert!(result.is_ok(), "16-byte user_id should be valid");
}

#[test]
fn test_start_passkey_registration_user_id_validation_fails_empty() {
    let passki = Passki::new("localhost", &["http://localhost:3000"], "Test App");

    let user_id = b"";
    let result = passki.start_passkey_registration(
        user_id,
        "testuser",
        "Test User",
        RegistrationOptions::default(),
    );

    assert!(result.is_err(), "Empty user_id should fail");
    assert!(
        result
            .unwrap_err()
            .to_string()
            .contains("user_id must be at least 16 bytes")
    );
}

#[test]
fn test_start_passkey_registration_user_id_validation_fails_15_bytes() {
    let passki = Passki::new("localhost", &["http://localhost:3000"], "Test App");

    // One byte short of the minimum.
    let user_id = b"123456789012345";
    let result = passki.start_passkey_registration(
        user_id,
        "testuser",
        "Test User",
        RegistrationOptions::default(),
    );

    assert!(result.is_err(), "15-byte user_id should fail");
    assert!(
        result
            .unwrap_err()
            .to_string()
            .contains("user_id must be at least 16 bytes")
    );
}

#[test]
fn test_finish_passkey_registration_success() {
    let passki = Passki::new("localhost", &["http://localhost:3000"], "Test App");

    let user_id = b"user123_16bytes_";
    let (_challenge, state) = passki
        .start_passkey_registration(
            user_id,
            "testuser",
            "Test User",
            RegistrationOptions::default(),
        )
        .unwrap();

    let attestation_obj = create_test_attestation_object(-7, 0x45);
    let client_data_json = create_test_client_data_json(&state.challenge, "http://localhost:3000");

    let credential = RegistrationCredential {
        raw_id: Passki::base64_encode(&[1u8; 16]),
        response: RegistrationResponse {
            client_data_json: Passki::base64_encode(&client_data_json),
            attestation_object: Passki::base64_encode(&attestation_obj),
            transports: Vec::new(),
        },
        client_extension_results: None,
        authenticator_attachment: None,
    };

    let result = passki.finish_passkey_registration(&credential, &state);
    assert!(result.is_ok());

    let passkey = result.unwrap();
    assert_eq!(passkey.credential_id, vec![1u8; 16]);
    assert_eq!(passkey.algorithm, -7);
    assert_eq!(passkey.counter, 0);
    assert!(!passkey.public_key.is_empty());
}

#[test]
fn test_finish_passkey_registration_stores_initial_counter() {
    let passki = Passki::new("localhost", &["http://localhost:3000"], "Test App");

    let user_id = b"user123_16bytes_";
    let (_challenge, state) = passki
        .start_passkey_registration(
            user_id,
            "testuser",
            "Test User",
            RegistrationOptions::default(),
        )
        .unwrap();

    let attestation_obj = create_test_attestation_object_with_counter(-7, 0x45, 42);
    let client_data_json = create_test_client_data_json(&state.challenge, "http://localhost:3000");

    let credential = RegistrationCredential {
        raw_id: Passki::base64_encode(&[1u8; 16]),
        response: RegistrationResponse {
            client_data_json: Passki::base64_encode(&client_data_json),
            attestation_object: Passki::base64_encode(&attestation_obj),
            transports: Vec::new(),
        },
        client_extension_results: None,
        authenticator_attachment: None,
    };

    let passkey = passki
        .finish_passkey_registration(&credential, &state)
        .unwrap();
    assert_eq!(
        passkey.counter, 42,
        "stored passkey must carry the registration-time signCount"
    );
}

#[test]
fn test_finish_passkey_registration_wrong_challenge() {
    let passki = Passki::new("localhost", &["http://localhost:3000"], "Test App");

    let user_id = b"user123_16bytes_";
    let (_challenge, state) = passki
        .start_passkey_registration(
            user_id,
            "testuser",
            "Test User",
            RegistrationOptions::default(),
        )
        .unwrap();

    let attestation_obj = create_test_attestation_object(-7, 0x45);
    let wrong_challenge = vec![99u8; 32];
    let client_data_json = create_test_client_data_json(&wrong_challenge, "http://localhost:3000");

    let credential = RegistrationCredential {
        raw_id: Passki::base64_encode(&[1u8; 16]),
        response: RegistrationResponse {
            client_data_json: Passki::base64_encode(&client_data_json),
            attestation_object: Passki::base64_encode(&attestation_obj),
            transports: Vec::new(),
        },
        client_extension_results: None,
        authenticator_attachment: None,
    };

    let result = passki.finish_passkey_registration(&credential, &state);
    assert!(result.is_err());
    assert!(
        result
            .unwrap_err()
            .to_string()
            .contains("Challenge mismatch")
    );
}

#[test]
fn test_finish_passkey_registration_wrong_origin() {
    let passki = Passki::new("localhost", &["http://localhost:3000"], "Test App");

    let user_id = b"user123_16bytes_";
    let (_challenge, state) = passki
        .start_passkey_registration(
            user_id,
            "testuser",
            "Test User",
            RegistrationOptions::default(),
        )
        .unwrap();

    let attestation_obj = create_test_attestation_object(-7, 0x45);
    let client_data_json = create_test_client_data_json(&state.challenge, "https://evil.com");

    let credential = RegistrationCredential {
        raw_id: Passki::base64_encode(&[1u8; 16]),
        response: RegistrationResponse {
            client_data_json: Passki::base64_encode(&client_data_json),
            attestation_object: Passki::base64_encode(&attestation_obj),
            transports: Vec::new(),
        },
        client_extension_results: None,
        authenticator_attachment: None,
    };

    let result = passki.finish_passkey_registration(&credential, &state);
    assert!(result.is_err());
    assert!(result.unwrap_err().to_string().contains("Invalid origin"));
}

#[test]
fn test_finish_passkey_registration_uv_required_flag_set() {
    let passki = Passki::new("localhost", &["http://localhost:3000"], "Test App");

    let user_id = b"user123_16bytes_";
    let (_challenge, state) = passki
        .start_passkey_registration(
            user_id,
            "testuser",
            "Test User",
            RegistrationOptions {
                user_verification: UserVerificationRequirement::Required,
                ..Default::default()
            },
        )
        .unwrap();

    // flags: UP=1, UV=1, AT=1 (0x45)
    let attestation_obj = create_test_attestation_object(-7, 0x45);
    let client_data_json = create_test_client_data_json(&state.challenge, "http://localhost:3000");
    let credential = RegistrationCredential {
        raw_id: Passki::base64_encode(&[1u8; 16]),
        response: RegistrationResponse {
            client_data_json: Passki::base64_encode(&client_data_json),
            attestation_object: Passki::base64_encode(&attestation_obj),
            transports: Vec::new(),
        },
        client_extension_results: None,
        authenticator_attachment: None,
    };

    assert!(
        passki
            .finish_passkey_registration(&credential, &state)
            .is_ok()
    );
}

#[test]
fn test_finish_passkey_registration_uv_required_flag_not_set() {
    let passki = Passki::new("localhost", &["http://localhost:3000"], "Test App");

    let user_id = b"user123_16bytes_";
    let (_challenge, state) = passki
        .start_passkey_registration(
            user_id,
            "testuser",
            "Test User",
            RegistrationOptions {
                user_verification: UserVerificationRequirement::Required,
                ..Default::default()
            },
        )
        .unwrap();

    // flags: UP=1, UV=0, AT=1 (0x41)
    let attestation_obj = create_test_attestation_object(-7, 0x41);
    let client_data_json = create_test_client_data_json(&state.challenge, "http://localhost:3000");
    let credential = RegistrationCredential {
        raw_id: Passki::base64_encode(&[1u8; 16]),
        response: RegistrationResponse {
            client_data_json: Passki::base64_encode(&client_data_json),
            attestation_object: Passki::base64_encode(&attestation_obj),
            transports: Vec::new(),
        },
        client_extension_results: None,
        authenticator_attachment: None,
    };

    let result = passki.finish_passkey_registration(&credential, &state);
    assert!(result.is_err());
    assert!(result.unwrap_err().to_string().contains("UV flag not set"));
}

#[test]
fn test_finish_passkey_registration_uv_preferred_flag_not_set() {
    let passki = Passki::new("localhost", &["http://localhost:3000"], "Test App");

    let user_id = b"user123_16bytes_";
    let (_challenge, state) = passki
        .start_passkey_registration(
            user_id,
            "testuser",
            "Test User",
            RegistrationOptions::default(),
        )
        .unwrap();

    // flags: UP=1, UV=0, AT=1 (0x41) - UV not set is fine when not Required
    let attestation_obj = create_test_attestation_object(-7, 0x41);
    let client_data_json = create_test_client_data_json(&state.challenge, "http://localhost:3000");
    let credential = RegistrationCredential {
        raw_id: Passki::base64_encode(&[1u8; 16]),
        response: RegistrationResponse {
            client_data_json: Passki::base64_encode(&client_data_json),
            attestation_object: Passki::base64_encode(&attestation_obj),
            transports: Vec::new(),
        },
        client_extension_results: None,
        authenticator_attachment: None,
    };

    assert!(
        passki
            .finish_passkey_registration(&credential, &state)
            .is_ok()
    );
}

#[test]
fn test_finish_passkey_registration_up_flag_not_set() {
    let passki = Passki::new("localhost", &["http://localhost:3000"], "Test App");

    let user_id = b"user123_16bytes_";
    let (_challenge, state) = passki
        .start_passkey_registration(
            user_id,
            "testuser",
            "Test User",
            RegistrationOptions::default(),
        )
        .unwrap();

    // flags: AT=1 but UP=0 (0x40)
    let attestation_obj = create_test_attestation_object(-7, 0x44);
    let client_data_json = create_test_client_data_json(&state.challenge, "http://localhost:3000");

    let credential = RegistrationCredential {
        raw_id: Passki::base64_encode(&[1u8; 16]),
        response: RegistrationResponse {
            client_data_json: Passki::base64_encode(&client_data_json),
            attestation_object: Passki::base64_encode(&attestation_obj),
            transports: Vec::new(),
        },
        client_extension_results: None,
        authenticator_attachment: None,
    };

    let result = passki.finish_passkey_registration(&credential, &state);
    assert!(result.is_err());
    assert!(result.unwrap_err().to_string().contains("UP flag not set"));
}

#[test]
fn test_finish_passkey_registration_eddsa_algorithm() {
    let passki = Passki::new("localhost", &["http://localhost:3000"], "Test App");

    let user_id = b"user123_16bytes_";
    let (_challenge, state) = passki
        .start_passkey_registration(
            user_id,
            "testuser",
            "Test User",
            RegistrationOptions::default(),
        )
        .unwrap();

    let attestation_obj = create_test_attestation_object(-8, 0x45);
    let client_data_json = create_test_client_data_json(&state.challenge, "http://localhost:3000");

    let credential = RegistrationCredential {
        raw_id: Passki::base64_encode(&[1u8; 16]),
        response: RegistrationResponse {
            client_data_json: Passki::base64_encode(&client_data_json),
            attestation_object: Passki::base64_encode(&attestation_obj),
            transports: Vec::new(),
        },
        client_extension_results: None,
        authenticator_attachment: None,
    };

    let result = passki.finish_passkey_registration(&credential, &state);
    assert!(result.is_ok());

    let passkey = result.unwrap();
    assert_eq!(passkey.algorithm, -8);
}

#[test]
fn test_finish_passkey_registration_credential_id_mismatch() {
    let passki = Passki::new("localhost", &["http://localhost:3000"], "Test App");

    let user_id = b"user123_16bytes_";
    let (_challenge, state) = passki
        .start_passkey_registration(
            user_id,
            "testuser",
            "Test User",
            RegistrationOptions::default(),
        )
        .unwrap();

    // The attestation object carries credId = [1u8; 16]; the client claims something else.
    let attestation_obj = create_test_attestation_object(-7, 0x45);
    let client_data_json = create_test_client_data_json(&state.challenge, "http://localhost:3000");

    let credential = RegistrationCredential {
        raw_id: Passki::base64_encode(&[2u8; 16]),
        response: RegistrationResponse {
            client_data_json: Passki::base64_encode(&client_data_json),
            attestation_object: Passki::base64_encode(&attestation_obj),
            transports: Vec::new(),
        },
        client_extension_results: None,
        authenticator_attachment: None,
    };

    let result = passki.finish_passkey_registration(&credential, &state);
    assert!(result.is_err());
    assert!(
        result
            .unwrap_err()
            .to_string()
            .contains("Credential ID mismatch")
    );
}

#[test]
fn test_finish_passkey_registration_rejects_unsupported_algorithm() {
    let passki = Passki::new("localhost", &["http://localhost:3000"], "Test App");

    let (_challenge, state) = passki
        .start_passkey_registration(
            b"user123_16bytes_",
            "testuser",
            "Test User",
            RegistrationOptions::default(),
        )
        .unwrap();

    // -36 is ES512, which is not among the offered pubKeyCredParams.
    let attestation_obj = create_test_attestation_object(-36, 0x45);
    let client_data_json = create_test_client_data_json(&state.challenge, "http://localhost:3000");

    let credential = RegistrationCredential {
        raw_id: Passki::base64_encode(&[1u8; 16]),
        response: RegistrationResponse {
            client_data_json: Passki::base64_encode(&client_data_json),
            attestation_object: Passki::base64_encode(&attestation_obj),
            transports: Vec::new(),
        },
        client_extension_results: None,
        authenticator_attachment: None,
    };

    let err = passki
        .finish_passkey_registration(&credential, &state)
        .unwrap_err();
    assert!(matches!(err, PasskiError::UnsupportedAlgorithm(-36)));
}

#[test]
fn test_validate_cose_key_accepts_well_formed_keys() {
    assert!(Passki::validate_cose_key(&create_eddsa_cose_key(&[4u8; 32]), -8).is_ok());
    assert!(Passki::validate_cose_key(&create_es256_cose_key(&[2u8; 32], &[3u8; 32]), -7).is_ok());
    assert!(Passki::validate_cose_key(&create_es384_cose_key(&[2u8; 48], &[3u8; 48]), -35).is_ok());
    assert!(
        Passki::validate_cose_key(&create_rs256_cose_key(&[0xffu8; 256], &[1, 0, 1]), -257).is_ok()
    );
}

#[test]
fn test_validate_cose_key_rejects_key_of_another_algorithm() {
    // An EC key declared as EdDSA, and an EdDSA key declared as ES256.
    let ec_key = create_es256_cose_key(&[2u8; 32], &[3u8; 32]);
    let err = Passki::validate_cose_key(&ec_key, -8).unwrap_err();
    assert!(matches!(err, PasskiError::InvalidCoseKey(_)));

    let eddsa_key = create_eddsa_cose_key(&[4u8; 32]);
    let err = Passki::validate_cose_key(&eddsa_key, -7).unwrap_err();
    assert!(matches!(err, PasskiError::InvalidCoseKey(_)));

    // A P-256 key declared as ES384 has the wrong curve.
    let err = Passki::validate_cose_key(&ec_key, -35).unwrap_err();
    assert!(matches!(err, PasskiError::InvalidCoseKey(_)));
}

#[test]
fn test_validate_cose_key_rejects_wrong_coordinate_length() {
    let short = create_es256_cose_key(&[2u8; 31], &[3u8; 32]);
    let err = Passki::validate_cose_key(&short, -7).unwrap_err();
    assert!(matches!(err, PasskiError::InvalidCoseKey(_)));

    let short = create_es384_cose_key(&[2u8; 48], &[3u8; 32]);
    let err = Passki::validate_cose_key(&short, -35).unwrap_err();
    assert!(matches!(err, PasskiError::InvalidCoseKey(_)));
}

#[test]
fn test_validate_cose_key_rejects_rsa_modulus_out_of_range() {
    // 2047 bits: 256 bytes with the top bit clear. Leading zero bytes do not count either.
    let mut n = vec![0xffu8; 256];
    n[0] = 0x7f;
    let err = Passki::validate_cose_key(&create_rs256_cose_key(&n, &[1, 0, 1]), -257).unwrap_err();
    assert!(matches!(err, PasskiError::InvalidCoseKey(_)));

    let mut padded = vec![0u8; 200];
    padded.extend_from_slice(&[0xffu8; 128]);
    let err =
        Passki::validate_cose_key(&create_rs256_cose_key(&padded, &[1, 0, 1]), -257).unwrap_err();
    assert!(matches!(err, PasskiError::InvalidCoseKey(_)));

    let err = Passki::validate_cose_key(&create_rs256_cose_key(&[0xffu8; 1025], &[1, 0, 1]), -257)
        .unwrap_err();
    assert!(matches!(err, PasskiError::InvalidCoseKey(_)));
}

/// Authenticator data for a registration whose credential ID is `cred_id_len` bytes long.
fn auth_data_with_credential_id_len(cred_id_len: u16) -> Vec<u8> {
    let mut auth_data = rp_id_hash("localhost");
    auth_data.push(0x41); // UP | AT
    auth_data.extend_from_slice(&0u32.to_be_bytes());
    auth_data.extend_from_slice(&[0u8; 16]);
    auth_data.extend_from_slice(&cred_id_len.to_be_bytes());
    auth_data.extend(std::iter::repeat_n(1u8, cred_id_len.into()));
    auth_data.extend_from_slice(&create_eddsa_cose_key(&[4u8; 32]));
    auth_data
}

#[test]
fn test_parse_auth_data_credential_id_length_limit() {
    let passki = Passki::new("localhost", &["http://localhost:3000"], "Test App");

    let parsed = passki
        .parse_auth_data(&auth_data_with_credential_id_len(1023))
        .unwrap();
    assert_eq!(parsed.credential_id.len(), 1023);

    let err = passki
        .parse_auth_data(&auth_data_with_credential_id_len(1024))
        .unwrap_err();
    assert!(matches!(err, PasskiError::InvalidAuthenticatorData));
}
