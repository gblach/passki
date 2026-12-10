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

use super::apple::{auth_data, credential_cert, nonce_extension};
use super::trust_path::{TestCert, passki, passki_trusting};
use crate::*;
use ciborium::Value;
use p256::ecdsa::SigningKey;
use p256::ecdsa::signature::Signer;
use p256::elliptic_curve::Generate;
use sha2::{Digest, Sha256};

/// One credential, with everything needed to build statements about it in several formats.
struct Setup {
    credential_key: SigningKey,
    auth_data: Vec<u8>,
    client_data_hash: Vec<u8>,
    root: TestCert,
}

fn setup() -> Setup {
    let credential_key = SigningKey::generate();
    Setup {
        auth_data: auth_data(&credential_key),
        credential_key,
        client_data_hash: Sha256::digest(b"compound client data").to_vec(),
        root: TestCert::root("Passki Compound Root"),
    }
}

fn text(s: &str) -> Value {
    Value::Text(s.to_string())
}

fn apple_stmt(setup: &Setup) -> Value {
    let mut nonce_to_hash = setup.auth_data.clone();
    nonce_to_hash.extend_from_slice(&setup.client_data_hash);
    let nonce = Sha256::digest(&nonce_to_hash);
    let cert = credential_cert(
        &setup.root,
        &setup.credential_key,
        vec![nonce_extension(&nonce)],
    );

    Value::Map(vec![(text("x5c"), Value::Array(vec![Value::Bytes(cert)]))])
}

fn packed_self_stmt(setup: &Setup) -> Value {
    let mut signed = setup.auth_data.clone();
    signed.extend_from_slice(&setup.client_data_hash);
    let signature: p256::ecdsa::DerSignature = setup.credential_key.sign(&signed);

    Value::Map(vec![
        (text("alg"), Value::Integer((-7).into())),
        (text("sig"), Value::Bytes(signature.as_bytes().to_vec())),
    ])
}

fn entry(fmt: &str, att_stmt: Value) -> Value {
    Value::Map(vec![(text("fmt"), text(fmt)), (text("attStmt"), att_stmt)])
}

fn compound_object(setup: &Setup, entries: Vec<Value>) -> Vec<u8> {
    let att_obj = vec![
        (text("fmt"), text("compound")),
        (text("authData"), Value::Bytes(setup.auth_data.clone())),
        (text("attStmt"), Value::Array(entries)),
    ];
    let mut bytes = Vec::new();
    ciborium::into_writer(&Value::Map(att_obj), &mut bytes).unwrap();
    bytes
}

fn assert_invalid_attestation<T>(result: crate::Result<T>, message: &str) {
    match result {
        Err(PasskiError::InvalidAttestation(m)) => assert!(m.contains(message), "{m}"),
        Err(e) => panic!("expected InvalidAttestation({message}), got {e:?}"),
        Ok(_) => panic!("expected InvalidAttestation({message}), got Ok"),
    }
}

#[test]
fn test_compound_reports_the_strongest_statement() {
    let setup = setup();
    let bytes = compound_object(
        &setup,
        vec![
            entry("packed", packed_self_stmt(&setup)),
            entry("apple", apple_stmt(&setup)),
        ],
    );

    let parsed = passki_trusting(&[&setup.root], AttestationTrustPolicy::Required)
        .verify_attestation(&bytes, &setup.client_data_hash)
        .unwrap();

    assert_eq!(parsed.attestation_type, AttestationType::AnonCa);
}

#[test]
fn test_compound_without_chain_is_self_attested() {
    let setup = setup();
    let bytes = compound_object(
        &setup,
        vec![
            entry("none", Value::Map(Vec::new())),
            entry("packed", packed_self_stmt(&setup)),
        ],
    );

    let parsed = passki()
        .verify_attestation(&bytes, &setup.client_data_hash)
        .unwrap();

    assert_eq!(parsed.attestation_type, AttestationType::SelfAttested);
}

#[test]
fn test_compound_without_chain_fails_required_policy() {
    let setup = setup();
    let bytes = compound_object(
        &setup,
        vec![
            entry("none", Value::Map(Vec::new())),
            entry("packed", packed_self_stmt(&setup)),
        ],
    );

    let result = passki_trusting(&[&setup.root], AttestationTrustPolicy::Required)
        .verify_attestation(&bytes, &setup.client_data_hash);

    assert!(matches!(result, Err(PasskiError::MissingAttestationChain)));
}

#[test]
fn test_compound_with_untrusted_chain_is_rejected() {
    let setup = setup();
    let bytes = compound_object(
        &setup,
        vec![
            entry("packed", packed_self_stmt(&setup)),
            entry("apple", apple_stmt(&setup)),
        ],
    );
    let other = TestCert::root("Passki Other Root");

    let result = passki_trusting(&[&other], AttestationTrustPolicy::VerifyWhenPresent)
        .verify_attestation(&bytes, &setup.client_data_hash);

    assert!(matches!(result, Err(PasskiError::UntrustedAttestation)));
}

#[test]
fn test_compound_with_one_bad_statement_is_rejected() {
    let setup = setup();
    let wrong = Setup {
        client_data_hash: Sha256::digest(b"other client data").to_vec(),
        ..self::setup()
    };
    let bytes = compound_object(
        &setup,
        vec![
            entry("apple", apple_stmt(&setup)),
            entry("packed", packed_self_stmt(&wrong)),
        ],
    );

    let result = passki().verify_attestation(&bytes, &setup.client_data_hash);

    assert!(result.is_err());
}

#[test]
fn test_compound_with_one_statement_is_rejected() {
    let setup = setup();
    let bytes = compound_object(&setup, vec![entry("packed", packed_self_stmt(&setup))]);

    let result = passki().verify_attestation(&bytes, &setup.client_data_hash);

    assert_invalid_attestation(result, "fewer than two");
}

#[test]
fn test_compound_with_too_many_statements_is_rejected() {
    let setup = setup();
    let entries = (0..9)
        .map(|_| entry("none", Value::Map(Vec::new())))
        .collect();
    let bytes = compound_object(&setup, entries);

    let result = passki().verify_attestation(&bytes, &setup.client_data_hash);

    assert_invalid_attestation(result, "more than 8");
}

#[test]
fn test_compound_nested_in_compound_is_rejected() {
    let setup = setup();
    let inner = Value::Array(vec![
        entry("none", Value::Map(Vec::new())),
        entry("none", Value::Map(Vec::new())),
    ]);
    let bytes = compound_object(
        &setup,
        vec![
            entry("compound", inner),
            entry("packed", packed_self_stmt(&setup)),
        ],
    );

    let result = passki().verify_attestation(&bytes, &setup.client_data_hash);

    assert_invalid_attestation(result, "nested");
}

#[test]
fn test_compound_with_unknown_format_is_rejected() {
    let setup = setup();
    let bytes = compound_object(
        &setup,
        vec![
            entry("packed", packed_self_stmt(&setup)),
            entry("android-safetynet", Value::Map(Vec::new())),
        ],
    );

    let result = passki().verify_attestation(&bytes, &setup.client_data_hash);

    assert!(matches!(
        result,
        Err(PasskiError::UnsupportedAttestationFormat(f)) if f == "android-safetynet"
    ));
}

#[test]
fn test_compound_attstmt_must_be_an_array() {
    let setup = setup();
    let att_obj = vec![
        (text("fmt"), text("compound")),
        (text("authData"), Value::Bytes(setup.auth_data.clone())),
        (text("attStmt"), Value::Map(Vec::new())),
    ];
    let mut bytes = Vec::new();
    ciborium::into_writer(&Value::Map(att_obj), &mut bytes).unwrap();

    let result = passki().verify_attestation(&bytes, &setup.client_data_hash);

    assert_invalid_attestation(result, "not an array");
}

fn start_registration(attestation_formats: Vec<AttestationStatementFormat>) -> serde_json::Value {
    let (challenge, _) = passki()
        .start_passkey_registration(
            b"user123_16bytes_",
            "testuser",
            "Test User",
            RegistrationOptions {
                attestation_formats,
                ..Default::default()
            },
        )
        .unwrap();

    serde_json::to_value(&challenge).unwrap()
}

#[test]
fn test_registration_challenge_carries_attestation_formats() {
    let json = start_registration(vec![
        AttestationStatementFormat::Compound,
        AttestationStatementFormat::FidoU2f,
        AttestationStatementFormat::AndroidKey,
    ]);

    assert_eq!(
        json["attestationFormats"],
        serde_json::json!(["compound", "fido-u2f", "android-key"])
    );
}

#[test]
fn test_registration_challenge_omits_empty_attestation_formats() {
    let json = start_registration(Vec::new());

    assert!(json.get("attestationFormats").is_none());
}
