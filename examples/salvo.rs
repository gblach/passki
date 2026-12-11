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

//! # Passkeys Demo Server
//!
//! Passkey registration and login with Passki on the Salvo web framework, plus optional
//! PRF key derivation.
//!
//! ## Registration
//! 1. Client posts a username to `/register/start`
//! 2. Server returns a challenge and the options for the browser
//! 3. Browser calls `navigator.credentials.create()` and prompts the user
//! 4. Client posts the new credential to `/register/finish`
//! 5. Server verifies it and stores the passkey
//!
//! ## Authentication
//! **With a username**: the challenge names that user's credentials, so the browser offers only
//! those.
//!
//! **Without one**: the challenge names none, the browser offers every passkey it holds for this
//! site, and the server works out who is logging in from the user handle the authenticator returns.
//!
//! ## PRF key derivation (optional)
//! When the client sends a `prf_salt` with its authentication request, the server passes
//! it to the authenticator as `extensions.prf.eval.first`. The authenticator derives 32 bytes from
//! it, returned hex-encoded in `prf_output`. The same passkey and salt always yield the same bytes,
//! which makes them usable as an encryption key.
//!
//! ## Sessions
//! A successful sign-in, or a registration that creates a new account, sets a session cookie.
//! `GET /session` is a protected route that answers only with that cookie, and `POST /logout`
//! ends the session. Adding a passkey to an existing account needs a session for that account,
//! otherwise anyone could add their own passkey to someone else's account.
//!
//! ## Signal API
//! Responses carry a `signals` object for the page to hand to the browser's
//! `PublicKeyCredential.signal*` methods. Registration and sign-in send the account's passkey list
//! and name; a credential this server does not hold sends the unknown-credential signal instead.
//!
//! ## Running
//! ```sh
//! cargo run --example salvo
//! ```
//! Then open http://localhost:3000 in your browser.

use passki::{
    AllAcceptedCredentialsSignal, AttestationConveyancePreference, AuthenticationChallenge,
    AuthenticationCredential, AuthenticationExtensions, AuthenticationOptions, AuthenticationState,
    ClientData, CurrentUserDetailsSignal, Passki, PasskiError, PrfAuthenticationInput, PrfEval,
    PrfRegistrationInput, RegistrationChallenge, RegistrationCredential, RegistrationExtensions,
    RegistrationOptions, RegistrationState, StoredPasskey, UnknownCredentialSignal,
    UserVerificationRequirement,
};
use salvo::affix_state;
use salvo::extract::JsonBody;
use salvo::http::HeaderMap;
use salvo::http::header::{COOKIE, SET_COOKIE};
use salvo::logging::Logger;
use salvo::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use uuid::Uuid;

/// Plain text error, since Salvo's `StatusError` renders an HTML page that the demo page would
/// show verbatim.
struct AppError(String);

#[async_trait]
impl Writer for AppError {
    async fn write(self, _req: &mut Request, _depot: &mut Depot, res: &mut Response) {
        res.status_code(StatusCode::BAD_REQUEST);
        res.render(self.0);
    }
}

type AppResult<T> = Result<Json<T>, AppError>;

fn err(msg: impl std::fmt::Display) -> AppError {
    AppError(msg.to_string())
}

/// Library errors can reveal server details, such as the origins it expects, so the client gets a
/// generic message and the detail goes to the log.
fn request_failed(detail: impl std::fmt::Display) -> AppError {
    tracing::warn!("Passkey request failed: {detail}");
    err("Passkey request failed")
}

// Storage

/// Beyond this many ceremonies in progress, new ones are refused, so a flood of start calls cannot
/// grow memory without bound.
const MAX_PENDING: usize = 1000;

/// Ceremonies waiting for their finish call, keyed by challenge. Each one expires with its
/// timeout, so one the user abandoned does not stay forever.
struct Pending<T>(HashMap<String, (Instant, T)>);

impl<T> Default for Pending<T> {
    fn default() -> Self {
        Pending(HashMap::new())
    }
}

impl<T> Pending<T> {
    fn insert(&mut self, challenge: String, timeout_ms: u64, state: T) -> Result<(), String> {
        let now = Instant::now();
        self.0.retain(|_, (expires, _)| *expires > now);
        if self.0.len() >= MAX_PENDING {
            return Err("Too many ceremonies in progress, try again later".into());
        }
        let expires = now + Duration::from_millis(timeout_ms);
        self.0.insert(challenge, (expires, state));
        Ok(())
    }

    fn remove(&mut self, challenge: &str) -> Option<T> {
        let (expires, state) = self.0.remove(challenge)?;
        (expires > Instant::now()).then_some(state)
    }
}

/// In-memory storage for users and ceremonies in progress.
///
/// A real server would use a database for the users and a shared expiring cache, such as Redis,
/// for the pending states.
#[derive(Clone, Default)]
struct Store {
    /// Keyed by username.
    users: Arc<Mutex<HashMap<String, User>>>,

    /// Registrations waiting for their finish call, keyed by challenge.
    pending_registrations: Arc<Mutex<Pending<RegistrationState>>>,

    /// Authentications waiting for their finish call, keyed by challenge.
    pending_authentications: Arc<Mutex<Pending<AuthenticationState>>>,

    /// Signed-in usernames, keyed by the token in the session cookie.
    sessions: Arc<Mutex<HashMap<String, String>>>,

    /// Key for the stand-in passkeys offered for unknown usernames.
    decoy_secret: DecoySecret,
}

/// Random per run, like the in-memory users; a real server keeps it with its other secrets, or
/// the stand-in passkeys change on restart and give themselves away.
#[derive(Clone)]
struct DecoySecret([u8; 32]);

impl Default for DecoySecret {
    fn default() -> Self {
        let mut secret = [0; 32];
        getrandom::fill(&mut secret).expect("Failed to generate decoy secret");
        Self(secret)
    }
}

/// A registered user and their passkeys.
#[derive(Clone)]
#[allow(unused)]
struct User {
    /// Unique user identifier.
    id: Uuid,
    /// Username or account identifier.
    username: String,
    /// Human-readable display name.
    display_name: String,
    /// One user can register several: a phone, a laptop, a security key.
    passkeys: Vec<StoredPasskey>,
    /// Whether any of their passkeys reported PRF support.
    prf_supported: bool,
}

// Request/Response types

#[derive(Deserialize)]
struct RegisterStartRequest {
    username: String,
    /// Ask for an attestation statement, so the AAGUID names an authenticator model instead of
    /// staying all zeros. The model is only claimed: this demo installs no roots with
    /// `Passki::with_attestation_trust`, so any client can name any model.
    #[serde(default)]
    attestation: bool,
}

/// Both fields are optional.
#[derive(Deserialize, Default)]
struct AuthStartRequest {
    /// When given, the server names the allowed credentials; when omitted, the browser offers every
    /// passkey it holds for this site.
    #[serde(default)]
    username: Option<String>,
    /// Base64url-encoded PRF input (e.g. "notes-encryption-v1"). When present, the server asks
    /// the authenticator to derive a key from it.
    #[serde(default)]
    prf_salt: Option<String>,
}

#[derive(Serialize, Default)]
struct ApiResponse {
    success: bool,
    message: String,
    /// Who the server decided was logging in, when no username was given
    #[serde(skip_serializing_if = "Option::is_none")]
    username: Option<String>,
    /// Registration only: whether a resident key was created
    #[serde(skip_serializing_if = "Option::is_none")]
    resident_key: Option<bool>,
    /// Registration only: whether the credential is eligible for backup (BE flag)
    #[serde(skip_serializing_if = "Option::is_none")]
    backup_eligible: Option<bool>,
    /// Registration only: whether the credential is currently backed up (BS flag)
    #[serde(skip_serializing_if = "Option::is_none")]
    backed_up: Option<bool>,
    /// Registration only: the authenticator model the client claims, absent when it stayed
    /// anonymous
    #[serde(skip_serializing_if = "Option::is_none")]
    aaguid: Option<String>,
    /// Registration only: whether this passkey supports PRF
    #[serde(skip_serializing_if = "Option::is_none")]
    prf_supported: Option<bool>,
    /// Authentication only: hex-encoded 32-byte derived key, when prf_salt was provided
    #[serde(skip_serializing_if = "Option::is_none")]
    prf_output: Option<String>,

    /// What the page should pass to the browser's `PublicKeyCredential.signal*` methods
    #[serde(skip_serializing_if = "Option::is_none")]
    signals: Option<Signals>,
}

/// Payloads the page hands to the browser's `PublicKeyCredential.signal*` methods, so the passkeys
/// the browser offers match what this server holds.
#[derive(Serialize, Default)]
struct Signals {
    /// A credential this server does not hold; the browser hides that passkey
    #[serde(skip_serializing_if = "Option::is_none")]
    unknown_credential: Option<UnknownCredentialSignal>,

    /// Every passkey the user still has; the browser hides whatever the list omits
    #[serde(skip_serializing_if = "Option::is_none")]
    all_accepted_credentials: Option<AllAcceptedCredentialsSignal>,

    /// The name the passkey picker should show for this account
    #[serde(skip_serializing_if = "Option::is_none")]
    current_user_details: Option<CurrentUserDetailsSignal>,
}

// Sessions

const SESSION_COOKIE: &str = "session";

fn session_token(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(COOKIE)?
        .to_str()
        .ok()?
        .split(';')
        .find_map(|pair| pair.trim().strip_prefix(SESSION_COOKIE)?.strip_prefix('='))
}

fn session_user(store: &Store, token: Option<&str>) -> Option<String> {
    store.sessions.lock().unwrap().get(token?).cloned()
}

/// Signs the user in and returns the `Set-Cookie` value that carries the new session.
fn start_session(store: &Store, username: &str) -> String {
    let token = Uuid::new_v4().simple().to_string();
    store
        .sessions
        .lock()
        .unwrap()
        .insert(token.clone(), username.to_owned());
    // HttpOnly hides the token from page scripts and SameSite=Strict stops other sites from
    // sending it. A real site must also add Secure; it is left out here because the demo runs on
    // plain http://localhost.
    format!("{SESSION_COOKIE}={token}; HttpOnly; SameSite=Strict; Path=/")
}

/// Anyone may create a new account, but only its signed-in owner may add a passkey to one.
fn check_may_register(
    users: &HashMap<String, User>,
    signed_in: Option<&str>,
    username: &str,
) -> Result<(), AppError> {
    if users.contains_key(username) && signed_in != Some(username) {
        return Err(err(format!("Sign in as {username} to add a passkey")));
    }
    Ok(())
}

// Handlers

#[handler]
fn index() -> Text<&'static str> {
    Text::Html(include_str!("index.html"))
}

/// POST /register/start - Begin passkey registration
///
/// Returns the random challenge the authenticator will have to sign, plus the options the browser
/// needs to create a credential.
#[handler]
async fn register_start(
    req: JsonBody<RegisterStartRequest>,
    request: &mut Request,
    depot: &mut Depot,
) -> AppResult<RegistrationChallenge> {
    let req = req.into_inner();
    let passki = depot.get_typed::<Arc<Passki>>().unwrap();
    let store = depot.get_typed::<Store>().unwrap();
    let signed_in = session_user(store, session_token(request.headers()));

    // Passkeys the user already has, which the authenticator must refuse to register a second time.
    let existing = {
        let users = store.users.lock().unwrap();
        check_may_register(&users, signed_in.as_deref(), &req.username)?;
        users.get(&req.username).map(|u| (u.id, u.passkeys.clone()))
    };

    // Random and opaque rather than the username, so it cannot be used to track the user across
    // sites. A returning user keeps their first ID, because sign-in finds the user by it.
    let user_id = existing
        .as_ref()
        .map_or_else(Uuid::new_v4, |(id, _)| *id)
        .as_bytes()
        .to_vec();

    // An eval-less PRF input just asks whether PRF is supported. Requesting a derivation here
    // instead would report a false negative on authenticators that only support
    // PRF at authentication time (e.g. YubiKey 5 series).
    let mut extensions = RegistrationExtensions::default();
    extensions.cred_props = Some(true);
    extensions.prf = Some(PrfRegistrationInput::default());

    let mut options = RegistrationOptions::default();
    // Passkeys are the only sign-in factor here, so a bare touch of a security key must not be
    // enough. An app with a second factor can keep Preferred and check `user_verified` after
    // sign-in instead, asking for the second factor when it is false.
    options.user_verification = UserVerificationRequirement::Required;
    options.attestation = if req.attestation {
        AttestationConveyancePreference::Direct
    } else {
        AttestationConveyancePreference::None
    };
    options.exclude_credentials = existing.as_ref().map(|(_, passkeys)| passkeys.as_slice());
    options.extensions = Some(extensions);

    let (challenge, state) = passki
        .start_passkey_registration(
            &user_id,
            &req.username, // username, shown by the authenticator
            &req.username, // display name
            options,
        )
        .map_err(request_failed)?;

    // Keyed by the challenge, which is what the finish call brings back.
    store
        .pending_registrations
        .lock()
        .unwrap()
        .insert(challenge.challenge.clone(), challenge.timeout, state)
        .map_err(err)?;

    Ok(Json(challenge))
}

/// POST /register/finish - Complete passkey registration
///
/// Verifies the new credential, stores it, and reports whether the passkey supports
/// the PRF extension. A new account is signed in straight away.
#[handler]
async fn register_finish(
    credential: JsonBody<RegistrationCredential>,
    request: &mut Request,
    depot: &mut Depot,
    res: &mut Response,
) -> AppResult<ApiResponse> {
    let credential = credential.into_inner();
    let passki = depot.get_typed::<Arc<Passki>>().unwrap();
    let store = depot.get_typed::<Store>().unwrap();
    let signed_in = session_user(store, session_token(request.headers()));

    // The challenge says which pending ceremony this belongs to.
    let client_data =
        ClientData::from_base64(&credential.response.client_data_json).map_err(request_failed)?;

    let state = store
        .pending_registrations
        .lock()
        .unwrap()
        .remove(&client_data.challenge)
        .ok_or_else(|| err("No pending registration"))?;

    let prf_supported = credential
        .client_extension_results
        .as_ref()
        .and_then(|ext| ext.prf.as_ref())
        .and_then(|prf| prf.enabled)
        .unwrap_or(false);

    let passkey = passki
        .finish_passkey_registration(&credential, &state)
        .map_err(request_failed)?;
    let resident_key = passkey.rk;
    let backup_eligible = passkey.be;
    let backed_up = passkey.bs;
    // All-zero unless attestation was both requested and supplied.
    let aaguid =
        (passkey.aaguid != [0u8; 16]).then(|| Uuid::from_bytes(passkey.aaguid).to_string());

    let user_id_bytes = Passki::base64_decode(&state.user.id).map_err(request_failed)?;
    let user_id = Uuid::from_slice(&user_id_bytes).map_err(request_failed)?;

    let mut users = store.users.lock().unwrap();
    // Checked again, because someone else may have created the account since the start call.
    check_may_register(&users, signed_in.as_deref(), &state.user.name)?;
    if !users.contains_key(&state.user.name) {
        let cookie = start_session(store, &state.user.name);
        res.add_header(SET_COOKIE, cookie, true)
            .map_err(request_failed)?;
    }

    let user = users
        .entry(state.user.name.clone())
        .and_modify(|user| {
            user.passkeys.push(passkey.clone());
            user.prf_supported |= prf_supported;
        })
        .or_insert(User {
            id: user_id,
            username: state.user.name,
            display_name: state.user.display_name,
            passkeys: vec![passkey],
            prf_supported,
        });

    // The user's passkey list just changed, so tell the client what to keep and what to show.
    let signals = Signals {
        all_accepted_credentials: Some(
            passki.signal_all_accepted_credentials(user.id.as_bytes(), &user.passkeys),
        ),
        current_user_details: Some(passki.signal_current_user_details(
            user.id.as_bytes(),
            &user.username,
            &user.display_name,
        )),
        ..Default::default()
    };

    Ok(Json(ApiResponse {
        success: true,
        message: "Registration successful".into(),
        username: None,
        resident_key,
        backup_eligible: Some(backup_eligible),
        backed_up: Some(backed_up),
        aaguid,
        prf_supported: Some(prf_supported),
        prf_output: None,
        signals: Some(signals),
    }))
}

/// POST /auth/start - Begin passkey authentication
///
/// With a username the challenge names that user's credentials, so the browser offers only those;
/// without one it names none and the browser offers every passkey it holds for this site.
///
/// A `prf_salt` is passed on to the authenticator, which derives a key from it.
#[handler]
async fn auth_start(
    req: JsonBody<AuthStartRequest>,
    depot: &mut Depot,
) -> AppResult<AuthenticationChallenge> {
    let req = req.into_inner();
    let passki = depot.get_typed::<Arc<Passki>>().unwrap();
    let store = depot.get_typed::<Store>().unwrap();

    let passkeys = if let Some(ref username) = req.username {
        let users = store.users.lock().unwrap();
        // An unknown name gets a stand-in passkey rather than an error, so the reply does not
        // tell which usernames exist.
        match users.get(username) {
            Some(user) => user.passkeys.clone(),
            None => vec![Passki::decoy_passkey(&store.decoy_secret.0, username)],
        }
    } else {
        // No username: an empty list lets the browser offer any passkey.
        vec![]
    };

    let extensions = req.prf_salt.map(|salt| {
        let mut extensions = AuthenticationExtensions::default();
        let mut prf = PrfAuthenticationInput::default();
        prf.eval = Some(PrfEval {
            first: salt,
            second: None,
        });
        extensions.prf = Some(prf);
        extensions
    });

    let mut options = AuthenticationOptions::default();
    // Required for the same reason as at registration.
    options.user_verification = UserVerificationRequirement::Required;
    options.extensions = extensions;

    let (challenge, state) = passki
        .start_passkey_authentication(&passkeys, options)
        .map_err(request_failed)?;

    // Keyed by the challenge, which is what the finish call brings back.
    store
        .pending_authentications
        .lock()
        .unwrap()
        .insert(challenge.challenge.clone(), challenge.timeout, state)
        .map_err(err)?;

    Ok(Json(challenge))
}

/// POST /auth/finish - Complete passkey authentication
///
/// Verifies the signature, signs the user in and, when a PRF salt was sent, returns the derived
/// key hex-encoded in `prf_output`.
#[handler]
async fn auth_finish(
    credential: JsonBody<AuthenticationCredential>,
    depot: &mut Depot,
    res: &mut Response,
) -> AppResult<ApiResponse> {
    let credential = credential.into_inner();
    let passki = depot.get_typed::<Arc<Passki>>().unwrap();
    let store = depot.get_typed::<Store>().unwrap();

    // The challenge says which pending ceremony this belongs to.
    let client_data =
        ClientData::from_base64(&credential.response.client_data_json).map_err(request_failed)?;

    let state = store
        .pending_authentications
        .lock()
        .unwrap()
        .remove(&client_data.challenge)
        .ok_or_else(|| err("No pending authentication"))?;

    let credential_id = Passki::base64_decode(&credential.raw_id).map_err(request_failed)?;

    // The user handle gives a direct lookup; without it, scan every user for a matching credential
    // ID.
    let mut users = store.users.lock().unwrap();
    let found = match credential.response.user_handle.as_deref() {
        Some(handle) => {
            let user_id = Uuid::from_slice(&Passki::base64_decode(handle).map_err(request_failed)?)
                .map_err(request_failed)?;
            users
                .iter_mut()
                .find(|(_, user)| user.id == user_id)
                .and_then(|(name, user)| {
                    user.passkeys
                        .iter_mut()
                        .find(|pk| pk.credential_id == credential_id)
                        .map(|pk| (name.clone(), pk))
                })
        }
        None => users.iter_mut().find_map(|(name, user)| {
            user.passkeys
                .iter_mut()
                .find(|pk| pk.credential_id == credential_id)
                .map(|pk| (name.clone(), pk))
        }),
    };

    // The browser offered a passkey this server does not hold. The signal tells it to hide that
    // passkey rather than offer it again; it names no user, so a signed-out caller may see it.
    let Some((username, passkey)) = found else {
        return Ok(Json(ApiResponse {
            success: false,
            message: "Unknown credential".into(),
            signals: Some(Signals {
                unknown_credential: Some(passki.signal_unknown_credential(&credential_id)),
                ..Default::default()
            }),
            ..Default::default()
        }));
    };

    let result = match passki.finish_passkey_authentication(&credential, &state, passkey) {
        Ok(result) => result,
        // The signature was valid, but the counter did not grow: another copy of this passkey may
        // exist. The sign-in is refused, and the user can still sign in with another passkey.
        Err(PasskiError::CounterRegression) => {
            tracing::warn!("Counter regression on a passkey of {username}, it may be cloned");
            return Err(err(
                "This passkey may have been copied, sign in with another one",
            ));
        }
        Err(e) => return Err(request_failed(e)),
    };

    // Must be stored: if the next login reports a counter that did not grow, the credential
    // has been cloned.
    passkey.counter = result.counter;
    // Synced state can change after registration, e.g. when the user turns on a sync service.
    passkey.bs = result.bs;

    // The passkey borrow is done, so the whole user is reachable again.
    let user = &users[&username];
    let signals = Signals {
        all_accepted_credentials: Some(
            passki.signal_all_accepted_credentials(user.id.as_bytes(), &user.passkeys),
        ),
        current_user_details: Some(passki.signal_current_user_details(
            user.id.as_bytes(),
            &user.username,
            &user.display_name,
        )),
        ..Default::default()
    };

    let prf_output = result
        .prf_first
        .map(|bytes| bytes.iter().map(|b| format!("{b:02x}")).collect());

    let cookie = start_session(store, &username);
    res.add_header(SET_COOKIE, cookie, true)
        .map_err(request_failed)?;

    Ok(Json(ApiResponse {
        success: true,
        message: format!("Welcome back, {}!", username),
        username: Some(username),
        prf_supported: None,
        resident_key: None,
        backup_eligible: None,
        backed_up: None,
        aaguid: None,
        prf_output,
        signals: Some(signals),
    }))
}

/// GET /session - The protected route: answers only to a signed-in user
#[handler]
async fn session(request: &mut Request, depot: &mut Depot, res: &mut Response) {
    let store = depot.get_typed::<Store>().unwrap();
    match session_user(store, session_token(request.headers())) {
        Some(username) => res.render(Json(ApiResponse {
            success: true,
            message: format!("Signed in as {username}"),
            username: Some(username),
            ..Default::default()
        })),
        None => {
            res.status_code(StatusCode::UNAUTHORIZED);
            res.render("Not signed in");
        }
    }
}

/// POST /logout - End the session
#[handler]
async fn logout(
    request: &mut Request,
    depot: &mut Depot,
    res: &mut Response,
) -> AppResult<ApiResponse> {
    let store = depot.get_typed::<Store>().unwrap();
    if let Some(token) = session_token(request.headers()) {
        store.sessions.lock().unwrap().remove(token);
    }
    res.add_header(
        SET_COOKIE,
        format!("{SESSION_COOKIE}=; Max-Age=0; Path=/"),
        true,
    )
    .map_err(request_failed)?;
    Ok(Json(ApiResponse {
        success: true,
        message: "Signed out".into(),
        ..Default::default()
    }))
}

// Main

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt().with_target(false).init();

    // The domain the passkeys are bound to, the origins allowed to use them, and the name
    // authenticators show in their prompt.
    //
    // For a real site, change these values:
    // - The first value is the RP ID, the site's domain (e.g. "example.com"). Every passkey is
    //   bound to it, so changing it later makes all registered passkeys unusable.
    // - Origins must use https://, e.g. "https://example.com". localhost is the only plain-HTTP
    //   origin browsers accept.
    // - Behind a reverse proxy, the origin is the public URL users open in the browser, not the
    //   address this server binds to.
    let passki = Arc::new(Passki::new(
        "localhost",
        &["http://localhost:3000"],
        "Passkeys Demo",
    ));

    // No CORS layer: the page comes from this server's own origin, so the browser makes no
    // cross-origin requests. An app with its front end on another origin needs one, and it must
    // allow exactly the origins given to Passki::new, never any origin.
    let router = Router::new()
        .hoop(affix_state::inject(passki).inject(Store::default()))
        .get(index)
        .push(Router::with_path("register/start").post(register_start))
        .push(Router::with_path("register/finish").post(register_finish))
        .push(Router::with_path("auth/start").post(auth_start))
        .push(Router::with_path("auth/finish").post(auth_finish))
        .push(Router::with_path("session").get(session))
        .push(Router::with_path("logout").post(logout));

    let service = Service::new(router).hoop(Logger::new());

    println!("Server starting on http://localhost:3000");
    let acceptor = TcpListener::new("0.0.0.0:3000").bind().await;
    Server::new(acceptor).serve(service).await;
}
