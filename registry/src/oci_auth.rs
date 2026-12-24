//! Registry login: token exchange, Basic authentication and Docker credentials.
use crate::{
    Error, Result,
    http::{is_protected, response_bytes, valid_token},
};
use reqwest::{
    StatusCode, Url,
    blocking::{Client, RequestBuilder, Response},
    header,
};
use serde::Deserialize;
use std::{
    collections::BTreeMap,
    io::Write as _,
    path::PathBuf,
    process::{Command, Stdio},
    sync::Mutex,
};

/// How a client proves its identity to an OCI registry.
#[derive(Clone, Default)]
pub enum Credentials {
    /// Send no identity. Public repositories still issue anonymous tokens.
    #[default]
    Anonymous,
    /// Send this registry token as it is.
    Token(String),
    /// Exchange a user name and a password or access token when asked.
    Login { username: String, password: String },
}

impl Credentials {
    /// Use what `docker login` stored for a registry host. Only that host's
    /// own entry is read, from the configuration or its credential helper.
    pub fn from_docker(host: &str) -> Result<Self> {
        let Some(path) = docker_configuration() else {
            return Ok(Self::Anonymous);
        };
        let text = match std::fs::read(&path) {
            Ok(text) => text,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Self::Anonymous);
            }
            Err(error) => return Err(error.into()),
        };
        let configuration: DockerConfiguration = serde_json::from_slice(&text)
            .map_err(|_| Error::Invalid("the Docker configuration is not valid JSON".into()))?;
        configuration.find(host)
    }
}

fn docker_configuration() -> Option<PathBuf> {
    if let Some(directory) = std::env::var_os("DOCKER_CONFIG") {
        return Some(PathBuf::from(directory).join("config.json"));
    }
    std::env::home_dir().map(|home| home.join(".docker").join("config.json"))
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct DockerConfiguration {
    auths: BTreeMap<String, DockerEntry>,
    creds_store: Option<String>,
    cred_helpers: BTreeMap<String, String>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct DockerEntry {
    auth: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct HelperReply {
    username: String,
    secret: String,
}

impl DockerConfiguration {
    fn find(&self, host: &str) -> Result<Credentials> {
        // Docker Hub keeps its login under the address of its first API.
        let keys: &[&str] = if matches!(host, "registry-1.docker.io" | "docker.io") {
            &["https://index.docker.io/v1/", "docker.io"]
        } else {
            &[host]
        };
        for key in keys {
            let helper = self.cred_helpers.get(*key).or(self.creds_store.as_ref());
            if let Some(helper) = helper
                && let Some(login) = ask_helper(helper, key)?
            {
                return Ok(login);
            }
            let entry = self.auths.get(*key).or_else(|| {
                self.auths
                    .iter()
                    .find(|(name, _)| address_host(name) == *key)
                    .map(|(_, entry)| entry)
            });
            if let Some(auth) = entry.and_then(|entry| entry.auth.as_deref())
                && !auth.is_empty()
            {
                return parse_basic(auth);
            }
        }
        Ok(Credentials::Anonymous)
    }
}

/// The host in a stored registry address such as `https://ghcr.io/v2/`.
fn address_host(address: &str) -> &str {
    let address = address
        .strip_prefix("https://")
        .or_else(|| address.strip_prefix("http://"))
        .unwrap_or(address);
    address.split('/').next().unwrap_or(address)
}

fn parse_basic(auth: &str) -> Result<Credentials> {
    let invalid = || Error::Invalid("a Docker login entry is damaged".into());
    let text = decode_base64(auth).ok_or_else(invalid)?;
    let text = String::from_utf8(text).map_err(|_| invalid())?;
    let (username, password) = text.split_once(':').ok_or_else(invalid)?;
    Ok(Credentials::Login {
        username: username.into(),
        password: password.trim_end_matches('\0').into(),
    })
}

fn decode_base64(text: &str) -> Option<Vec<u8>> {
    let digits = text.trim_end_matches('=');
    let mut bytes = Vec::with_capacity(digits.len() * 3 / 4);
    let (mut value, mut bits) = (0u32, 0);
    for byte in digits.bytes() {
        let digit = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        value = value << 6 | u32::from(digit);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            bytes.push((value >> bits) as u8);
            value &= (1 << bits) - 1;
        }
    }
    Some(bytes)
}

/// Run `docker-credential-NAME get`. A helper without an entry reports an
/// error, which means that the user has not logged in to this host.
fn ask_helper(name: &str, host: &str) -> Result<Option<Credentials>> {
    if name.is_empty()
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte))
    {
        return Err(Error::Invalid("invalid Docker credential helper".into()));
    }
    let child = Command::new(format!("docker-credential-{name}"))
        .arg("get")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn();
    let mut child = match child {
        Ok(child) => child,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    if let Some(mut input) = child.stdin.take() {
        // The helper may exit before it reads the whole line.
        let _ = writeln!(input, "{host}");
    }
    let output = child.wait_with_output()?;
    if !output.status.success() {
        return Ok(None);
    }
    let reply: HelperReply = serde_json::from_slice(&output.stdout)
        .map_err(|_| Error::Invalid(format!("docker-credential-{name} gave no login")))?;
    if reply.username == "<token>" {
        return Err(Error::Invalid(
            "identity tokens are not supported; set SAC_REGISTRY_TOKEN".into(),
        ));
    }
    Ok(Some(Credentials::Login {
        username: reply.username,
        password: reply.secret,
    }))
}

#[derive(Debug, Eq, PartialEq)]
enum Challenge {
    Basic,
    Bearer(BTreeMap<String, String>),
}

/// Parse one `WWW-Authenticate` value.
fn parse_challenge(value: &str) -> Option<Challenge> {
    let (scheme, mut rest) = value.trim().split_once(' ').unwrap_or((value.trim(), ""));
    if scheme.eq_ignore_ascii_case("basic") {
        return Some(Challenge::Basic);
    }
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let mut parameters = BTreeMap::new();
    loop {
        rest = rest.trim_start_matches([' ', ',']);
        if rest.is_empty() {
            return Some(Challenge::Bearer(parameters));
        }
        let (name, after) = rest.split_once('=')?;
        let parameter;
        if let Some(quoted) = after.strip_prefix('"') {
            let end = quoted.find('"')?;
            parameter = &quoted[..end];
            rest = &quoted[end + 1..];
        } else {
            let end = after.find(',').unwrap_or(after.len());
            parameter = &after[..end];
            rest = &after[end..];
        }
        parameters.insert(
            name.trim().to_ascii_lowercase(),
            parameter.trim().to_owned(),
        );
    }
}

#[derive(Deserialize)]
struct TokenReply {
    token: Option<String>,
    access_token: Option<String>,
}

#[derive(Clone)]
enum Proof {
    Bearer(String),
    Basic,
}

/// Holds the proof that the registry last accepted.
pub(crate) struct Session {
    credentials: Credentials,
    scope: String,
    proof: Mutex<(u64, Option<Proof>)>,
}

impl Session {
    pub fn new(credentials: Credentials, repository: &str) -> Result<Self> {
        let proof = match &credentials {
            Credentials::Token(token) => {
                valid_token(token)?;
                Some(Proof::Bearer(token.clone()))
            }
            _ => None,
        };
        Ok(Self {
            credentials,
            scope: format!("repository:{repository}:pull,push"),
            proof: Mutex::new((0, proof)),
        })
    }

    fn current(&self) -> (u64, Option<Proof>) {
        self.proof
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    /// Add the current proof, and return its generation for `renew`.
    pub fn authorize(&self, request: RequestBuilder) -> (u64, RequestBuilder) {
        let (generation, proof) = self.current();
        let request = match (&proof, &self.credentials) {
            (Some(Proof::Bearer(token)), _) => request.bearer_auth(token),
            (Some(Proof::Basic), Credentials::Login { username, password }) => {
                request.basic_auth(username, Some(password))
            }
            _ => request,
        };
        (generation, request)
    }

    /// Answer a 401 response. Returns false when no better proof exists. Only
    /// one thread renews an expired proof; the others use its result.
    pub fn renew(&self, http: &Client, response: &Response, generation: u64) -> Result<bool> {
        if matches!(self.credentials, Credentials::Token(_)) {
            return Ok(false);
        }
        let mut proof = self
            .proof
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if proof.0 != generation {
            return Ok(true);
        }
        let challenge = response
            .headers()
            .get_all(header::WWW_AUTHENTICATE)
            .iter()
            .filter_map(|value| parse_challenge(value.to_str().ok()?))
            .next();
        let next = match challenge {
            Some(Challenge::Basic) => {
                let known = matches!(proof.1, Some(Proof::Basic));
                if known || !matches!(self.credentials, Credentials::Login { .. }) {
                    return Ok(false);
                }
                Proof::Basic
            }
            Some(Challenge::Bearer(parameters)) => Proof::Bearer(self.exchange(http, &parameters)?),
            None => return Ok(false),
        };
        *proof = (generation + 1, Some(next));
        Ok(true)
    }

    fn exchange(&self, http: &Client, parameters: &BTreeMap<String, String>) -> Result<String> {
        let realm = parameters
            .get("realm")
            .and_then(|realm| Url::parse(realm).ok())
            .filter(|realm| is_protected(realm) && realm.username().is_empty())
            .ok_or(Error::Integrity("OCI token service address"))?;
        let mut url = realm;
        {
            let mut pairs = url.query_pairs_mut();
            if let Some(service) = parameters.get("service") {
                pairs.append_pair("service", service);
            }
            pairs.append_pair("scope", parameters.get("scope").unwrap_or(&self.scope));
        }
        let response = crate::http::send(|| {
            let request = http.get(url.clone());
            Ok(match &self.credentials {
                Credentials::Login { username, password } => {
                    request.basic_auth(username, Some(password))
                }
                _ => request,
            })
        })?;
        if response.status() != StatusCode::OK {
            return Err(Error::Denied(format!(
                "the OCI token service returned HTTP {}",
                response.status()
            )));
        }
        let reply: TokenReply = serde_json::from_slice(&response_bytes(response, 1 << 20)?)
            .map_err(|_| Error::Integrity("OCI token service response"))?;
        let token = reply
            .token
            .or(reply.access_token)
            .ok_or(Error::Integrity("OCI token service response"))?;
        valid_token(&token)?;
        Ok(token)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn login(credentials: Credentials) -> Option<(String, String)> {
        match credentials {
            Credentials::Login { username, password } => Some((username, password)),
            _ => None,
        }
    }

    #[test]
    fn challenges_carry_quoted_and_plain_parameters() {
        let parsed = parse_challenge(
            r#"Bearer realm="https://auth.example/token",service="r.example",scope="repository:a/b:pull,push", error=invalid_token"#,
        );
        let Some(Challenge::Bearer(parameters)) = parsed else {
            panic!("expected a bearer challenge");
        };
        assert_eq!(parameters["realm"], "https://auth.example/token");
        assert_eq!(parameters["scope"], "repository:a/b:pull,push");
        assert_eq!(parameters["error"], "invalid_token");
        assert_eq!(parse_challenge("basic realm=\"x\""), Some(Challenge::Basic));
        assert_eq!(parse_challenge("Negotiate"), None);
        assert_eq!(parse_challenge("Bearer realm=\"open"), None);
    }

    #[test]
    fn docker_logins_apply_to_their_own_host_only() {
        let configuration: DockerConfiguration = serde_json::from_str(
            r#"{"auths": {
                "https://ghcr.io/v2/": {"auth": "dXNlcjpwYTpzcw=="},
                "https://index.docker.io/v1/": {"auth": "aHViOmtleQ=="},
                "empty.example": {}
            }, "currentContext": "x"}"#,
        )
        .unwrap();
        let find = |host| login(configuration.find(host).unwrap());
        assert_eq!(find("ghcr.io"), Some(("user".into(), "pa:ss".into())));
        assert_eq!(
            find("registry-1.docker.io"),
            Some(("hub".into(), "key".into()))
        );
        assert_eq!(find("ghcr.io.evil.example"), None);
        assert_eq!(find("empty.example"), None);
        assert!(parse_basic("*").is_err());
        assert!(ask_helper("../bad", "ghcr.io").is_err());
    }
}
