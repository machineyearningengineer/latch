//! Hub upstream credential custody adapters:
//! - GitHub App RS256 JWT + installation token minting
//! - GCP / AWS STS OIDC workload token exchange
//! - Off-hot-path Bitwarden (`bw`), 1Password (`op`), and SOPS (`sops`) vault sync (boot/rotate only, never hot path)

use std::path::Path;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::rsa::KeyPair;
use aws_lc_rs::signature::RSA_PKCS1_SHA256;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use url::Url;
use zeroize::Zeroizing;

use crate::custody::crypto::MasterKey;
use crate::custody::http::{build_safe_client, validate_outbound_url};
use crate::custody::oauth::now_unix_ms;
use crate::hub::config::{ExternalVaultConfig, GitHubAppRouteConfig, OidcUpstreamConfig};
use crate::process::scrubbed_command;
use crate::secret::SecretBytes;
use crate::store::{Store, UpsertAccount};

/// Errors returned by Hub custody adapters.
#[derive(Debug, Error)]
pub enum CustodyExtError {
    #[error("invalid RSA PEM private key: {0}")]
    InvalidPrivateKey(String),
    #[error("token exchange failed: {0}")]
    Exchange(String),
    #[error("external vault sync failed: {0}")]
    Vault(String),
    #[error("store error: {0}")]
    Store(#[from] crate::store::StoreError),
    #[error("crypto error: {0}")]
    Crypto(#[from] crate::custody::CustodyError),
}

/// Short-lived token minted from a GitHub App or Cloud STS OIDC exchange.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MintedUpstreamToken {
    pub access_token: String,
    pub expires_at_ms: i64,
}

/// Mints an RS256 GitHub App JWT (`iss = app_id`) and exchanges it for a scoped installation token.
pub async fn mint_github_app_token(
    cfg: &GitHubAppRouteConfig,
    allow_loopback: bool,
) -> Result<MintedUpstreamToken, CustodyExtError> {
    let pem_text = load_pem_material(
        cfg.private_key_pem_env.as_deref(),
        cfg.private_key_pem_file.as_deref(),
    )?;
    let now_secs = now_unix_ms() / 1_000;
    let app_jwt = sign_rs256_jwt(
        &pem_text,
        &serde_json::json!({
            "iat": now_secs - 30,
            "exp": now_secs + 540,
            "iss": cfg.app_id,
        }),
    )?;

    let endpoint = format!(
        "{}/app/installations/{}/access_tokens",
        cfg.api_base_url.trim_end_matches('/'),
        cfg.installation_id
    );
    let url = Url::parse(&endpoint).map_err(|e| CustodyExtError::Exchange(e.to_string()))?;
    validate_outbound_url(&url, allow_loopback)
        .await
        .map_err(|e| CustodyExtError::Exchange(e.to_string()))?;

    let client = build_safe_client(std::time::Duration::from_secs(30))
        .map_err(|e| CustodyExtError::Exchange(e.to_string()))?;
    let resp = client
        .post(url)
        .header("Accept", "application/vnd.github+json")
        .header("User-Agent", "latch-hub/0.1")
        .bearer_auth(&*app_jwt)
        .send()
        .await
        .map_err(|e| CustodyExtError::Exchange(e.to_string()))?;

    if !resp.status().is_success() {
        return Err(CustodyExtError::Exchange(format!(
            "github installation token HTTP {}",
            resp.status()
        )));
    }
    let body: serde_json::Value = resp
        .json()
        .await
        .map_err(|e| CustodyExtError::Exchange(e.to_string()))?;
    let token = body
        .get("token")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| CustodyExtError::Exchange("missing token in github response".to_owned()))?
        .to_owned();

    Ok(MintedUpstreamToken {
        access_token: token,
        expires_at_ms: now_unix_ms() + 50 * 60 * 1_000,
    })
}

/// Exchanges a workload subject token for a short-lived GCP STS (RFC 8693) or AWS STS token.
pub async fn exchange_cloud_oidc_token(
    cfg: &OidcUpstreamConfig,
    allow_loopback: bool,
) -> Result<MintedUpstreamToken, CustodyExtError> {
    let env_name = cfg
        .subject_token_env
        .as_deref()
        .ok_or_else(|| CustodyExtError::Exchange("missing subject_token_env".to_owned()))?;
    let subject_token = Zeroizing::new(std::env::var(env_name).map_err(|_| {
        CustodyExtError::Exchange(format!("subject token env '{env_name}' not set"))
    })?);

    let url =
        Url::parse(&cfg.token_endpoint).map_err(|e| CustodyExtError::Exchange(e.to_string()))?;
    validate_outbound_url(&url, allow_loopback)
        .await
        .map_err(|e| CustodyExtError::Exchange(e.to_string()))?;
    let client = build_safe_client(std::time::Duration::from_secs(30))
        .map_err(|e| CustodyExtError::Exchange(e.to_string()))?;

    let form = match cfg.provider.to_ascii_lowercase().as_str() {
        "aws" => {
            let role_arn = cfg.role_arn.as_deref().ok_or_else(|| {
                CustodyExtError::Exchange("aws oidc requires role_arn".to_owned())
            })?;
            vec![
                ("Action", "AssumeRoleWithWebIdentity".to_owned()),
                ("Version", "2011-06-15".to_owned()),
                ("RoleArn", role_arn.to_owned()),
                ("RoleSessionName", "latch-hub".to_owned()),
                ("WebIdentityToken", subject_token.as_str().to_owned()),
            ]
        }
        _ => {
            // Default: RFC 8693 / GCP Security Token Service.
            vec![
                (
                    "grant_type",
                    "urn:ietf:params:oauth:grant-type:token-exchange".to_owned(),
                ),
                ("audience", cfg.audience.clone()),
                (
                    "requested_token_type",
                    "urn:ietf:params:oauth:token-type:access_token".to_owned(),
                ),
                (
                    "subject_token_type",
                    "urn:ietf:params:oauth:token-type:jwt".to_owned(),
                ),
                ("subject_token", subject_token.as_str().to_owned()),
            ]
        }
    };

    let resp = client
        .post(url)
        .header("Accept", "application/json")
        .form(&form)
        .send()
        .await
        .map_err(|e| CustodyExtError::Exchange(e.to_string()))?;
    if !resp.status().is_success() {
        return Err(CustodyExtError::Exchange(format!(
            "cloud oidc exchange HTTP {}",
            resp.status()
        )));
    }
    let body: serde_json::Value = resp
        .json()
        .await
        .map_err(|e| CustodyExtError::Exchange(e.to_string()))?;
    let token = body
        .get("access_token")
        .or_else(|| body.get("SessionToken"))
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| {
            CustodyExtError::Exchange("missing access_token in STS response".to_owned())
        })?
        .to_owned();
    let expires_in = body
        .get("expires_in")
        .and_then(serde_json::Value::as_i64)
        .unwrap_or(3_600);

    Ok(MintedUpstreamToken {
        access_token: token,
        expires_at_ms: now_unix_ms() + expires_in * 1_000,
    })
}

/// Off-hot-path Bitwarden (`bw`), 1Password (`op`), or SOPS (`sops`) sync adapter (boot/rotate only).
///
/// Fetches each configured `(route_key -> vault_reference)` via `scrubbed_command` and
/// seals the secret into `account_secrets` so the request hot path NEVER invokes external CLIs.
pub fn sync_external_vault(
    store: &mut Store,
    master_key: &MasterKey,
    owner_id: [u8; 16],
    vault: &ExternalVaultConfig,
) -> Result<usize, CustodyExtError> {
    sync_external_vault_with_sops_program(store, master_key, owner_id, vault, "sops")
}

fn sync_external_vault_with_sops_program(
    store: &mut Store,
    master_key: &MasterKey,
    owner_id: [u8; 16],
    vault: &ExternalVaultConfig,
    sops_program: &str,
) -> Result<usize, CustodyExtError> {
    let provider = vault.provider.trim().to_ascii_lowercase();
    let mut synced = 0usize;
    let now = now_unix_ms();

    for (route_key, item_ref) in &vault.items {
        let secret = match provider.as_str() {
            "1password" | "op" => fetch_1password_secret(item_ref)?,
            "bitwarden" | "bw" => fetch_bitwarden_secret(item_ref)?,
            "sops" => {
                fetch_sops_secret_with_program(sops_program, vault.file.as_deref(), item_ref)?
            }
            other => {
                return Err(CustodyExtError::Vault(format!(
                    "unsupported external vault provider '{other}' (expected 1password, bitwarden, or sops)"
                )));
            }
        };

        let acct = match store.get_account(owner_id, route_key)? {
            Some(existing) => existing,
            None => store.upsert_account(&UpsertAccount {
                owner_id,
                route_key,
                kind: "api-key",
                destination_origin: "https://vault.local",
                issuer: None,
                token_origin: None,
                config_json: "{}",
                now_ms: now,
            })?,
        };
        let sealed = master_key.seal(&acct.id, secret.as_slice())?;
        let current_gen = store.get_secret(acct.id)?.map(|s| s.generation);
        let _ = store.put_or_cas_secret(acct.id, current_gen, &sealed, now)?;
        synced += 1;
    }

    Ok(synced)
}

fn fetch_1password_secret(op_ref: &str) -> Result<SecretBytes, CustodyExtError> {
    let mut env_pairs = Vec::new();
    if let Ok(tok) = std::env::var("OP_SERVICE_ACCOUNT_TOKEN") {
        env_pairs.push(("OP_SERVICE_ACCOUNT_TOKEN".to_owned(), tok));
    }
    let out = scrubbed_command("op", env_pairs)
        .map_err(|e| CustodyExtError::Vault(e.to_string()))?
        .args(["read", op_ref])
        .output()
        .map_err(|e| CustodyExtError::Vault(format!("failed running op: {e}")))?;
    if !out.status.success() {
        return Err(CustodyExtError::Vault(format!(
            "op read failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    let trimmed = String::from_utf8_lossy(&out.stdout)
        .trim()
        .as_bytes()
        .to_vec();
    Ok(SecretBytes::from_vec(trimmed))
}

fn fetch_bitwarden_secret(item_name: &str) -> Result<SecretBytes, CustodyExtError> {
    let mut env_pairs = Vec::new();
    if let Ok(sess) = std::env::var("BW_SESSION") {
        env_pairs.push(("BW_SESSION".to_owned(), sess));
    }
    let out = scrubbed_command("bw", env_pairs)
        .map_err(|e| CustodyExtError::Vault(e.to_string()))?
        .args(["get", "password", item_name])
        .output()
        .map_err(|e| CustodyExtError::Vault(format!("failed running bw: {e}")))?;
    if !out.status.success() {
        return Err(CustodyExtError::Vault(format!(
            "bw get failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    let trimmed = String::from_utf8_lossy(&out.stdout)
        .trim()
        .as_bytes()
        .to_vec();
    Ok(SecretBytes::from_vec(trimmed))
}

const SOPS_FORWARDED_ENV: &[&str] = &[
    "SOPS_AGE_KEY_FILE",
    "SOPS_AGE_KEY",
    "SOPS_AGE_RECIPIENTS",
    "SOPS_PGP_FP",
    "SOPS_KMS_ARN",
    "SOPS_GCP_KMS_IDS",
    "SOPS_AZURE_KEYVAULT_URLS",
    "GNUPGHOME",
    "AWS_PROFILE",
    "AWS_REGION",
    "AWS_DEFAULT_REGION",
    "GOOGLE_APPLICATION_CREDENTIALS",
];

/// Parses a SOPS item reference into `(file_path, extract_expr)`.
///
/// Accepts either per-item `path#extract` (e.g. `secrets.sops.yaml#["openai"]["api_key"]`)
/// or an extract expression paired with a shared `default_file` from `[external_custody]`.
pub fn parse_sops_ref(
    default_file: Option<&str>,
    item_ref: &str,
) -> Result<(String, String), CustodyExtError> {
    let trimmed = item_ref.trim();
    if trimmed.is_empty() {
        return Err(CustodyExtError::Vault(
            "empty SOPS item reference".to_owned(),
        ));
    }

    let (file, extract) = match trimmed.split_once('#') {
        Some((path_part, expr_part)) => (path_part.trim(), expr_part.trim()),
        None => {
            let shared = default_file
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    CustodyExtError::Vault(format!(
                        "SOPS item '{trimmed}' missing file path (set external_custody.file or use path#extract)"
                    ))
                })?;
            (shared, trimmed)
        }
    };

    if file.is_empty() || file.starts_with('-') || file.contains('\0') {
        return Err(CustodyExtError::Vault(format!(
            "invalid SOPS file path '{file}'"
        )));
    }
    if extract.is_empty() || extract.contains('\0') {
        return Err(CustodyExtError::Vault(format!(
            "invalid SOPS extract expression for '{file}'"
        )));
    }
    Ok((file.to_owned(), extract.to_owned()))
}

fn fetch_sops_secret_with_program(
    program: &str,
    default_file: Option<&str>,
    item_ref: &str,
) -> Result<SecretBytes, CustodyExtError> {
    let (file, extract) = parse_sops_ref(default_file, item_ref)?;
    if !Path::new(&file).is_file() {
        return Err(CustodyExtError::Vault(format!(
            "sops file '{file}' does not exist"
        )));
    }

    let mut env_pairs = Vec::new();
    for &key in SOPS_FORWARDED_ENV {
        if let Ok(val) = std::env::var(key)
            && !val.is_empty()
        {
            env_pairs.push((key.to_owned(), val));
        }
    }

    let out = scrubbed_command(program, env_pairs)
        .map_err(|e| CustodyExtError::Vault(e.to_string()))?
        .args(["--decrypt", "--extract", &extract, "--", &file])
        .output()
        .map_err(|e| CustodyExtError::Vault(format!("failed running sops: {e}")))?;
    if !out.status.success() {
        return Err(CustodyExtError::Vault(format!(
            "sops decrypt failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    let decoded = Zeroizing::new(String::from_utf8_lossy(&out.stdout).into_owned());
    let trimmed = decoded.trim_end_matches(['\r', '\n']);
    if trimmed.is_empty() {
        return Err(CustodyExtError::Vault(format!(
            "sops extracted empty secret for '{extract}' in '{file}'"
        )));
    }
    Ok(SecretBytes::from_vec(trimmed.as_bytes().to_vec()))
}

fn load_pem_material(
    env_var: Option<&str>,
    file_path: Option<&str>,
) -> Result<Zeroizing<String>, CustodyExtError> {
    if let Some(var) = env_var
        && let Ok(val) = std::env::var(var)
        && !val.trim().is_empty()
    {
        return Ok(Zeroizing::new(val));
    }
    if let Some(path) = file_path {
        let text = std::fs::read_to_string(path)
            .map_err(|e| CustodyExtError::InvalidPrivateKey(e.to_string()))?;
        return Ok(Zeroizing::new(text));
    }
    Err(CustodyExtError::InvalidPrivateKey(
        "neither private_key_pem_env nor private_key_pem_file provided".to_owned(),
    ))
}

/// Signs a JWT using RS256 (`RSA_PKCS1_SHA256`) from a PKCS#1 or PKCS#8 PEM private key.
pub fn sign_rs256_jwt(
    pem_text: &str,
    claims: &serde_json::Value,
) -> Result<Zeroizing<String>, CustodyExtError> {
    let is_pkcs8 = pem_text.contains("BEGIN PRIVATE KEY");
    let body: String = pem_text
        .lines()
        .filter(|l| !l.trim().starts_with("-----"))
        .map(str::trim)
        .collect();
    let der = Zeroizing::new(
        base64::engine::general_purpose::STANDARD
            .decode(body)
            .map_err(|e| CustodyExtError::InvalidPrivateKey(e.to_string()))?,
    );
    let key_pair = if is_pkcs8 {
        KeyPair::from_pkcs8(&der)
    } else {
        KeyPair::from_der(&der)
    }
    .map_err(|e| CustodyExtError::InvalidPrivateKey(e.to_string()))?;

    let header = serde_json::json!({"alg": "RS256", "typ": "JWT"});
    let h_b64 = URL_SAFE_NO_PAD
        .encode(serde_json::to_vec(&header).map_err(|e| CustodyExtError::Exchange(e.to_string()))?);
    let c_b64 = URL_SAFE_NO_PAD
        .encode(serde_json::to_vec(claims).map_err(|e| CustodyExtError::Exchange(e.to_string()))?);
    let signing_input = format!("{h_b64}.{c_b64}");

    let rng = SystemRandom::new();
    let mut sig = vec![0u8; key_pair.public_modulus_len()];
    key_pair
        .sign(&RSA_PKCS1_SHA256, &rng, signing_input.as_bytes(), &mut sig)
        .map_err(|e| CustodyExtError::Exchange(format!("rs256 sign failed: {e}")))?;

    Ok(Zeroizing::new(format!(
        "{signing_input}.{}",
        URL_SAFE_NO_PAD.encode(sig)
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn parse_sops_ref_supports_shared_file_and_per_item_override_and_rejects_bad_refs() {
        // Shared file + extract expression.
        let (f, e) = parse_sops_ref(Some("secrets.sops.yaml"), r#"["openai"]["api_key"]"#).unwrap();
        assert_eq!(f, "secrets.sops.yaml");
        assert_eq!(e, r#"["openai"]["api_key"]"#);

        // Per-item `path#extract` overrides shared file.
        let (f2, e2) = parse_sops_ref(
            Some("shared.sops.yaml"),
            r#"other.sops.json#["stripe"]["secret"]"#,
        )
        .unwrap();
        assert_eq!(f2, "other.sops.json");
        assert_eq!(e2, r#"["stripe"]["secret"]"#);

        // Missing file without `#` fails cleanly.
        assert!(parse_sops_ref(None, r#"["openai"]["api_key"]"#).is_err());
        // Empty ref, empty path, empty extract, or flag-like file path fail cleanly.
        assert!(parse_sops_ref(Some("secrets.sops.yaml"), "   ").is_err());
        assert!(parse_sops_ref(None, r#"#["openai"]["api_key"]"#).is_err());
        assert!(parse_sops_ref(None, "secrets.sops.yaml#").is_err());
        assert!(parse_sops_ref(Some("--evil-flag"), r#"["openai"]"#).is_err());
        assert!(parse_sops_ref(None, r#"--evil#["openai"]"#).is_err());
    }

    #[test]
    fn sops_sync_rejects_missing_file_and_seals_secrets_end_to_end() {
        let base = std::env::temp_dir().join(format!("latch-sops-test-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&base).unwrap();

        let shared_file = base.join("secrets.sops.yaml");
        let per_item_file = base.join("override.sops.yaml");
        std::fs::write(&shared_file, "sops: dummy\n").unwrap();
        std::fs::write(&per_item_file, "sops: dummy\n").unwrap();

        // Missing file must fail before spawning sops.
        let mut store = Store::open_in_memory().unwrap();
        let owner = store.ensure_local_owner(1_000).unwrap();
        let mk = MasterKey::generate().unwrap();
        let missing_cfg = ExternalVaultConfig {
            provider: "sops".to_owned(),
            file: Some(base.join("does-not-exist.yaml").display().to_string()),
            items: BTreeMap::from([("openai".to_owned(), r#"["openai"]["api_key"]"#.to_owned())]),
        };
        assert!(sync_external_vault(&mut store, &mk, owner, &missing_cfg).is_err());

        // Executable stub verifying exact CLI flags `--decrypt --extract <expr> -- <file>`
        // and trailing newline trimming.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let stub = base.join("sops-stub.sh");
            std::fs::write(
                &stub,
                "#!/bin/sh\n\
                 if [ \"$1\" != \"--decrypt\" ] || [ \"$2\" != \"--extract\" ] || [ \"$4\" != \"--\" ]; then\n\
                   echo \"bad args: $*\" >&2\n\
                   exit 2\n\
                 fi\n\
                 case \"$3\" in\n\
                   '[\"openai\"][\"api_key\"]') printf 'sk-sops-openai-123\\n' ;;\n\
                   '[\"anthropic\"][\"key\"]') printf 'sk-sops-anth-456\\r\\n' ;;\n\
                   *) echo \"unknown extract $3\" >&2; exit 3 ;;\n\
                 esac\n",
            )
            .unwrap();
            std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o700)).unwrap();

            let cfg = ExternalVaultConfig {
                provider: "sops".to_owned(),
                file: Some(shared_file.display().to_string()),
                items: BTreeMap::from([
                    ("openai".to_owned(), r#"["openai"]["api_key"]"#.to_owned()),
                    (
                        "anthropic".to_owned(),
                        format!(r#"{}#["anthropic"]["key"]"#, per_item_file.display()),
                    ),
                ]),
            };

            let synced = sync_external_vault_with_sops_program(
                &mut store,
                &mk,
                owner,
                &cfg,
                stub.to_str().unwrap(),
            )
            .unwrap();
            assert_eq!(synced, 2);

            let openai_acct = store.get_account(owner, "openai").unwrap().unwrap();
            let openai_row = store.get_secret(openai_acct.id).unwrap().unwrap();
            assert_eq!(openai_row.generation, 1);
            assert_eq!(
                mk.unseal(&openai_acct.id, &openai_row.ciphertext)
                    .unwrap()
                    .as_slice(),
                b"sk-sops-openai-123"
            );

            let anth_acct = store.get_account(owner, "anthropic").unwrap().unwrap();
            let anth_row = store.get_secret(anth_acct.id).unwrap().unwrap();
            assert_eq!(
                mk.unseal(&anth_acct.id, &anth_row.ciphertext)
                    .unwrap()
                    .as_slice(),
                b"sk-sops-anth-456"
            );

            // Re-syncing rotates CAS generation 1 -> 2 cleanly.
            let synced_again = sync_external_vault_with_sops_program(
                &mut store,
                &mk,
                owner,
                &cfg,
                stub.to_str().unwrap(),
            )
            .unwrap();
            assert_eq!(synced_again, 2);
            let openai_row2 = store.get_secret(openai_acct.id).unwrap().unwrap();
            assert_eq!(openai_row2.generation, 2);
        }

        let _ = std::fs::remove_dir_all(&base);
    }
}
