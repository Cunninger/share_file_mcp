use std::{
    fs,
    process::Command,
    time::{SystemTime, UNIX_EPOCH},
};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

use base64::{
    Engine,
    engine::general_purpose::{STANDARD as BASE64_STANDARD, URL_SAFE_NO_PAD},
};
use rmcp::{
    ServiceExt,
    model::{CallToolRequestParams, ClientConfig},
    transport::{
        StreamableHttpClientTransport, streamable_http_client::StreamableHttpClientTransportConfig,
    },
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use share_file_mcp_lib::{
    access_key::{AccessKeyManager, AccessKeyState},
    folders::{AuthorizedDirectories, normalize_verbatim_path},
    mcp::{self, RemoteHostAllowlist},
    oauth::OAuthManager,
};
use url::Url;

fn curl(args: &[&str]) -> (String, String) {
    let curl_bin = if cfg!(windows) {
        "curl.exe"
    } else {
        "/usr/bin/curl"
    };
    let output = Command::new(curl_bin)
        .args([
            "--disable",
            "--noproxy",
            "127.0.0.1,localhost",
            "--suppress-connect-headers",
            "-sS",
            "-D",
            "-",
        ])
        .args(args)
        .output()
        .expect("curl must execute");
    assert!(
        output.status.success(),
        "curl failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let raw = String::from_utf8(output.stdout).expect("valid utf-8 HTTP response");
    let (headers, body) = raw
        .split_once("\r\n\r\n")
        .or_else(|| raw.split_once("\n\n"))
        .expect("HTTP response must separate headers and body");
    (headers.to_owned(), body.to_owned())
}

#[tokio::test]
async fn gemini_oauth_discovery_dcr_basic_auth_pkce_mcp_refresh_revoke_and_redacted_logs() {
    let test_root = std::env::temp_dir().join(format!(
        "share-file-mcp-oauth-flow-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let shared_folder = test_root.join("shared");
    let data_dir = test_root.join("data");
    fs::create_dir_all(&shared_folder).unwrap();
    fs::write(shared_folder.join("hello.txt"), "oauth works").unwrap();

    let authorized_directories =
        AuthorizedDirectories::load(test_root.join("settings.json")).unwrap();
    authorized_directories.add(&shared_folder).unwrap();

    keyring::set_default_credential_builder(keyring::mock::default_credential_builder());
    let access_key = AccessKeyManager::load().unwrap();
    let allowed_hosts = RemoteHostAllowlist::default();
    let oauth = OAuthManager::load(&data_dir).unwrap();
    let server = mcp::start_with_oauth(
        access_key.state(),
        authorized_directories,
        allowed_hosts,
        oauth,
    )
    .unwrap();
    let base = format!("http://127.0.0.1:{}", server.local_port());
    let mcp_url = format!("{base}/mcp");

    // 1. Unauthenticated /mcp points WWW-Authenticate to path-scoped protected resource metadata.
    let (unauth_headers, _) = curl(&["-X", "POST", &mcp_url]);
    assert!(unauth_headers.starts_with("HTTP/1.1 401"));
    let expected_prm_url = format!("{base}/.well-known/oauth-protected-resource/mcp");
    assert!(
        unauth_headers.contains(&format!("resource_metadata=\"{expected_prm_url}\"")),
        "unexpected 401 headers: {unauth_headers}"
    );

    // 2. Both path-scoped and root protected resource metadata endpoints resolve.
    for prm_path in [
        "/.well-known/oauth-protected-resource/mcp",
        "/.well-known/oauth-protected-resource",
    ] {
        let (headers, body) = curl(&[&format!("{base}{prm_path}")]);
        assert!(headers.starts_with("HTTP/1.1 200"), "{prm_path}: {headers}");
        let prm: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(prm["resource"], mcp_url);
        assert_eq!(prm["authorization_servers"][0], base);
    }

    // 3. Authorization server metadata advertises client_secret_basic, client_secret_post, and none.
    let (as_headers, as_body) = curl(&[&format!("{base}/.well-known/oauth-authorization-server")]);
    assert!(as_headers.starts_with("HTTP/1.1 200"));
    let as_meta: Value = serde_json::from_str(&as_body).unwrap();
    assert_eq!(
        as_meta["token_endpoint_auth_methods_supported"],
        serde_json::json!(["client_secret_basic", "client_secret_post", "none"])
    );

    // 4a. Public client registration ("none") omits client_secret and client_secret_expires_at.
    let redirect_uri = "https://oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp-test";
    let (pub_headers, pub_body) = curl(&[
        "-X",
        "POST",
        "-H",
        "Content-Type: application/json",
        "-d",
        &serde_json::json!({
            "redirect_uris": [redirect_uri],
            "client_name": "Gemini Public",
            "token_endpoint_auth_method": "none"
        })
        .to_string(),
        &format!("{base}/oauth/register"),
    ]);
    assert!(pub_headers.starts_with("HTTP/1.1 201"));
    let pub_reg: Value = serde_json::from_str(&pub_body).unwrap();
    assert!(pub_reg.get("client_secret").is_none(), "{pub_body}");
    assert!(
        pub_reg.get("client_secret_expires_at").is_none(),
        "{pub_body}"
    );

    // 4b. Default registration (omitted token_endpoint_auth_method) defaults to client_secret_basic.
    let (reg_headers, reg_body) = curl(&[
        "-X",
        "POST",
        "-H",
        "Content-Type: application/json",
        "-d",
        &serde_json::json!({
            "redirect_uris": [redirect_uri],
            "client_name": "Google"
        })
        .to_string(),
        &format!("{base}/oauth/register"),
    ]);
    assert!(reg_headers.starts_with("HTTP/1.1 201"));
    let reg: Value = serde_json::from_str(&reg_body).unwrap();
    assert_eq!(reg["token_endpoint_auth_method"], "client_secret_basic");
    let client_id = reg["client_id"].as_str().unwrap().to_owned();
    let client_secret = reg["client_secret"].as_str().unwrap().to_owned();

    // 5. Authorization GET + consent approval POST.
    let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    let secret_state = "super-secret-oauth-state-value";
    let mut authorize_url = Url::parse(&format!("{base}/oauth/authorize")).unwrap();
    authorize_url
        .query_pairs_mut()
        .append_pair("response_type", "code")
        .append_pair("client_id", &client_id)
        .append_pair("redirect_uri", redirect_uri)
        .append_pair("state", secret_state)
        .append_pair("code_challenge", &challenge)
        .append_pair("code_challenge_method", "S256")
        .append_pair("scope", "mcp")
        .append_pair("resource", &mcp_url);
    let (consent_headers, consent_html) = curl(&[authorize_url.as_str()]);
    assert!(consent_headers.starts_with("HTTP/1.1 200"));
    assert!(
        consent_headers.to_ascii_lowercase().contains(
            "content-security-policy: default-src 'none'; style-src 'unsafe-inline'; form-action 'self' https://oauth-redirect.googleusercontent.com"
        ),
        "consent CSP must allow callback origin: {consent_headers}"
    );
    let consent_id = consent_html
        .split("name=\"consent_id\" value=\"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .expect("consent_id hidden input must be present");

    let (approve_headers, _) = curl(&[
        "-X",
        "POST",
        "-d",
        &format!("consent_id={consent_id}&decision=approve"),
        &format!("{base}/oauth/authorize"),
    ]);
    assert!(
        approve_headers.starts_with("HTTP/1.1 303"),
        "{approve_headers}"
    );
    let location = approve_headers
        .lines()
        .find_map(|line| {
            line.split_once(':')
                .filter(|(name, _)| name.eq_ignore_ascii_case("location"))
                .map(|(_, value)| value.trim())
        })
        .expect("redirect Location header must be present");

    // Accidental double-submit of the same consent_id & decision within 30s returns the same 303 redirect.
    let (dup_approve_headers, _) = curl(&[
        "-X",
        "POST",
        "-d",
        &format!("consent_id={consent_id}&decision=approve"),
        &format!("{base}/oauth/authorize"),
    ]);
    assert!(
        dup_approve_headers.starts_with("HTTP/1.1 303"),
        "duplicate submit should return 303: {dup_approve_headers}"
    );
    let dup_location = dup_approve_headers
        .lines()
        .find_map(|line| {
            line.split_once(':')
                .filter(|(name, _)| name.eq_ignore_ascii_case("location"))
                .map(|(_, value)| value.trim())
        })
        .expect("duplicate redirect Location header must be present");
    assert_eq!(dup_location, location);

    // Unknown consent_id still returns 400 Authorization request expired.
    let (unknown_headers, unknown_body) = curl(&[
        "-X",
        "POST",
        "-d",
        "consent_id=unknown-consent-id&decision=approve",
        &format!("{base}/oauth/authorize"),
    ]);
    assert!(
        unknown_headers.starts_with("HTTP/1.1 400"),
        "expected 400 for unknown consent_id: {unknown_headers}"
    );
    let unknown_err: Value = serde_json::from_str(&unknown_body).unwrap();
    assert_eq!(unknown_err["error"], "invalid_request");
    assert_eq!(
        unknown_err["error_description"],
        "Authorization request expired"
    );
    let callback = Url::parse(location).unwrap();
    let code = callback
        .query_pairs()
        .find_map(|(k, v)| (k == "code").then(|| v.into_owned()))
        .expect("authorization code must be in redirect");

    // 6. Token exchange using HTTP Basic authentication (without client_id/client_secret in body).
    let basic = BASE64_STANDARD.encode(format!("{client_id}:{client_secret}"));
    let (tok_headers, tok_body) = curl(&[
        "-X",
        "POST",
        "-H",
        &format!("Authorization: Basic {basic}"),
        "--data-urlencode",
        "grant_type=authorization_code",
        "--data-urlencode",
        &format!("code={code}"),
        "--data-urlencode",
        &format!("redirect_uri={redirect_uri}"),
        "--data-urlencode",
        &format!("code_verifier={verifier}"),
        &format!("{base}/oauth/token"),
    ]);
    assert!(
        tok_headers.starts_with("HTTP/1.1 200"),
        "{tok_headers}\n{tok_body}"
    );
    let tok: Value = serde_json::from_str(&tok_body).unwrap();
    let access_token = tok["access_token"].as_str().unwrap().to_owned();
    let refresh_token = tok["refresh_token"].as_str().unwrap().to_owned();

    // 7. Verify raw POST /mcp initialize returns direct application/json without empty SSE priming frames,
    //    then connect MCP Streamable HTTP client using OAuth access_token and read authorized file.
    let (init_headers, init_body) = curl(&[
        "-X",
        "POST",
        "-H",
        &format!("Authorization: Bearer {access_token}"),
        "-H",
        "Content-Type: application/json",
        "-H",
        "Accept: application/json, text/event-stream",
        "-d",
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"Google-Gemini","version":"1.0"}}}"#,
        &mcp_url,
    ]);
    assert!(init_headers.starts_with("HTTP/1.1 200"), "{init_headers}");
    assert!(
        init_headers
            .to_ascii_lowercase()
            .contains("content-type: application/json"),
        "expected direct application/json response, got: {init_headers}"
    );
    let init_json: Value = serde_json::from_str(&init_body).unwrap();
    assert_eq!(init_json["result"]["protocolVersion"], "2025-03-26");

    let folder_path = normalize_verbatim_path(shared_folder.canonicalize().unwrap());
    let transport = StreamableHttpClientTransport::from_config(
        StreamableHttpClientTransportConfig::with_uri(mcp_url.clone())
            .auth_header(access_token.clone()),
    );
    let client = ClientConfig::default().serve(transport).await.unwrap();
    let read = client
        .call_tool(
            CallToolRequestParams::new("read_file").with_arguments(
                serde_json::json!({
                    "path": folder_path.join("hello.txt").display().to_string()
                })
                .as_object()
                .unwrap()
                .clone(),
            ),
        )
        .await
        .unwrap();
    assert_eq!(read.content[0].as_text().unwrap().text, "oauth works");
    client.cancel().await.unwrap();

    // 8. Refresh token using HTTP Basic authentication.
    let (ref_headers, ref_body) = curl(&[
        "-X",
        "POST",
        "-H",
        &format!("Authorization: Basic {basic}"),
        "--data-urlencode",
        "grant_type=refresh_token",
        "--data-urlencode",
        &format!("refresh_token={refresh_token}"),
        &format!("{base}/oauth/token"),
    ]);
    assert!(ref_headers.starts_with("HTTP/1.1 200"));
    let refreshed: Value = serde_json::from_str(&ref_body).unwrap();
    let refreshed_access = refreshed["access_token"].as_str().unwrap().to_owned();
    assert_eq!(refreshed["refresh_token"], refresh_token);

    // 9. Revoke refresh token using HTTP Basic authentication -> invalidates associated access tokens.
    let (rev_headers, _) = curl(&[
        "-X",
        "POST",
        "-H",
        &format!("Authorization: Basic {basic}"),
        "--data-urlencode",
        &format!("token={refresh_token}"),
        &format!("{base}/oauth/revoke"),
    ]);
    assert!(rev_headers.starts_with("HTTP/1.1 200"));

    let revoked_transport = StreamableHttpClientTransport::from_config(
        StreamableHttpClientTransportConfig::with_uri(mcp_url)
            .auth_header(refreshed_access.clone()),
    );
    assert!(
        ClientConfig::default()
            .serve(revoked_transport)
            .await
            .is_err()
    );

    // 10. Request log records only timestamp, method, path, status — no query params or secrets.
    let log_path = data_dir.join("requests.log");
    #[cfg(unix)]
    {
        let log_meta = fs::metadata(&log_path).unwrap();
        assert_eq!(log_meta.permissions().mode() & 0o777, 0o600);
    }
    let log_contents = fs::read_to_string(&log_path).unwrap();
    assert!(log_contents.contains("POST /mcp 401"));
    assert!(log_contents.contains("GET /.well-known/oauth-protected-resource/mcp 200"));
    assert!(log_contents.contains("POST /oauth/register 201"));
    assert!(log_contents.contains("GET /oauth/authorize 200"));
    assert!(log_contents.contains("POST /oauth/token 200"));
    assert!(log_contents.contains("POST /oauth/revoke 200"));
    for secret in [
        secret_state,
        code.as_str(),
        client_secret.as_str(),
        access_token.as_str(),
        refresh_token.as_str(),
        refreshed_access.as_str(),
        verifier,
    ] {
        assert!(
            !log_contents.contains(secret),
            "requests.log leaked sensitive value"
        );
    }

    server.shutdown();
    fs::remove_dir_all(test_root).unwrap();
}

#[tokio::test]
#[ignore = "requires an outbound SSH connection to localhost.run"]
async fn hosted_tunnel_supports_gemini_oauth_discovery_dcr_pkce_mcp_refresh_and_revoke() {
    use share_file_mcp_lib::tunnel::TunnelManager;

    let test_root = std::env::temp_dir().join(format!(
        "share-file-mcp-public-oauth-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let shared_folder = test_root.join("shared");
    let data_dir = test_root.join("data");
    fs::create_dir_all(&shared_folder).unwrap();
    fs::write(
        shared_folder.join("remote-oauth.txt"),
        "public https oauth works",
    )
    .unwrap();

    let authorized_directories =
        AuthorizedDirectories::load(test_root.join("settings.json")).unwrap();
    authorized_directories.add(&shared_folder).unwrap();

    keyring::set_default_credential_builder(keyring::mock::default_credential_builder());
    let access_key = AccessKeyManager::load().unwrap();
    let allowed_hosts = RemoteHostAllowlist::default();
    let oauth = OAuthManager::load(&data_dir).unwrap();
    let server = mcp::start_with_oauth(
        access_key.state(),
        authorized_directories,
        allowed_hosts.clone(),
        oauth,
    )
    .unwrap();
    let tunnel = TunnelManager::new(
        test_root.join("Application Support"),
        server.local_port(),
        allowed_hosts,
    );

    let result = async {
        let status = tunnel.start_hosted()?;
        let mcp_url = status.endpoint.ok_or("missing tunnel endpoint")?;
        let base = mcp_url
            .strip_suffix("/mcp")
            .ok_or("tunnel endpoint missing /mcp suffix")?
            .to_owned();

        // 1. Unauthenticated /mcp returns 401 pointing to path-scoped PRM over HTTPS.
        let (unauth_headers, _) = curl(&["-X", "POST", &mcp_url]);
        let status_line = unauth_headers.lines().next().unwrap_or_default();
        if !status_line.contains(" 401") {
            return Err(format!("expected 401 from /mcp, got: {unauth_headers}"));
        }
        let expected_prm = format!("{base}/.well-known/oauth-protected-resource/mcp");
        if !unauth_headers.contains(&format!("resource_metadata=\"{expected_prm}\"")) {
            return Err(format!("missing path-scoped PRM in 401: {unauth_headers}"));
        }

        // 2. Discover PRM (/.well-known/oauth-protected-resource/mcp) and AS metadata.
        let (prm_headers, prm_body) = curl(&[&expected_prm]);
        if !prm_headers
            .lines()
            .next()
            .unwrap_or_default()
            .contains(" 200")
        {
            return Err(format!("PRM failed: {prm_headers}"));
        }
        let prm: Value = serde_json::from_str(&prm_body).map_err(|e| e.to_string())?;
        assert_eq!(prm["resource"], mcp_url);

        let (as_headers, as_body) =
            curl(&[&format!("{base}/.well-known/oauth-authorization-server")]);
        if !as_headers
            .lines()
            .next()
            .unwrap_or_default()
            .contains(" 200")
        {
            return Err(format!("AS metadata failed: {as_headers}"));
        }
        let as_meta: Value = serde_json::from_str(&as_body).map_err(|e| e.to_string())?;
        assert_eq!(as_meta["issuer"], base);

        // 3. Dynamic Client Registration (default client_secret_basic + public none check).
        let redirect_uri =
            "https://oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp-live";
        let (_, pub_body) = curl(&[
            "-X",
            "POST",
            "-H",
            "Content-Type: application/json",
            "-d",
            &serde_json::json!({
                "redirect_uris": [redirect_uri],
                "token_endpoint_auth_method": "none"
            })
            .to_string(),
            &format!("{base}/oauth/register"),
        ]);
        let pub_reg: Value = serde_json::from_str(&pub_body).map_err(|e| e.to_string())?;
        assert!(pub_reg.get("client_secret").is_none());
        assert!(pub_reg.get("client_secret_expires_at").is_none());

        let (_, reg_body) = curl(&[
            "-X",
            "POST",
            "-H",
            "Content-Type: application/json",
            "-d",
            &serde_json::json!({
                "redirect_uris": [redirect_uri],
                "client_name": "Google"
            })
            .to_string(),
            &format!("{base}/oauth/register"),
        ]);
        let reg: Value = serde_json::from_str(&reg_body).map_err(|e| e.to_string())?;
        let client_id = reg["client_id"]
            .as_str()
            .ok_or("missing client_id")?
            .to_owned();
        let client_secret = reg["client_secret"]
            .as_str()
            .ok_or("missing client_secret")?
            .to_owned();

        // 4. User consent over public HTTPS tunnel.
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        let mut authorize_url = Url::parse(&format!("{base}/oauth/authorize")).unwrap();
        authorize_url
            .query_pairs_mut()
            .append_pair("response_type", "code")
            .append_pair("client_id", &client_id)
            .append_pair("redirect_uri", redirect_uri)
            .append_pair("state", "gemini-live-state")
            .append_pair("code_challenge", &challenge)
            .append_pair("code_challenge_method", "S256")
            .append_pair("scope", "mcp")
            .append_pair("resource", &mcp_url);
        let (_, consent_html) = curl(&[authorize_url.as_str()]);
        let consent_id = consent_html
            .split("name=\"consent_id\" value=\"")
            .nth(1)
            .and_then(|rest| rest.split('"').next())
            .ok_or("missing consent_id")?;
        let (approve_headers, _) = curl(&[
            "-X",
            "POST",
            "-d",
            &format!("consent_id={consent_id}&decision=approve"),
            &format!("{base}/oauth/authorize"),
        ]);
        let location = approve_headers
            .lines()
            .find_map(|line| {
                line.split_once(':')
                    .filter(|(name, _)| name.eq_ignore_ascii_case("location"))
                    .map(|(_, value)| value.trim())
            })
            .ok_or("missing redirect Location")?;
        let code = Url::parse(location)
            .map_err(|e| e.to_string())?
            .query_pairs()
            .find_map(|(k, v)| (k == "code").then(|| v.into_owned()))
            .ok_or("missing code")?;

        // 5. Token exchange via HTTP Basic over HTTPS.
        let basic = BASE64_STANDARD.encode(format!("{client_id}:{client_secret}"));
        let (_, tok_body) = curl(&[
            "-X",
            "POST",
            "-H",
            &format!("Authorization: Basic {basic}"),
            "--data-urlencode",
            "grant_type=authorization_code",
            "--data-urlencode",
            &format!("code={code}"),
            "--data-urlencode",
            &format!("redirect_uri={redirect_uri}"),
            "--data-urlencode",
            &format!("code_verifier={verifier}"),
            &format!("{base}/oauth/token"),
        ]);
        let tok: Value = serde_json::from_str(&tok_body).map_err(|e| e.to_string())?;
        let access_token = tok["access_token"]
            .as_str()
            .ok_or("missing access_token")?
            .to_owned();
        let refresh_token = tok["refresh_token"]
            .as_str()
            .ok_or("missing refresh_token")?
            .to_owned();

        // 6. MCP tool call over public HTTPS tunnel using OAuth access_token.
        let folder_path =
            normalize_verbatim_path(shared_folder.canonicalize().map_err(|e| e.to_string())?);
        let transport = StreamableHttpClientTransport::from_config(
            StreamableHttpClientTransportConfig::with_uri(mcp_url.clone())
                .auth_header(access_token),
        );
        let client = ClientConfig::default()
            .serve(transport)
            .await
            .map_err(|e| e.to_string())?;
        let read = client
            .call_tool(
                CallToolRequestParams::new("read_file").with_arguments(
                    serde_json::json!({
                        "path": folder_path.join("remote-oauth.txt").display().to_string()
                    })
                    .as_object()
                    .unwrap()
                    .clone(),
                ),
            )
            .await
            .map_err(|e| e.to_string())?;
        assert_eq!(
            read.content[0].as_text().unwrap().text,
            "public https oauth works"
        );
        client.cancel().await.map_err(|e| e.to_string())?;

        // 7. Refresh token & revoke over public HTTPS tunnel.
        let (_, ref_body) = curl(&[
            "-X",
            "POST",
            "-H",
            &format!("Authorization: Basic {basic}"),
            "--data-urlencode",
            "grant_type=refresh_token",
            "--data-urlencode",
            &format!("refresh_token={refresh_token}"),
            &format!("{base}/oauth/token"),
        ]);
        let refreshed: Value = serde_json::from_str(&ref_body).map_err(|e| e.to_string())?;
        let next_access = refreshed["access_token"]
            .as_str()
            .ok_or("missing refreshed access_token")?
            .to_owned();

        let (rev_headers, _) = curl(&[
            "-X",
            "POST",
            "-H",
            &format!("Authorization: Basic {basic}"),
            "--data-urlencode",
            &format!("token={refresh_token}"),
            &format!("{base}/oauth/revoke"),
        ]);
        if !rev_headers
            .lines()
            .next()
            .unwrap_or_default()
            .contains(" 200")
        {
            return Err(format!("revoke failed: {rev_headers}"));
        }
        let revoked_transport = StreamableHttpClientTransport::from_config(
            StreamableHttpClientTransportConfig::with_uri(mcp_url).auth_header(next_access),
        );
        if ClientConfig::default()
            .serve(revoked_transport)
            .await
            .is_ok()
        {
            return Err("revoked OAuth token remained valid".into());
        }
        Ok::<(), String>(())
    }
    .await;

    tunnel.stop();
    server.shutdown();
    fs::remove_dir_all(test_root).unwrap();
    result.unwrap();
}

#[tokio::test]
async fn oauth_client_listing_and_one_click_revocation_invalidate_mcp_bearer_and_refresh() {
    let test_root = std::env::temp_dir().join(format!(
        "share-file-mcp-oauth-admin-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let shared_folder = test_root.join("shared");
    let data_dir = test_root.join("data");
    fs::create_dir_all(&shared_folder).unwrap();
    fs::write(shared_folder.join("hello.txt"), "governance test").unwrap();

    let authorized_directories =
        AuthorizedDirectories::load(test_root.join("settings.json")).unwrap();
    authorized_directories.add(&shared_folder).unwrap();

    let access_key = AccessKeyState::new("local-test-access-key".into());
    let allowed_hosts = RemoteHostAllowlist::default();
    let oauth = OAuthManager::load(&data_dir).unwrap();
    let server = mcp::start_with_oauth(
        access_key,
        authorized_directories,
        allowed_hosts,
        oauth.clone(),
    )
    .unwrap();
    let base = format!("http://127.0.0.1:{}", server.local_port());
    let mcp_url = format!("{base}/mcp");
    let redirect_uri =
        "https://oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp-governance";

    // Register an idle client (0 active sessions) and an active client that completes PKCE.
    let (idle_headers, idle_body) = curl(&[
        "-X",
        "POST",
        "-H",
        "Content-Type: application/json",
        "-d",
        &serde_json::json!({
            "redirect_uris": [redirect_uri],
            "client_name": "Idle Client",
            "token_endpoint_auth_method": "none"
        })
        .to_string(),
        &format!("{base}/oauth/register"),
    ]);
    assert!(idle_headers.starts_with("HTTP/1.1 201"));
    let idle_reg: Value = serde_json::from_str(&idle_body).unwrap();
    let idle_client_id = idle_reg["client_id"].as_str().unwrap().to_owned();

    let (reg_headers, reg_body) = curl(&[
        "-X",
        "POST",
        "-H",
        "Content-Type: application/json",
        "-d",
        &serde_json::json!({
            "redirect_uris": [redirect_uri],
            "client_name": "Active Gemini Client"
        })
        .to_string(),
        &format!("{base}/oauth/register"),
    ]);
    assert!(reg_headers.starts_with("HTTP/1.1 201"));
    let reg: Value = serde_json::from_str(&reg_body).unwrap();
    let client_id = reg["client_id"].as_str().unwrap().to_owned();
    let client_secret = reg["client_secret"].as_str().unwrap().to_owned();

    let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    let mut authorize_url = Url::parse(&format!("{base}/oauth/authorize")).unwrap();
    authorize_url
        .query_pairs_mut()
        .append_pair("response_type", "code")
        .append_pair("client_id", &client_id)
        .append_pair("redirect_uri", redirect_uri)
        .append_pair("state", "governance-state")
        .append_pair("code_challenge", &challenge)
        .append_pair("code_challenge_method", "S256")
        .append_pair("scope", "mcp")
        .append_pair("resource", &mcp_url);
    let (consent_headers, consent_html) = curl(&[authorize_url.as_str()]);
    assert!(consent_headers.starts_with("HTTP/1.1 200"));
    let consent_id = consent_html
        .split("name=\"consent_id\" value=\"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .expect("consent_id hidden input must be present");

    let (approve_headers, _) = curl(&[
        "-X",
        "POST",
        "-d",
        &format!("consent_id={consent_id}&decision=approve"),
        &format!("{base}/oauth/authorize"),
    ]);
    assert!(approve_headers.starts_with("HTTP/1.1 303"));
    let location = approve_headers
        .lines()
        .find_map(|line| {
            line.split_once(':')
                .filter(|(name, _)| name.eq_ignore_ascii_case("location"))
                .map(|(_, value)| value.trim())
        })
        .expect("redirect Location header must be present");
    let code = Url::parse(location)
        .unwrap()
        .query_pairs()
        .find_map(|(k, v)| (k == "code").then(|| v.into_owned()))
        .expect("authorization code must be in redirect");

    let basic = BASE64_STANDARD.encode(format!("{client_id}:{client_secret}"));
    let (tok_headers, tok_body) = curl(&[
        "-X",
        "POST",
        "-H",
        &format!("Authorization: Basic {basic}"),
        "--data-urlencode",
        "grant_type=authorization_code",
        "--data-urlencode",
        &format!("code={code}"),
        "--data-urlencode",
        &format!("redirect_uri={redirect_uri}"),
        "--data-urlencode",
        &format!("code_verifier={verifier}"),
        &format!("{base}/oauth/token"),
    ]);
    assert!(
        tok_headers.starts_with("HTTP/1.1 200"),
        "{tok_headers}\n{tok_body}"
    );
    let tok: Value = serde_json::from_str(&tok_body).unwrap();
    let access_token = tok["access_token"].as_str().unwrap().to_owned();
    let refresh_token = tok["refresh_token"].as_str().unwrap().to_owned();

    // Verify list_clients reports active_sessions == 1 sorted ahead of idle client.
    let clients = oauth.list_clients();
    assert_eq!(clients.len(), 2);
    assert_eq!(clients[0].client_id, client_id);
    assert_eq!(clients[0].client_name, "Active Gemini Client");
    assert_eq!(clients[0].redirect_uris, vec![redirect_uri.to_owned()]);
    assert_eq!(clients[0].active_sessions, 1);
    assert!(clients[0].last_expires_at.is_some());
    assert_eq!(clients[1].client_id, idle_client_id);
    assert_eq!(clients[1].active_sessions, 0);
    assert_eq!(clients[1].last_expires_at, None);

    // Bearer access token works against /mcp prior to revocation.
    let (pre_mcp_headers, _) = curl(&[
        "-X",
        "POST",
        "-H",
        &format!("Authorization: Bearer {access_token}"),
        "-H",
        "Content-Type: application/json",
        "-H",
        "Accept: application/json, text/event-stream",
        "-d",
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"Google-Gemini","version":"1.0"}}}"#,
        &mcp_url,
    ]);
    assert!(
        pre_mcp_headers.starts_with("HTTP/1.1 200"),
        "{pre_mcp_headers}"
    );

    // One-click revoke_client immediately invalidates /mcp Bearer access and /oauth/token refresh.
    assert!(oauth.revoke_client(&client_id).unwrap());
    assert!(!oauth.revoke_client(&client_id).unwrap());

    let after_revoke = oauth.list_clients();
    assert_eq!(after_revoke.len(), 1);
    assert_eq!(after_revoke[0].client_id, idle_client_id);

    let (post_mcp_headers, _) = curl(&[
        "-X",
        "POST",
        "-H",
        &format!("Authorization: Bearer {access_token}"),
        "-H",
        "Content-Type: application/json",
        "-H",
        "Accept: application/json, text/event-stream",
        "-d",
        r#"{"jsonrpc":"2.0","id":2,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"Google-Gemini","version":"1.0"}}}"#,
        &mcp_url,
    ]);
    assert!(
        post_mcp_headers.starts_with("HTTP/1.1 401"),
        "expected 401 after revoke_client, got: {post_mcp_headers}"
    );

    let (ref_headers, ref_body) = curl(&[
        "-X",
        "POST",
        "-H",
        &format!("Authorization: Basic {basic}"),
        "--data-urlencode",
        "grant_type=refresh_token",
        "--data-urlencode",
        &format!("refresh_token={refresh_token}"),
        &format!("{base}/oauth/token"),
    ]);
    assert!(
        !ref_headers.starts_with("HTTP/1.1 200"),
        "expected refresh to fail after revoke_client, got: {ref_headers}\n{ref_body}"
    );
    let ref_err: Value = serde_json::from_str(&ref_body).unwrap();
    assert_eq!(ref_err["error"], "invalid_client");

    assert_eq!(oauth.revoke_all_clients().unwrap(), 1);
    assert!(oauth.list_clients().is_empty());

    server.shutdown();
    fs::remove_dir_all(test_root).unwrap();
}

#[tokio::test]
async fn multi_cloud_chatgpt_claude_vertex_loopback_oidc_rfc9207_scope_and_sumi_consent() {
    let test_root = std::env::temp_dir().join(format!(
        "share-file-mcp-multi-cloud-oauth-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let specs_folder = test_root.join("Specs");
    let data_dir = test_root.join("data");
    fs::create_dir_all(&specs_folder).unwrap();
    fs::create_dir_all(&data_dir).unwrap();
    fs::write(specs_folder.join("roadmap.md"), "multi-cloud mcp ready").unwrap();

    // Put settings.json inside data_dir (matching app_data_dir in production) so consent_page reads it.
    let authorized_directories =
        AuthorizedDirectories::load(data_dir.join("settings.json")).unwrap();
    authorized_directories.add(&specs_folder).unwrap();
    authorized_directories.set_read_only(true).unwrap();

    let access_key = AccessKeyState::new("multi-cloud-test-access-key".into());
    let allowed_hosts = RemoteHostAllowlist::default();
    let oauth = OAuthManager::load(&data_dir).unwrap();
    let server = mcp::start_with_oauth(
        access_key,
        authorized_directories.clone(),
        allowed_hosts,
        oauth,
    )
    .unwrap();
    let base = format!("http://127.0.0.1:{}", server.local_port());
    let mcp_url = format!("{base}/mcp");
    let canonical_specs = normalize_verbatim_path(specs_folder.canonicalize().unwrap());

    // 1. Both OAuth AS metadata and OIDC discovery (/.well-known/openid-configuration) resolve
    //    and advertise RFC 9207 `authorization_response_iss_parameter_supported: true`.
    for discovery_path in [
        "/.well-known/oauth-authorization-server",
        "/.well-known/openid-configuration",
    ] {
        let (headers, body) = curl(&[&format!("{base}{discovery_path}")]);
        assert!(
            headers.starts_with("HTTP/1.1 200"),
            "{discovery_path}: {headers}"
        );
        let meta: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(meta["issuer"], base);
        assert_eq!(meta["authorization_response_iss_parameter_supported"], true);
    }

    // 2. Untrusted external redirect URIs and spoofed subdomains must still be rejected by DCR.
    for rejected_redirect in [
        "https://attacker.example/oauth/callback",
        "https://chatgpt.com.attacker.example/connector_platform_oauth_redirect",
        "http://claude.ai/api/mcp/auth_callback",
    ] {
        let (bad_headers, _) = curl(&[
            "-X",
            "POST",
            "-H",
            "Content-Type: application/json",
            "-d",
            &serde_json::json!({
                "redirect_uris": [rejected_redirect],
                "client_name": "Untrusted"
            })
            .to_string(),
            &format!("{base}/oauth/register"),
        ]);
        assert!(
            bad_headers.starts_with("HTTP/1.1 400"),
            "expected 400 for {rejected_redirect}, got: {bad_headers}"
        );
    }

    // 3. Exercise full DCR + Consent + RFC 9207 `iss` + PKCE + Streamable HTTP MCP tool calls
    //    across ChatGPT, Claude, Vertex AI, and Loopback clients.
    struct ProviderCase<'a> {
        client_name: &'a str,
        redirect_uri: &'a str,
        expected_host: &'a str,
        auth_method: &'a str,
        scope: Option<&'a str>,
        resource: Option<String>,
        read_only: bool,
    }

    let cases = [
        ProviderCase {
            client_name: "ChatGPT Connector",
            redirect_uri: "https://chatgpt.com/connector_platform_oauth_redirect",
            expected_host: "chatgpt.com",
            auth_method: "client_secret_basic",
            scope: Some("mcp offline_access"),
            resource: Some(format!("{mcp_url}/")),
            read_only: true,
        },
        ProviderCase {
            client_name: "Claude Integration",
            redirect_uri: "https://claude.ai/api/mcp/auth_callback",
            expected_host: "claude.ai",
            auth_method: "client_secret_post",
            scope: Some("mcp offline_access"),
            resource: Some(base.clone()),
            read_only: false,
        },
        ProviderCase {
            client_name: "Vertex AI Agent",
            redirect_uri: "https://vertexaisearch.cloud.google.com/oauth-redirect",
            expected_host: "vertexaisearch.cloud.google.com",
            auth_method: "client_secret_basic",
            scope: None,
            resource: Some(mcp_url.clone()),
            read_only: true,
        },
        ProviderCase {
            client_name: "Local MCP Inspector",
            redirect_uri: "http://127.0.0.1:6274/oauth/callback",
            expected_host: "127.0.0.1",
            auth_method: "none",
            scope: Some("mcp"),
            resource: None,
            read_only: false,
        },
    ];

    let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));

    for (idx, case) in cases.iter().enumerate() {
        authorized_directories
            .set_read_only(case.read_only)
            .unwrap();

        let (reg_headers, reg_body) = curl(&[
            "-X",
            "POST",
            "-H",
            "Content-Type: application/json",
            "-d",
            &serde_json::json!({
                "redirect_uris": [case.redirect_uri],
                "client_name": case.client_name,
                "token_endpoint_auth_method": case.auth_method
            })
            .to_string(),
            &format!("{base}/oauth/register"),
        ]);
        assert!(
            reg_headers.starts_with("HTTP/1.1 201"),
            "DCR failed for {}: {reg_headers}\n{reg_body}",
            case.client_name
        );
        let reg: Value = serde_json::from_str(&reg_body).unwrap();
        let client_id = reg["client_id"].as_str().unwrap().to_owned();
        let client_secret = reg["client_secret"].as_str().map(str::to_owned);

        let state_val = format!("state-{idx}");
        let mut authorize_url = Url::parse(&format!("{base}/oauth/authorize")).unwrap();
        {
            let mut pairs = authorize_url.query_pairs_mut();
            pairs
                .append_pair("response_type", "code")
                .append_pair("client_id", &client_id)
                .append_pair("redirect_uri", case.redirect_uri)
                .append_pair("state", &state_val)
                .append_pair("code_challenge", &challenge)
                .append_pair("code_challenge_method", "S256");
            if let Some(scope) = case.scope {
                pairs.append_pair("scope", scope);
            }
            if let Some(resource) = case.resource.as_deref() {
                pairs.append_pair("resource", resource);
            }
        }

        let (consent_headers, consent_html) = curl(&[authorize_url.as_str()]);
        assert!(
            consent_headers.starts_with("HTTP/1.1 200"),
            "authorize GET failed for {}: {consent_headers}",
            case.client_name
        );
        let lower_headers = consent_headers.to_ascii_lowercase();
        assert!(lower_headers.contains("cache-control: no-store"));
        assert!(lower_headers.contains("x-frame-options: deny"));
        let expected_origin = Url::parse(case.redirect_uri)
            .unwrap()
            .origin()
            .ascii_serialization();
        let expected_csp = format!(
            "content-security-policy: default-src 'none'; style-src 'unsafe-inline'; form-action 'self' {expected_origin}"
        );
        assert!(
            lower_headers.contains(&expected_csp),
            "missing strict CSP header with callback origin ({expected_csp}): {consent_headers}"
        );

        // Verify Tw93 Sumi consent page transparency details.
        assert!(consent_html.contains("#FAF9F5"));
        assert!(consent_html.contains("#1A1D21"));
        assert!(consent_html.contains(case.client_name));
        assert!(consent_html.contains(case.expected_host));
        assert!(consent_html.contains("Specs"));
        assert!(consent_html.contains("允许访问"));
        if case.read_only {
            assert!(consent_html.contains("只读访问：仅允许浏览、读取和搜索"));
        } else {
            assert!(consent_html.contains("读写访问：允许读取、搜索、创建、修改及移入废纸篓"));
        }

        let consent_id = consent_html
            .split("name=\"consent_id\" value=\"")
            .nth(1)
            .and_then(|rest| rest.split('"').next())
            .expect("consent_id hidden input must be present");

        let (approve_headers, _) = curl(&[
            "-X",
            "POST",
            "-d",
            &format!("consent_id={consent_id}&decision=approve"),
            &format!("{base}/oauth/authorize"),
        ]);
        assert!(approve_headers.starts_with("HTTP/1.1 303"));
        let location = approve_headers
            .lines()
            .find_map(|line| {
                line.split_once(':')
                    .filter(|(name, _)| name.eq_ignore_ascii_case("location"))
                    .map(|(_, value)| value.trim())
            })
            .expect("redirect Location header must be present");
        let callback = Url::parse(location).unwrap();
        let code = callback
            .query_pairs()
            .find_map(|(k, v)| (k == "code").then(|| v.into_owned()))
            .expect("authorization code must be in redirect");
        let returned_iss = callback
            .query_pairs()
            .find_map(|(k, v)| (k == "iss").then(|| v.into_owned()))
            .expect("RFC 9207 iss must be in approve redirect");
        assert_eq!(returned_iss, base);

        let (tok_headers, tok_body) = match case.auth_method {
            "client_secret_basic" => {
                let secret = client_secret.as_deref().unwrap();
                let basic = BASE64_STANDARD.encode(format!("{client_id}:{secret}"));
                curl(&[
                    "-X",
                    "POST",
                    "-H",
                    &format!("Authorization: Basic {basic}"),
                    "--data-urlencode",
                    "grant_type=authorization_code",
                    "--data-urlencode",
                    &format!("code={code}"),
                    "--data-urlencode",
                    &format!("redirect_uri={}", case.redirect_uri),
                    "--data-urlencode",
                    &format!("code_verifier={verifier}"),
                    &format!("{base}/oauth/token"),
                ])
            }
            "client_secret_post" => {
                let secret = client_secret.as_deref().unwrap();
                curl(&[
                    "-X",
                    "POST",
                    "--data-urlencode",
                    "grant_type=authorization_code",
                    "--data-urlencode",
                    &format!("client_id={client_id}"),
                    "--data-urlencode",
                    &format!("client_secret={secret}"),
                    "--data-urlencode",
                    &format!("code={code}"),
                    "--data-urlencode",
                    &format!("redirect_uri={}", case.redirect_uri),
                    "--data-urlencode",
                    &format!("code_verifier={verifier}"),
                    &format!("{base}/oauth/token"),
                ])
            }
            "none" => curl(&[
                "-X",
                "POST",
                "--data-urlencode",
                "grant_type=authorization_code",
                "--data-urlencode",
                &format!("client_id={client_id}"),
                "--data-urlencode",
                &format!("code={code}"),
                "--data-urlencode",
                &format!("redirect_uri={}", case.redirect_uri),
                "--data-urlencode",
                &format!("code_verifier={verifier}"),
                &format!("{base}/oauth/token"),
            ]),
            other => unreachable!("unexpected auth method {other}"),
        };
        assert!(
            tok_headers.starts_with("HTTP/1.1 200"),
            "token exchange failed for {}: {tok_headers}\n{tok_body}",
            case.client_name
        );
        let tok: Value = serde_json::from_str(&tok_body).unwrap();
        let expected_scope = case.scope.unwrap_or("mcp");
        assert_eq!(tok["scope"], expected_scope);
        let access_token = tok["access_token"].as_str().unwrap().to_owned();

        let transport = StreamableHttpClientTransport::from_config(
            StreamableHttpClientTransportConfig::with_uri(mcp_url.clone())
                .auth_header(access_token),
        );
        let client = ClientConfig::default().serve(transport).await.unwrap();
        let read = client
            .call_tool(
                CallToolRequestParams::new("read_file").with_arguments(
                    serde_json::json!({
                        "path": canonical_specs.join("roadmap.md").display().to_string()
                    })
                    .as_object()
                    .unwrap()
                    .clone(),
                ),
            )
            .await
            .unwrap();
        assert_eq!(
            read.content[0].as_text().unwrap().text,
            "multi-cloud mcp ready"
        );
        client.cancel().await.unwrap();
    }

    // 4. Verify deny redirect ALSO carries RFC 9207 `iss` and empty authorized folder state renders cleanly.
    authorized_directories
        .remove(&canonical_specs.display().to_string())
        .unwrap();
    let (_, deny_reg_body) = curl(&[
        "-X",
        "POST",
        "-H",
        "Content-Type: application/json",
        "-d",
        &serde_json::json!({
            "redirect_uris": ["https://chatgpt.com/connector_platform_oauth_redirect"],
            "client_name": "ChatGPT Deny Check",
            "token_endpoint_auth_method": "none"
        })
        .to_string(),
        &format!("{base}/oauth/register"),
    ]);
    let deny_reg: Value = serde_json::from_str(&deny_reg_body).unwrap();
    let deny_client_id = deny_reg["client_id"].as_str().unwrap();
    let mut deny_authorize_url = Url::parse(&format!("{base}/oauth/authorize")).unwrap();
    deny_authorize_url
        .query_pairs_mut()
        .append_pair("response_type", "code")
        .append_pair("client_id", deny_client_id)
        .append_pair(
            "redirect_uri",
            "https://chatgpt.com/connector_platform_oauth_redirect",
        )
        .append_pair("state", "deny-state")
        .append_pair("code_challenge", &challenge)
        .append_pair("code_challenge_method", "S256");
    let (_, empty_consent_html) = curl(&[deny_authorize_url.as_str()]);
    assert!(empty_consent_html.contains("当前尚未添加授权文件夹"));
    let deny_consent_id = empty_consent_html
        .split("name=\"consent_id\" value=\"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .unwrap();
    let (deny_headers, _) = curl(&[
        "-X",
        "POST",
        "-d",
        &format!("consent_id={deny_consent_id}&decision=deny"),
        &format!("{base}/oauth/authorize"),
    ]);
    assert!(deny_headers.starts_with("HTTP/1.1 303"));
    let deny_location = deny_headers
        .lines()
        .find_map(|line| {
            line.split_once(':')
                .filter(|(name, _)| name.eq_ignore_ascii_case("location"))
                .map(|(_, value)| value.trim())
        })
        .unwrap();
    let deny_callback = Url::parse(deny_location).unwrap();
    assert_eq!(
        deny_callback
            .query_pairs()
            .find_map(|(k, v)| (k == "error").then(|| v.into_owned()))
            .as_deref(),
        Some("access_denied")
    );
    assert_eq!(
        deny_callback
            .query_pairs()
            .find_map(|(k, v)| (k == "iss").then(|| v.into_owned()))
            .as_deref(),
        Some(base.as_str())
    );

    // 5. Reject unknown scopes on /oauth/authorize.
    let mut bad_scope_url = Url::parse(&format!("{base}/oauth/authorize")).unwrap();
    bad_scope_url
        .query_pairs_mut()
        .append_pair("response_type", "code")
        .append_pair("client_id", deny_client_id)
        .append_pair(
            "redirect_uri",
            "https://chatgpt.com/connector_platform_oauth_redirect",
        )
        .append_pair("state", "bad-scope-state")
        .append_pair("code_challenge", &challenge)
        .append_pair("code_challenge_method", "S256")
        .append_pair("scope", "mcp admin");
    let (bad_scope_headers, _) = curl(&[bad_scope_url.as_str()]);
    assert!(bad_scope_headers.starts_with("HTTP/1.1 400"));

    server.shutdown();
    fs::remove_dir_all(test_root).unwrap();
}
