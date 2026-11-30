use crate::error::{Result, SplunkError};
use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::Duration;
use tokio_tungstenite::{connect_async, tungstenite::Message};
use url::Url;

const LOGIN_TIMEOUT: Duration = Duration::from_secs(300);
const COOKIE_POLL_INTERVAL: Duration = Duration::from_secs(2);
const COMMAND_TIMEOUT: Duration = Duration::from_secs(15);
// A browser-side export runs the whole search synchronously inside
// Runtime.evaluate, so it needs far longer than a normal CDP call.
const SEARCH_EVALUATE_TIMEOUT: Duration = Duration::from_secs(300);
struct CdpConnection {
    websocket: tokio_tungstenite::WebSocketStream<
        tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
    >,
    next_id: u64,
}

impl CdpConnection {
    async fn connect(websocket_url: &str) -> Result<Self> {
        let (websocket, _) = connect_async(websocket_url).await.map_err(|e| {
            SplunkError::Config(format!("could not connect to local Chrome DevTools: {e}"))
        })?;
        Ok(Self {
            websocket,
            next_id: 1,
        })
    }

    async fn command(&mut self, method: &str, params: Value) -> Result<Value> {
        self.command_with_timeout(method, params, COMMAND_TIMEOUT)
            .await
    }

    async fn command_with_timeout(
        &mut self,
        method: &str,
        params: Value,
        timeout: Duration,
    ) -> Result<Value> {
        let id = self.next_id;
        self.next_id += 1;
        let request = json!({"id": id, "method": method, "params": params});
        self.websocket
            .send(Message::Text(request.to_string().into()))
            .await
            .map_err(|e| SplunkError::Config(format!("Chrome DevTools request failed: {e}")))?;

        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Err(SplunkError::Config(
                    "timed out waiting for Chrome DevTools response".into(),
                ));
            }
            let next_message = tokio::time::timeout(remaining, self.websocket.next())
                .await
                .map_err(|_| {
                    SplunkError::Config("timed out waiting for Chrome DevTools response".into())
                })?;
            let Some(message) = next_message else {
                break;
            };
            let message = message.map_err(|e| {
                SplunkError::Config(format!("Chrome DevTools connection failed: {e}"))
            })?;
            let Message::Text(text) = message else {
                continue;
            };
            let response: Value = serde_json::from_str(&text)
                .map_err(|_| SplunkError::Config("invalid response from Chrome DevTools".into()))?;
            if response.get("id").and_then(Value::as_u64) != Some(id) {
                continue;
            }
            if let Some(error) = response.get("error") {
                return Err(SplunkError::Config(format!(
                    "Chrome DevTools rejected {method}: {}",
                    error
                        .get("message")
                        .and_then(Value::as_str)
                        .unwrap_or("unknown protocol error")
                )));
            }
            return Ok(response.get("result").cloned().unwrap_or(Value::Null));
        }
        Err(SplunkError::Config(
            "Chrome DevTools connection closed unexpectedly".into(),
        ))
    }
}

/// Open or reuse the CLI-managed Chrome profile and return an authenticated
/// cookie header after the user signs in. No cookie values are persisted by the CLI.
pub async fn open_login_and_wait(
    base_url: &str,
    profile: &str,
    previous_auth: Option<(&str, &str)>,
    will_retry: bool,
) -> Result<(String, String)> {
    validate_splunk_url(base_url)?;
    let user_data_dir = chrome_profile_dir(profile)?;
    ensure_chrome_running(&user_data_dir, base_url).await?;
    let mut cdp = connect_to_splunk_page(&user_data_dir, base_url).await?;
    cdp.command("Network.enable", json!({})).await?;
    if let Some(auth) = cookies_for_host(&mut cdp, base_url).await?
        && previous_auth.is_none_or(|(cookie, _)| session_changed(cookie, &auth.0))
    {
        return Ok(auth);
    }

    let login_url = format!("{}/en-GB/account/login", base_url.trim_end_matches('/'));
    cdp.command("Page.navigate", json!({"url": login_url}))
        .await?;
    eprintln!(
        "A dedicated Chrome window is open for Splunk sign-in. The CLI will continue automatically after sign-in."
    );

    let origin = splunk_origin(base_url)?;
    let deadline = tokio::time::Instant::now() + LOGIN_TIMEOUT;
    loop {
        if let Some(auth) = cookies_for_host(&mut cdp, base_url)
            .await?
            .filter(|auth| previous_auth.is_none_or(|(cookie, _)| session_changed(cookie, &auth.0)))
            && page_is_settled_on_splunk(&mut cdp, &origin).await
        {
            eprintln!(
                "{}",
                if will_retry {
                    "Splunk sign-in detected; retrying the request once."
                } else {
                    "Splunk sign-in detected; continuing."
                }
            );
            return Ok(auth);
        }

        if tokio::time::Instant::now() >= deadline {
            return Err(SplunkError::Config(
                "timed out waiting for Splunk sign-in in the CLI Chrome window".into(),
            ));
        }
        tokio::time::sleep(COOKIE_POLL_INTERVAL).await;
    }
}

/// Wait until the dedicated window has finished signing in before a search runs.
/// Splunk rotates its session cookie values on each request, so the cookie
/// itself is not compared across polls. Instead, "finished" means a session
/// cookie exists and the page has loaded away from the sign-in page.
async fn wait_for_signed_in_session(
    cdp: &mut CdpConnection,
    base_url: &str,
) -> Result<(String, String)> {
    let origin = splunk_origin(base_url)?;
    let deadline = tokio::time::Instant::now() + LOGIN_TIMEOUT;
    let mut announced = false;
    let mut recovered = false;
    loop {
        if let Some(auth) = cookies_for_host(cdp, base_url).await?
            && page_is_settled_on_splunk(cdp, &origin).await
        {
            return Ok(auth);
        }
        // An opaque or error document can never become usable on its own, so
        // send the window back to Splunk once rather than waiting out the timeout.
        if !recovered
            && let Some(state) = page_state(cdp).await
            && needs_recovery_navigation(&state, &origin)
        {
            recovered = true;
            cdp.command("Page.navigate", json!({"url": base_url}))
                .await?;
        }
        if !announced {
            eprintln!("Waiting for Splunk sign-in in the CLI Chrome window to finish...");
            announced = true;
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(SplunkError::Config(
                "timed out waiting for Splunk sign-in in the CLI Chrome window".into(),
            ));
        }
        tokio::time::sleep(COOKIE_POLL_INTERVAL).await;
    }
}

/// Probe the current document. Reports its origin, load state, and whether
/// Chrome allows reading cookies. Reading `document.cookie` is the same access
/// the search needs, so a denial here means the search would fail too.
const PAGE_STATE_EXPRESSION: &str = "(() => { let cookieAccess = true; try { void document.cookie; } catch (_) { cookieAccess = false; } return JSON.stringify({ origin: location.origin, path: location.pathname, ready: document.readyState, cookieAccess }); })()";

/// The probe's JSON state, or `None` when the page cannot be evaluated.
async fn page_state(cdp: &mut CdpConnection) -> Option<Value> {
    let result = cdp
        .command(
            "Runtime.evaluate",
            json!({"expression": PAGE_STATE_EXPRESSION, "returnByValue": true}),
        )
        .await
        .ok()?;
    let raw = result
        .get("result")
        .and_then(|remote| remote.get("value"))
        .and_then(Value::as_str)?;
    serde_json::from_str(raw).ok()
}

/// True when the page is usable on the Splunk origin and is not on the sign-in
/// page. A navigation in progress, an opaque page, or an error page counts as
/// not settled, not as an error.
async fn page_is_settled_on_splunk(cdp: &mut CdpConnection, origin: &str) -> bool {
    let Some(state) = page_state(cdp).await else {
        return false;
    };
    page_is_usable(&state, origin)
        && state
            .get("path")
            .and_then(Value::as_str)
            .is_some_and(is_finished_signin_path)
}

/// Describe a thrown exception from Runtime.evaluate, truncated, for the error message.
fn evaluation_exception(result: &Value) -> String {
    let description = result
        .get("exceptionDetails")
        .and_then(|details| details.get("exception"))
        .and_then(|exception| exception.get("description"))
        .and_then(Value::as_str)
        .or_else(|| {
            result
                .get("exceptionDetails")
                .and_then(|details| details.get("text"))
                .and_then(Value::as_str)
        });
    match description {
        Some(text) => format!(": {}", text.chars().take(200).collect::<String>()),
        None => String::new(),
    }
}

/// A loaded page path counts as signed in when it is not the sign-in page.
fn is_finished_signin_path(path: &str) -> bool {
    !path.is_empty() && !path.contains("/account/login")
}

/// Evaluate the browser-side search. If the page navigates during the search
/// (for example a sign-in redirect), re-attach to the Splunk page and retry once.
async fn evaluate_search(
    cdp: &mut CdpConnection,
    user_data_dir: &std::path::Path,
    base_url: &str,
    expression: &str,
) -> Result<Value> {
    let params = json!({"expression": expression, "awaitPromise": true, "returnByValue": true});
    let first = cdp
        .command_with_timeout("Runtime.evaluate", params.clone(), SEARCH_EVALUATE_TIMEOUT)
        .await;
    let retry = match &first {
        Err(SplunkError::Config(message)) => is_navigation_interruption(message),
        Ok(result) => is_transient_page_failure(result),
        Err(_) => false,
    };
    if !retry {
        return first;
    }
    *cdp = connect_to_splunk_page(user_data_dir, base_url).await?;
    cdp.command("Network.enable", json!({})).await?;
    wait_for_signed_in_session(cdp, base_url).await?;
    cdp.command_with_timeout("Runtime.evaluate", params, SEARCH_EVALUATE_TIMEOUT)
        .await
}

fn is_navigation_interruption(message: &str) -> bool {
    message.contains("navigated or closed") || message.contains("location shut down")
}

/// A page can fail while the window is settling: the in-page export fetch
/// rejects with "Failed to fetch", or the document is opaque (a blank or error
/// page, or a navigation in flight) and Chrome denies `document.cookie`. Such a
/// result carries no search response and is worth one retry after re-attaching.
fn is_transient_page_failure(result: &Value) -> bool {
    result
        .get("result")
        .and_then(|remote| remote.get("value"))
        .is_none()
        && {
            let description = evaluation_exception(result);
            description.contains("Failed to fetch")
                || description.contains("Access is denied for this document")
        }
}

/// The origin (scheme, host, port) of the configured Splunk base URL.
fn splunk_origin(base_url: &str) -> Result<String> {
    Url::parse(base_url)
        .map(|url| url.origin().ascii_serialization())
        .map_err(|_| SplunkError::Config("invalid configured Splunk base URL".into()))
}

/// Pick the first DevTools page whose origin is exactly the Splunk origin.
/// Matching on host alone would also select `http`, other-port, and blank or
/// error pages whose documents cannot read cookies.
fn select_splunk_target(targets: &[Value], origin: &str) -> Option<String> {
    targets
        .iter()
        .find(|target| {
            target.get("type").and_then(Value::as_str) == Some("page")
                && target
                    .get("url")
                    .and_then(Value::as_str)
                    .and_then(|url| Url::parse(url).ok())
                    .is_some_and(|url| url.origin().ascii_serialization() == origin)
        })
        .and_then(|target| target.get("id").and_then(Value::as_str))
        .map(str::to_owned)
}

/// Document state reported by the page probe. The page is usable when it has
/// finished loading on the Splunk origin and Chrome lets us read its cookies.
fn page_is_usable(state: &Value, origin: &str) -> bool {
    state.get("origin").and_then(Value::as_str) == Some(origin)
        && state.get("ready").and_then(Value::as_str) == Some("complete")
        && state.get("cookieAccess").and_then(Value::as_bool) == Some(true)
}

/// A loaded document that denies cookie access is an opaque or error page that
/// will not recover by itself, so it is navigated back once. A page on another
/// origin is left alone: it may be a live identity-provider sign-in.
fn needs_recovery_navigation(state: &Value, origin: &str) -> bool {
    let loaded = state.get("ready").and_then(Value::as_str) == Some("complete");
    let cookies_denied = state.get("cookieAccess").and_then(Value::as_bool) == Some(false);
    let page_origin = state
        .get("origin")
        .and_then(Value::as_str)
        .unwrap_or_default();
    loaded && cookies_denied && (page_origin == "null" || page_origin == origin)
}

/// Run an export search inside the authenticated Chrome origin so Chrome
/// supplies the session cookies and browser-origin headers itself.
#[cfg(target_os = "macos")]
pub async fn run_oneshot_search(
    base_url: &str,
    profile: &str,
    search: &str,
    earliest_time: &str,
    latest_time: &str,
    count: i64,
) -> Result<String> {
    validate_splunk_url(base_url)?;
    let user_data_dir = chrome_profile_dir(profile)?;
    ensure_chrome_running(&user_data_dir, base_url).await?;
    let mut cdp = connect_to_splunk_page(&user_data_dir, base_url).await?;
    cdp.command("Network.enable", json!({})).await?;
    let (_, form_key) = wait_for_signed_in_session(&mut cdp, base_url).await?;
    let form = [
        ("search", search),
        ("output_mode", "json"),
        ("earliest_time", earliest_time),
        ("latest_time", latest_time),
    ];
    let mut body = form
        .iter()
        .map(|(key, value)| {
            format!(
                "{}={}",
                urlencoding::encode(key),
                urlencoding::encode(value)
            )
        })
        .collect::<Vec<_>>()
        .join("&");
    body.push_str(&format!(
        "&count={}",
        urlencoding::encode(&count.to_string())
    ));
    let url = splunk_export_url(base_url);
    let expression = format!(
        "(async () => {{ const csrf = document.cookie.split(';').map(v => v.trim()).find(v => v.startsWith('splunkweb_csrf_token_8000='))?.split('=').slice(1).join('='); const expected = {}; const response = await fetch({}, {{ method: 'POST', credentials: 'include', headers: {{ 'Content-Type': 'application/x-www-form-urlencoded', 'x-splunk-form-key': expected, 'X-Requested-With': 'XMLHttpRequest', 'Accept': 'application/json' }}, body: {} }}); return JSON.stringify({{ status: response.status, url: response.url, body: await response.text(), csrfMatches: csrf === expected, csrfCookieReadable: Boolean(csrf) }}); }})()",
        serde_json::to_string(&form_key)?,
        serde_json::to_string(&url)?,
        serde_json::to_string(&body)?
    );
    let result = evaluate_search(&mut cdp, &user_data_dir, base_url, &expression).await?;
    let Some(value) = result
        .get("result")
        .and_then(|remote| remote.get("value"))
        .and_then(Value::as_str)
    else {
        return Err(SplunkError::Config(format!(
            "Chrome did not return the Splunk search response{}",
            evaluation_exception(&result)
        )));
    };
    let response: Value = serde_json::from_str(value)
        .map_err(|_| SplunkError::Config("invalid response envelope from Chrome".into()))?;
    let status = response
        .get("status")
        .and_then(Value::as_u64)
        .unwrap_or_default();
    let response_url = response
        .get("url")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if response_url.contains("/account/login") || matches!(status, 401 | 403) {
        let response_body = response
            .get("body")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let diagnostic = safe_auth_diagnostic(response_body);
        let diagnostic = if diagnostic.contains("CSRF") {
            format!(
                "{diagnostic}; browser csrf readable={}, matches CDP cookie={}",
                response
                    .get("csrfCookieReadable")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                response
                    .get("csrfMatches")
                    .and_then(Value::as_bool)
                    .unwrap_or(false)
            )
        } else {
            diagnostic
        };
        if !response_url.contains("/account/login") && matches!(status, 401 | 403) {
            return Err(SplunkError::RequestFailed {
                status: status as u16,
                message: diagnostic,
            });
        }
        return Err(SplunkError::SessionExpired {
            message: format!(
                "browser-side export request reached {} (HTTP {}): {}",
                Url::parse(response_url)
                    .ok()
                    .map(|url| url.path().to_owned())
                    .unwrap_or_default(),
                status,
                diagnostic
            ),
        });
    }
    let response_body = response
        .get("body")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if !(200..300).contains(&status) {
        return Err(SplunkError::RequestFailed {
            status: status as u16,
            message: format!(
                "Splunk browser request failed; body omitted ({} bytes)",
                response_body.len()
            ),
        });
    }
    Ok(response_body.to_owned())
}

fn safe_auth_diagnostic(body: &str) -> String {
    if let Ok(parsed) = serde_json::from_str::<Value>(body)
        && let Some(messages) = parsed.get("messages").and_then(Value::as_array)
    {
        let text = messages
            .iter()
            .filter_map(|message| message.get("text").and_then(Value::as_str))
            .collect::<Vec<_>>()
            .join("; ");
        if !text.is_empty() {
            return text.chars().take(400).collect();
        }
    }
    format!("unstructured response body ({} bytes)", body.len())
}

#[cfg(not(target_os = "macos"))]
pub async fn run_oneshot_search(
    _base_url: &str,
    _profile: &str,
    _search: &str,
    _earliest_time: &str,
    _latest_time: &str,
    _count: i64,
) -> Result<String> {
    Err(SplunkError::Config(
        "Chrome DevTools authentication is currently supported only on macOS".into(),
    ))
}

#[cfg(target_os = "macos")]
fn validate_splunk_url(base_url: &str) -> Result<Url> {
    let url = Url::parse(base_url)
        .map_err(|_| SplunkError::Config("invalid configured Splunk base URL".into()))?;
    if url.scheme() != "https" || url.host_str().is_none() {
        return Err(SplunkError::Config(
            "Chrome DevTools authentication requires an HTTPS Splunk URL".into(),
        ));
    }
    Ok(url)
}

#[cfg(target_os = "macos")]
fn chrome_profile_dir(profile: &str) -> Result<PathBuf> {
    if profile.is_empty()
        || profile.contains('/')
        || profile.contains('\\')
        || profile == "."
        || profile == ".."
    {
        return Err(SplunkError::Config("invalid Chrome profile name".into()));
    }
    let config = crate::config::config_dir()?;
    let parent = config.join("chrome-cdp");
    std::fs::create_dir_all(&parent)?;
    let dir = parent.join(profile);
    std::fs::create_dir_all(&dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o700))?;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(dir)
}

#[cfg(target_os = "macos")]
async fn ensure_chrome_running(user_data_dir: &std::path::Path, base_url: &str) -> Result<()> {
    let active_port = user_data_dir.join("DevToolsActivePort");
    if active_port.is_file() {
        if let Ok(port) = devtools_port(user_data_dir).await
            && local_devtools_version(port).await.is_ok()
        {
            return Ok(());
        }
        // An interrupted earlier invocation can leave the port marker behind.
        std::fs::remove_file(&active_port)?;
    }

    let chrome = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";
    let status = Command::new(chrome)
        .arg("--remote-debugging-port=0")
        .arg("--remote-debugging-address=127.0.0.1")
        .arg(format!("--user-data-dir={}", user_data_dir.display()))
        .arg("--no-first-run")
        .arg("--no-default-browser-check")
        .arg(format!(
            "{}/en-GB/account/login",
            base_url.trim_end_matches('/')
        ))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| SplunkError::Config(format!("could not launch dedicated Chrome: {e}")))?;
    drop(status);

    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    loop {
        if devtools_port(user_data_dir).await.is_ok() {
            return Ok(());
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(SplunkError::Config(
                "timed out starting Chrome DevTools on its local debugging port".into(),
            ));
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

#[cfg(target_os = "macos")]
async fn local_devtools_version(port: u16) -> Result<Value> {
    reqwest::get(format!("http://127.0.0.1:{port}/json/version"))
        .await?
        .error_for_status()?
        .json()
        .await
        .map_err(SplunkError::from)
}

#[cfg(target_os = "macos")]
async fn devtools_port(user_data_dir: &std::path::Path) -> Result<u16> {
    let active_port = std::fs::read_to_string(user_data_dir.join("DevToolsActivePort"))
        .map_err(|e| SplunkError::Config(format!("Chrome DevTools port is not ready: {e}")))?;
    active_port
        .lines()
        .next()
        .and_then(|value| value.parse().ok())
        .ok_or_else(|| SplunkError::Config("Chrome returned an invalid DevTools port".into()))
}

#[cfg(target_os = "macos")]
async fn connect_to_splunk_page(
    user_data_dir: &std::path::Path,
    base_url: &str,
) -> Result<CdpConnection> {
    let port = devtools_port(user_data_dir).await?;
    let version = local_devtools_version(port).await?;
    let browser_ws = version
        .get("webSocketDebuggerUrl")
        .and_then(Value::as_str)
        .ok_or_else(|| SplunkError::Config("Chrome DevTools browser endpoint missing".into()))?;
    validate_devtools_websocket(browser_ws, port)?;
    let mut browser = CdpConnection::connect(browser_ws).await?;
    browser.command("Browser.getVersion", json!({})).await?;
    let mut targets = local_devtools_targets(port).await?;
    let origin = splunk_origin(base_url)?;
    let target_id = if let Some(existing) = select_splunk_target(&targets, &origin) {
        existing
    } else {
        let target = browser
            .command(
                "Target.createTarget",
                json!({"url": format!("{}/en-GB/account/login", base_url.trim_end_matches('/'))}),
            )
            .await?;
        let target_id = target
            .get("targetId")
            .and_then(Value::as_str)
            .ok_or_else(|| SplunkError::Config("Chrome did not create a page target".into()))?
            .to_owned();
        targets = local_devtools_targets(port).await?;
        target_id
    };
    let page_ws = targets
        .iter()
        .find(|entry| entry.get("id").and_then(Value::as_str) == Some(&target_id))
        .and_then(|entry| entry.get("webSocketDebuggerUrl"))
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| SplunkError::Config("Chrome page DevTools endpoint missing".into()))?;
    validate_devtools_websocket(&page_ws, port)?;
    let mut page = CdpConnection::connect(&page_ws).await?;
    page.command("Page.enable", json!({})).await?;
    let current_url = targets
        .iter()
        .find(|entry| entry.get("id").and_then(Value::as_str) == Some(&target_id))
        .and_then(|entry| entry.get("url"))
        .and_then(Value::as_str)
        .unwrap_or_default();
    if Url::parse(current_url)
        .ok()
        .map(|url| url.origin().ascii_serialization())
        .is_none_or(|current| current != origin)
    {
        page.command("Page.navigate", json!({"url": base_url}))
            .await?;
    }
    Ok(page)
}

#[cfg(target_os = "macos")]
async fn local_devtools_targets(port: u16) -> Result<Vec<Value>> {
    reqwest::get(format!("http://127.0.0.1:{port}/json/list"))
        .await?
        .error_for_status()?
        .json()
        .await
        .map_err(SplunkError::from)
}

fn validate_devtools_websocket(websocket_url: &str, expected_port: u16) -> Result<()> {
    let url = Url::parse(websocket_url).map_err(|_| {
        SplunkError::Config("Chrome returned an invalid DevTools WebSocket URL".into())
    })?;
    let host = url.host_str().unwrap_or_default();
    if url.scheme() != "ws"
        || !matches!(host, "127.0.0.1" | "localhost" | "[::1]" | "::1")
        || url.port() != Some(expected_port)
    {
        return Err(SplunkError::Config(
            "Chrome DevTools WebSocket did not use the expected local debugging port".into(),
        ));
    }
    Ok(())
}

#[cfg(target_os = "macos")]
async fn cookies_for_host(
    cdp: &mut CdpConnection,
    base_url: &str,
) -> Result<Option<(String, String)>> {
    let response = cdp
        .command(
            "Network.getCookies",
            json!({"urls": [splunk_export_url(base_url)]}),
        )
        .await?;
    let Some(cookies) = response.get("cookies").and_then(Value::as_array) else {
        return Ok(None);
    };
    let mut pairs = Vec::new();
    let mut csrf = None;
    let mut has_splunk_session = false;
    for cookie in cookies {
        let (Some(name), Some(value)) = (
            cookie.get("name").and_then(Value::as_str),
            cookie.get("value").and_then(Value::as_str),
        ) else {
            continue;
        };
        if !cookie
            .get("path")
            .and_then(Value::as_str)
            .is_some_and(|path| {
                cookie_path_matches(path, "/en-GB/splunkd/__raw/services/search/jobs/export")
            })
        {
            continue;
        }
        if cookie
            .get("domain")
            .and_then(Value::as_str)
            .is_none_or(|domain| {
                let normalized = domain.trim_start_matches('.');
                let host = Url::parse(base_url)
                    .ok()
                    .and_then(|url| url.host_str().map(str::to_owned))
                    .unwrap_or_default();
                host != normalized && !host.ends_with(&format!(".{normalized}"))
            })
        {
            continue;
        }
        if !cookie
            .get("secure")
            .and_then(Value::as_bool)
            .unwrap_or(false)
            || cookie
                .get("expires")
                .and_then(Value::as_f64)
                .is_some_and(|expires| {
                    expires > 0.0
                        && expires
                            <= std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .unwrap_or_default()
                                .as_secs_f64()
                })
        {
            continue;
        }
        if name == "splunkweb_csrf_token_8000" {
            csrf = Some(value.to_owned());
        }
        if matches!(name, "splunkd_8000" | "session_id_8000") {
            has_splunk_session = true;
        }
        pairs.push(format!("{name}={value}"));
    }
    match (has_splunk_session, csrf) {
        (true, Some(csrf)) => Ok(Some((pairs.join("; "), csrf))),
        _ => Ok(None),
    }
}

fn splunk_export_url(base_url: &str) -> String {
    format!(
        "{}/en-GB/splunkd/__raw/services/search/jobs/export",
        base_url.trim_end_matches('/')
    )
}

fn session_changed(previous_cookie_header: &str, new_cookie_header: &str) -> bool {
    fn session_cookies(cookie_header: &str) -> Vec<(&str, &str)> {
        cookie_header
            .split(';')
            .filter_map(|cookie| cookie.trim().split_once('='))
            .filter(|(name, _)| matches!(*name, "splunkd_8000" | "session_id_8000"))
            .collect()
    }
    let previous = session_cookies(previous_cookie_header);
    let current = session_cookies(new_cookie_header);
    !current.is_empty() && previous != current
}

fn cookie_path_matches(cookie_path: &str, request_path: &str) -> bool {
    request_path == cookie_path
        || request_path
            .strip_prefix(cookie_path)
            .is_some_and(|remainder| cookie_path.ends_with('/') || remainder.starts_with('/'))
}

#[cfg(not(target_os = "macos"))]
pub async fn open_login_and_wait(
    _base_url: &str,
    _profile: &str,
    _previous_auth: Option<(&str, &str)>,
    _will_retry: bool,
) -> Result<(String, String)> {
    Err(SplunkError::Config(
        "Chrome DevTools authentication is currently supported only on macOS".into(),
    ))
}

#[cfg(test)]
mod tests {
    use super::{
        cookie_path_matches, is_finished_signin_path, is_navigation_interruption,
        safe_auth_diagnostic, session_changed, splunk_export_url, validate_devtools_websocket,
        validate_splunk_url,
    };
    use serde_json::json;

    #[test]
    fn only_a_valueless_failed_fetch_is_retried() {
        let failed_fetch = json!({
            "exceptionDetails": {"exception": {"description": "TypeError: Failed to fetch"}}
        });
        assert!(super::is_transient_page_failure(&failed_fetch));
        let answered = json!({"result": {"value": "{\"status\":200}"}});
        assert!(!super::is_transient_page_failure(&answered));
        let other_error = json!({
            "exceptionDetails": {"exception": {"description": "ReferenceError: x is not defined"}}
        });
        assert!(!super::is_transient_page_failure(&other_error));
    }

    #[test]
    fn an_opaque_document_cookie_denial_is_a_transient_page_failure() {
        let denied = json!({
            "exceptionDetails": {"exception": {"description": "SecurityError: Failed to read the 'cookie' property from 'Document': Access is denied for this document."}}
        });
        assert!(super::is_transient_page_failure(&denied));
        let answered = json!({"result": {"value": "{\"status\":200}"}});
        assert!(!super::is_transient_page_failure(&answered));
    }

    #[test]
    fn target_selection_requires_the_splunk_origin_and_a_page() {
        let origin = "https://splunk.example";
        let targets = vec![
            json!({"id": "blank", "type": "page", "url": "about:blank"}),
            json!({"id": "error", "type": "page", "url": "chrome-error://chromewebdata/"}),
            json!({"id": "other-port", "type": "page", "url": "https://splunk.example:8443/en-GB/"}),
            json!({"id": "plain-http", "type": "page", "url": "http://splunk.example/en-GB/"}),
            json!({"id": "worker", "type": "service_worker", "url": "https://splunk.example/sw.js"}),
        ];
        assert_eq!(super::select_splunk_target(&targets, origin), None);

        let mut with_splunk = targets.clone();
        with_splunk.push(
            json!({"id": "splunk", "type": "page", "url": "https://splunk.example/en-GB/app/x"}),
        );
        assert_eq!(
            super::select_splunk_target(&with_splunk, origin).as_deref(),
            Some("splunk")
        );
    }

    #[test]
    fn a_page_is_usable_only_when_loaded_on_the_splunk_origin_with_cookie_access() {
        let origin = "https://splunk.example";
        let usable = json!({"origin": origin, "path": "/en-GB/app/x", "ready": "complete", "cookieAccess": true});
        assert!(super::page_is_usable(&usable, origin));
        let denied =
            json!({"origin": origin, "path": "/x", "ready": "complete", "cookieAccess": false});
        assert!(!super::page_is_usable(&denied, origin));
        let opaque =
            json!({"origin": "null", "path": "/x", "ready": "complete", "cookieAccess": true});
        assert!(!super::page_is_usable(&opaque, origin));
        let loading =
            json!({"origin": origin, "path": "/x", "ready": "loading", "cookieAccess": true});
        assert!(!super::page_is_usable(&loading, origin));
    }

    #[test]
    fn only_a_loaded_page_that_denies_cookie_access_is_navigated_back() {
        let origin = "https://splunk.example";
        let denied =
            json!({"origin": "null", "path": "/", "ready": "complete", "cookieAccess": false});
        assert!(super::needs_recovery_navigation(&denied, origin));
        let still_loading =
            json!({"origin": "null", "path": "/", "ready": "loading", "cookieAccess": false});
        assert!(!super::needs_recovery_navigation(&still_loading, origin));
        // A sign-in page on another host must not be navigated away from.
        let identity_provider = json!({"origin": "https://sso.example", "path": "/login", "ready": "complete", "cookieAccess": true});
        assert!(!super::needs_recovery_navigation(
            &identity_provider,
            origin
        ));
    }

    #[test]
    fn evaluation_exception_is_described_and_truncated() {
        let long = "x".repeat(500);
        let result = json!({"exceptionDetails": {"exception": {"description": long}}});
        let described = super::evaluation_exception(&result);
        assert_eq!(described.len(), 2 + 200);
        assert_eq!(super::evaluation_exception(&json!({})), "");
    }

    #[test]
    fn signin_is_finished_only_away_from_the_login_page() {
        assert!(is_finished_signin_path(
            "/en-GB/app/launcher/splunk_home_page"
        ));
        assert!(!is_finished_signin_path("/en-GB/account/login"));
        assert!(!is_finished_signin_path(""));
    }

    #[test]
    fn navigation_interruptions_are_recognised_and_other_errors_are_not() {
        assert!(is_navigation_interruption(
            "Chrome DevTools rejected Runtime.evaluate: Inspected target navigated or closed"
        ));
        assert!(is_navigation_interruption(
            "Chrome DevTools rejected Runtime.evaluate: Interaction cancelled because the location shut down"
        ));
        assert!(!is_navigation_interruption(
            "timed out waiting for Chrome DevTools response"
        ));
    }

    #[test]
    fn detects_a_new_splunk_session_cookie_without_logging_values() {
        assert!(session_changed(
            "splunkd_8000=old; splunkweb_csrf_token_8000=old-csrf",
            "splunkd_8000=new; splunkweb_csrf_token_8000=new-csrf"
        ));
        assert!(!session_changed(
            "splunkd_8000=same; splunkweb_csrf_token_8000=old-csrf",
            "splunkd_8000=same; splunkweb_csrf_token_8000=new-csrf"
        ));
    }

    #[test]
    fn session_cache_comparison_ignores_csrf_only_changes() {
        assert!(!session_changed(
            "splunkd_8000=same; splunkweb_csrf_token_8000=before",
            "splunkd_8000=same; splunkweb_csrf_token_8000=after"
        ));
    }

    #[test]
    fn extracts_splunk_auth_diagnostic_without_returning_unstructured_body() {
        assert_eq!(
            safe_auth_diagnostic(r#"{"messages":[{"text":"CSRF check failed"}]}"#),
            "CSRF check failed"
        );
        assert_eq!(
            safe_auth_diagnostic("private arbitrary body"),
            "unstructured response body (22 bytes)"
        );
    }

    #[test]
    fn devtools_socket_must_use_local_expected_port() {
        assert!(
            validate_devtools_websocket("ws://127.0.0.1:9222/devtools/browser/id", 9222).is_ok()
        );
        assert!(
            validate_devtools_websocket("ws://remote.example:9222/devtools/browser/id", 9222)
                .is_err()
        );
        assert!(
            validate_devtools_websocket("ws://127.0.0.1:9223/devtools/browser/id", 9222).is_err()
        );
    }

    #[test]
    fn rejects_non_https_splunk_urls() {
        assert!(validate_splunk_url("http://splunk.example").is_err());
        assert!(validate_splunk_url("https://splunk.example").is_ok());
    }

    #[test]
    fn export_url_includes_the_cookie_path_that_search_uses() {
        assert_eq!(
            splunk_export_url("https://splunk.example/"),
            "https://splunk.example/en-GB/splunkd/__raw/services/search/jobs/export"
        );
    }

    #[test]
    fn cookie_path_matches_browser_request_semantics() {
        assert!(cookie_path_matches("/", "/en-GB/splunkd/__raw/search"));
        assert!(cookie_path_matches(
            "/en-GB/",
            "/en-GB/splunkd/__raw/search"
        ));
        assert!(!cookie_path_matches(
            "/en-GB/splunkd/__rawhide",
            "/en-GB/splunkd/__raw/search"
        ));
    }
}
