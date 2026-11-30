mod dashboard_xml;
#[cfg(test)]
mod test_server;

use crate::config::ResolvedAuth;
use crate::error::{Result, SplunkError};
use crate::types::*;
use reqwest::{Client as HttpClient, Method, StatusCode};
use std::sync::RwLock;
use std::time::Duration;

const POLL_INTERVAL_MS: u64 = 200;
const POLL_MAX_MS: u64 = 30_000;
const REQUEST_TIMEOUT_SECS: u64 = 30;

pub struct SplunkClient {
    http: HttpClient,
    auth: RwLock<ResolvedAuth>,
    chrome_profile: Option<String>,
    chrome_auth: bool,
    pub debug: bool,
}

impl SplunkClient {
    pub fn new(auth: ResolvedAuth, debug: bool) -> Result<Self> {
        let http = HttpClient::builder()
            .timeout(Duration::from_secs(REQUEST_TIMEOUT_SECS))
            .build()?;
        Ok(Self {
            http,
            auth: RwLock::new(auth),
            chrome_profile: None,
            chrome_auth: false,
            debug,
        })
    }

    pub fn new_with_chrome_auth(
        auth: ResolvedAuth,
        debug: bool,
        chrome_profile: String,
    ) -> Result<Self> {
        let mut client = Self::new(auth, debug)?;
        client.chrome_profile = Some(chrome_profile);
        client.chrome_auth = true;
        Ok(client)
    }

    fn log(&self, msg: &str) {
        if self.debug {
            eprintln!("[splunk-cli] {msg}");
        }
    }

    fn url(&self, path: &str) -> String {
        let auth = self.auth.read().expect("auth lock poisoned");
        format!("{}/en-GB/splunkd/__raw{}", auth.base_url, path)
    }

    fn apply_auth(
        auth: &ResolvedAuth,
        builder: reqwest::RequestBuilder,
    ) -> reqwest::RequestBuilder {
        if let Some(token) = &auth.token {
            builder.header("Authorization", format!("Splunk {token}"))
        } else {
            let cookie = auth.cookie.clone().unwrap_or_default();
            let form_key = auth.form_key.clone().unwrap_or_default();
            let origin = auth.base_url.trim_end_matches('/');
            builder
                .header("Cookie", cookie)
                .header("x-splunk-form-key", form_key)
                .header("Origin", origin)
                .header(
                    "Referer",
                    format!("{origin}/en-GB/app/launcher/splunk_home_page"),
                )
        }
    }

    async fn request(
        &self,
        method: Method,
        path: &str,
        query: Option<&[(&str, String)]>,
        form_body: Option<&[(&str, String)]>,
    ) -> Result<reqwest::Response> {
        match self
            .request_attempt(method.clone(), path, query, form_body)
            .await
        {
            Err(SplunkError::SessionExpired { .. }) if self.chrome_profile.is_some() => {
                let can_retry = is_safe_retry(&method, path);
                let profile = self.chrome_profile.as_ref().expect("checked above");
                let auth = self.auth.read().expect("auth lock poisoned").clone();
                let base_url = auth.base_url.clone();
                let previous_cookie = auth.cookie.unwrap_or_default();
                let previous_form_key = auth.form_key.unwrap_or_default();
                let (cookie, form_key) = crate::chrome_auth::open_login_and_wait(
                    &base_url,
                    profile,
                    Some((&previous_cookie, &previous_form_key)),
                    can_retry,
                )
                .await?;
                {
                    let mut auth = self.auth.write().expect("auth lock poisoned");
                    auth.cookie = Some(cookie);
                    auth.form_key = Some(form_key);
                }
                if can_retry {
                    self.request_attempt(method, path, query, form_body).await
                } else {
                    Err(SplunkError::SessionRenewed)
                }
            }
            result => result,
        }
    }

    async fn request_attempt(
        &self,
        method: Method,
        path: &str,
        query: Option<&[(&str, String)]>,
        form_body: Option<&[(&str, String)]>,
    ) -> Result<reqwest::Response> {
        let url = self.url(path);
        let mut builder = self.http.request(method.clone(), &url);
        let auth = self.auth.read().expect("auth lock poisoned").clone();
        builder = Self::apply_auth(&auth, builder);

        if let Some(q) = query {
            builder = builder.query(q);
        }
        if let Some(body) = form_body {
            builder = builder.form(body);
        }

        self.log(&format!("-> {url}"));
        let resp = builder.send().await?;
        let status = resp.status();
        if is_login_redirect(resp.url()) {
            return Err(SplunkError::SessionExpired {
                message: format!(
                    "{} {} redirected to {} (HTTP {})",
                    method_name(&method),
                    path,
                    resp.url().path(),
                    status.as_u16()
                ),
            });
        }

        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(classify_error_response(
                status,
                &body,
                is_chrome_session_auth(&self.chrome_profile),
            ));
        }

        Ok(resp)
    }

    async fn get(&self, path: &str, query: &[(&str, String)]) -> Result<reqwest::Response> {
        self.request(Method::GET, path, Some(query), None).await
    }

    async fn post(&self, path: &str, form: &[(&str, String)]) -> Result<reqwest::Response> {
        self.request(Method::POST, path, None, Some(form)).await
    }

    // ── Search ───────────────────────────────────────────────────────────

    pub async fn oneshot_search(
        &self,
        query: &str,
        earliest_time: &str,
        latest_time: &str,
        max_results: i64,
    ) -> Result<SplunkResults> {
        self.log(&format!("oneshot search: {query}"));
        let search = normalize_query(query);

        if self.chrome_auth {
            let profile = self.chrome_profile.clone().expect("Chrome profile set");
            let raw = self
                .browser_search(&profile, &search, earliest_time, latest_time, max_results)
                .await?;
            return parse_export_results(&raw);
        }

        let posted = self
            .post(
                "/services/search/jobs/export",
                &[
                    ("search", search.clone()),
                    ("output_mode", "json".to_string()),
                    ("earliest_time", earliest_time.to_string()),
                    ("latest_time", latest_time.to_string()),
                    ("count", max_results.to_string()),
                ],
            )
            .await;
        match posted {
            Ok(resp) => {
                let raw = resp.text().await?;
                parse_export_results(&raw)
            }
            Err(error) if is_bearer_rejection(&error) && self.uses_bearer_token() => {
                self.log("bearer search rejected; retrying once through the Chrome window session");
                let raw = self
                    .browser_search(
                        BROWSER_FALLBACK_PROFILE,
                        &search,
                        earliest_time,
                        latest_time,
                        max_results,
                    )
                    .await?;
                parse_export_results(&raw)
            }
            Err(error) => Err(error),
        }
    }

    /// Only bearer-token profiles fall back to the browser. Cookie profiles
    /// already authenticate through the browser session.
    fn uses_bearer_token(&self) -> bool {
        self.auth
            .read()
            .expect("auth lock poisoned")
            .token
            .is_some()
    }

    /// Run the export inside the signed-in Chrome window. If the session has
    /// expired, sign-in is awaited once and the search is retried.
    async fn browser_search(
        &self,
        profile: &str,
        search: &str,
        earliest_time: &str,
        latest_time: &str,
        max_results: i64,
    ) -> Result<String> {
        let auth = self.auth.read().expect("auth lock poisoned").clone();
        match crate::chrome_auth::run_oneshot_search(
            &auth.base_url,
            profile,
            search,
            earliest_time,
            latest_time,
            max_results,
        )
        .await
        {
            Err(SplunkError::SessionExpired { .. }) => {
                let previous_cookie = auth.cookie.as_deref().unwrap_or_default();
                let previous_form_key = auth.form_key.as_deref().unwrap_or_default();
                let (cookie, form_key) = crate::chrome_auth::open_login_and_wait(
                    &auth.base_url,
                    profile,
                    Some((previous_cookie, previous_form_key)),
                    true,
                )
                .await?;
                {
                    let mut current = self.auth.write().expect("auth lock poisoned");
                    current.cookie = Some(cookie);
                    current.form_key = Some(form_key);
                }
                crate::chrome_auth::run_oneshot_search(
                    &auth.base_url,
                    profile,
                    search,
                    earliest_time,
                    latest_time,
                    max_results,
                )
                .await
            }
            result => result,
        }
    }

    pub async fn async_search(
        &self,
        query: &str,
        earliest_time: &str,
        latest_time: &str,
        max_results: i64,
    ) -> Result<SplunkResults> {
        self.log(&format!("async search: {query}"));
        let search = normalize_query(query);

        self.check_session().await?;

        let create_resp = self
            .post(
                "/services/search/jobs",
                &[
                    ("search", search),
                    ("output_mode", "json".to_string()),
                    ("earliest_time", earliest_time.to_string()),
                    ("latest_time", latest_time.to_string()),
                ],
            )
            .await?;
        let create_data: JobCreateResponse = create_resp.json().await?;
        let sid = create_data.sid;
        self.log(&format!("job created: {sid}"));

        self.poll_job(&sid).await?;

        let results_resp = self
            .get(
                &format!("/services/search/jobs/{sid}/results"),
                &[
                    ("output_mode", "json".to_string()),
                    ("count", max_results.to_string()),
                ],
            )
            .await?;
        let results: SplunkResults = results_resp.json().await?;
        Ok(results)
    }

    /// Job creation is a POST that is never replayed. Check the session with a
    /// read first, so an expired session is renewed where the read can be
    /// retried safely, and the job POST is then sent once with a valid session.
    async fn check_session(&self) -> Result<()> {
        self.get(
            "/services/authentication/current-context",
            &[("output_mode", "json".to_string())],
        )
        .await?;
        Ok(())
    }

    async fn poll_job(&self, sid: &str) -> Result<()> {
        let deadline = tokio::time::Instant::now() + Duration::from_millis(POLL_MAX_MS);
        let mut interval = POLL_INTERVAL_MS;

        while tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(interval)).await;
            interval = (interval * 3 / 2).min(1000);

            let status_resp = self
                .get(
                    &format!("/services/search/jobs/{sid}"),
                    &[("output_mode", "json".to_string())],
                )
                .await?;
            let status_data: JobStatusResponse = status_resp.json().await?;
            if let Some(entry) = status_data.entry.first()
                && entry.content.is_done
            {
                self.log(&format!(
                    "job done: {sid} ({} results)",
                    entry.content.result_count
                ));
                return Ok(());
            }
        }

        Err(SplunkError::SearchTimeout)
    }

    // ── Saved searches ──────────────────────────────────────────────────

    pub async fn list_saved_searches(
        &self,
        app: Option<&str>,
        filter: Option<&str>,
    ) -> Result<Vec<SavedSearch>> {
        let mut query = vec![
            ("output_mode", "json".to_string()),
            ("count", "50".to_string()),
        ];
        if let Some(f) = filter {
            query.push(("search", f.to_string()));
        }

        let path = match app {
            Some(a) => format!("/servicesNS/-/{a}/saved/searches"),
            None => "/services/saved/searches".to_string(),
        };

        let resp = self.get(&path, &query).await?;
        let data: AtomFeed<SavedSearchContent> = resp.json().await?;

        Ok(data
            .entry
            .into_iter()
            .map(|e| {
                let acl = e.acl.unwrap_or_default_acl();
                SavedSearch {
                    name: e.name,
                    description: e.content.description,
                    search: e.content.search,
                    owner: acl.owner,
                    app: acl.app,
                    is_scheduled: e.content.is_scheduled,
                    cron_schedule: e.content.cron_schedule,
                }
            })
            .collect())
    }

    pub async fn run_saved_search(
        &self,
        name: &str,
        app: Option<&str>,
        earliest_time: Option<&str>,
        latest_time: Option<&str>,
    ) -> Result<SplunkResults> {
        let mut form = vec![("output_mode", "json".to_string())];
        if let Some(e) = earliest_time {
            form.push(("dispatch.earliest_time", e.to_string()));
        }
        if let Some(l) = latest_time {
            form.push(("dispatch.latest_time", l.to_string()));
        }

        let encoded_name = urlencoding::encode(name);
        let path = match app {
            Some(a) => format!("/servicesNS/-/{a}/saved/searches/{encoded_name}/dispatch"),
            None => format!("/services/saved/searches/{encoded_name}/dispatch"),
        };

        self.check_session().await?;

        let dispatch_resp = self.post(&path, &form).await?;
        let dispatch_data: JobCreateResponse = dispatch_resp.json().await?;
        let sid = dispatch_data.sid;

        self.poll_job(&sid).await?;

        let results_resp = self
            .get(
                &format!("/services/search/jobs/{sid}/results"),
                &[
                    ("output_mode", "json".to_string()),
                    ("count", "100".to_string()),
                ],
            )
            .await?;
        let results: SplunkResults = results_resp.json().await?;
        Ok(results)
    }

    // ── Alerts ───────────────────────────────────────────────────────────

    pub async fn get_fired_alerts(&self, count: i64) -> Result<Vec<Alert>> {
        let resp = self
            .get(
                "/services/alerts/fired_alerts",
                &[
                    ("output_mode", "json".to_string()),
                    ("count", count.to_string()),
                ],
            )
            .await?;
        let data: AtomFeed<AlertContent> = resp.json().await?;

        Ok(data
            .entry
            .into_iter()
            .map(|e| {
                let acl = e.acl.unwrap_or_default_acl();
                Alert {
                    name: e.name,
                    saved_search_name: e.content.savedsearch_name,
                    triggered_at: e.content.trigger_time,
                    severity: e.content.severity,
                    app: acl.app,
                }
            })
            .collect())
    }

    // ── Indexes ──────────────────────────────────────────────────────────

    pub async fn get_indexes(&self) -> Result<Vec<Index>> {
        let resp = self
            .get(
                "/services/data/indexes",
                &[
                    ("output_mode", "json".to_string()),
                    ("count", "-1".to_string()),
                ],
            )
            .await?;
        let data: AtomFeed<IndexContent> = resp.json().await?;

        Ok(data
            .entry
            .into_iter()
            .map(|e| Index {
                name: e.name,
                event_count: e.content.total_event_count,
                current_db_size_mb: e.content.current_db_size_mb,
                min_time: e.content.min_time,
                max_time: e.content.max_time,
            })
            .collect())
    }

    // ── Dashboards ───────────────────────────────────────────────────────

    pub async fn get_dashboards(
        &self,
        app: Option<&str>,
        filter: Option<&str>,
    ) -> Result<Vec<Dashboard>> {
        let mut query = vec![
            ("output_mode", "json".to_string()),
            ("count", "50".to_string()),
        ];
        if let Some(f) = filter {
            query.push(("search", f.to_string()));
        }

        let path = match app {
            Some(a) => format!("/servicesNS/-/{a}/data/ui/views"),
            None => "/services/data/ui/views".to_string(),
        };

        let resp = self.get(&path, &query).await?;
        let data: AtomFeed<DashboardContent> = resp.json().await?;

        Ok(data
            .entry
            .into_iter()
            .map(|e| {
                let acl = e.acl.unwrap_or_default_acl();
                Dashboard {
                    name: e.name,
                    label: e.content.label,
                    app: acl.app,
                    owner: acl.owner,
                }
            })
            .collect())
    }

    pub async fn get_dashboard_panels(
        &self,
        name: &str,
        app: Option<&str>,
    ) -> Result<Vec<DashboardPanel>> {
        let encoded_name = urlencoding::encode(name);
        let path = match app {
            Some(a) => format!("/servicesNS/-/{a}/data/ui/views/{encoded_name}"),
            None => format!("/services/data/ui/views/{encoded_name}"),
        };

        let resp = self
            .get(&path, &[("output_mode", "json".to_string())])
            .await?;
        let data: AtomFeed<DashboardXmlContent> = resp.json().await?;
        let raw_xml = data
            .entry
            .first()
            .map(|e| e.content.eai_data.clone())
            .unwrap_or_default();

        Ok(dashboard_xml::parse_panels(&raw_xml))
    }
}

fn parse_export_results(raw: &str) -> Result<SplunkResults> {
    let mut results = Vec::new();
    for line in raw.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let parsed: serde_json::Value =
            serde_json::from_str(line).map_err(|_| SplunkError::RequestFailed {
                status: 200,
                message: "Splunk returned a non-JSON export response".into(),
            })?;
        if let Some(result) = parsed.get("result") {
            // Preview lines are partial, in-progress rows; only final rows are
            // returned, so an aggregate such as `stats count` yields one row.
            if parsed.get("preview").and_then(serde_json::Value::as_bool) == Some(true) {
                continue;
            }
            let row = serde_json::from_value::<SplunkResultRow>(result.clone())?;
            results.push(row);
        } else if parsed
            .get("messages")
            .and_then(serde_json::Value::as_array)
            .is_some_and(|messages| {
                messages.iter().any(|message| {
                    message.get("type").and_then(serde_json::Value::as_str) == Some("ERROR")
                })
            })
        {
            return Err(SplunkError::RequestFailed {
                status: 200,
                message: "Splunk export reported a search error".into(),
            });
        }
    }
    Ok(SplunkResults {
        results,
        fields: Vec::new(),
        preview: false,
    })
}

/// Chrome profile used when a plain search is retried through the browser session.
const BROWSER_FALLBACK_PROFILE: &str = "Default";

/// Map a non-success Splunk response to a user-facing error. Raw non-JSON bodies
/// (for example HTML gateway pages) are never echoed; only Splunk's message text is.
fn classify_error_response(status: StatusCode, body: &str, chrome_session: bool) -> SplunkError {
    let message = extract_splunk_message(body)
        .unwrap_or_else(|| format!("non-JSON response body ({} bytes)", body.len()));
    match status {
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN if chrome_session => {
            SplunkError::SessionExpired {
                message: format!("request returned HTTP {}", status.as_u16()),
            }
        }
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => SplunkError::AuthFailed {
            status: status.as_u16(),
        },
        StatusCode::METHOD_NOT_ALLOWED if !chrome_session => SplunkError::AuthMethodRejected {
            status: status.as_u16(),
            message,
        },
        _ => SplunkError::RequestFailed {
            status: status.as_u16(),
            message,
        },
    }
}

/// True when a bearer-token request was refused, so a browser-session retry may help.
fn is_bearer_rejection(err: &SplunkError) -> bool {
    matches!(
        err,
        SplunkError::AuthFailed { .. } | SplunkError::AuthMethodRejected { .. }
    )
}

fn is_login_redirect(url: &reqwest::Url) -> bool {
    url.path().ends_with("/account/login")
        || url.query().is_some_and(|q| q.contains("session_expired=1"))
}

fn method_name(method: &Method) -> &str {
    method.as_str()
}

fn is_safe_retry(method: &Method, path: &str) -> bool {
    method == Method::GET || (method == Method::POST && path == "/services/search/jobs/export")
}

fn is_chrome_session_auth(chrome_profile: &Option<String>) -> bool {
    chrome_profile.is_some()
}

fn normalize_query(query: &str) -> String {
    if query.trim_start().starts_with("search ") || query.trim_start().starts_with('|') {
        query.to_string()
    } else {
        format!("search {query}")
    }
}

/// Extract Splunk's `{ messages: [{ type, text }] }` error body, if present.
fn extract_splunk_message(body: &str) -> Option<String> {
    let parsed: serde_json::Value = serde_json::from_str(body).ok()?;
    let messages = parsed.get("messages")?.as_array()?;
    let texts: Vec<String> = messages
        .iter()
        .filter_map(|m| m.get("text").and_then(|t| t.as_str()).map(str::to_string))
        .collect();
    if texts.is_empty() {
        None
    } else {
        Some(texts.join("; "))
    }
}

trait AclDefault {
    fn unwrap_or_default_acl(self) -> Acl;
}

impl AclDefault for Option<Acl> {
    fn unwrap_or_default_acl(self) -> Acl {
        self.unwrap_or(Acl {
            owner: String::new(),
            app: String::new(),
        })
    }
}

#[cfg(test)]
mod async_search_tests {
    use super::SplunkClient;
    use crate::client::test_server::{TestServer, route};
    use crate::config::ResolvedAuth;
    use crate::error::SplunkError;

    const JOBS: &str = "/services/search/jobs";

    fn client_for(server: &TestServer) -> SplunkClient {
        SplunkClient::new(
            ResolvedAuth {
                base_url: server.base_url.clone(),
                token: Some("test-token".into()),
                cookie: None,
                form_key: None,
            },
            false,
        )
        .expect("client builds")
    }

    fn job_posts(server: &TestServer) -> usize {
        server
            .requests()
            .iter()
            .filter(|request| request.starts_with("POST ") && request.ends_with(JOBS))
            .count()
    }

    #[tokio::test]
    async fn async_search_checks_the_session_before_creating_a_job() {
        let server = TestServer::start(vec![
            route("GET", "/services/authentication/current-context", 401, "{}"),
            route("POST", JOBS, 201, r#"{"sid":"1"}"#),
        ]);

        let error = client_for(&server)
            .async_search("index=_internal | stats count", "-5m", "now", 10)
            .await
            .unwrap_err();

        assert!(matches!(error, SplunkError::AuthFailed { .. }), "{error:?}");
        assert_eq!(
            job_posts(&server),
            0,
            "job POST must not be sent without a valid session"
        );
    }

    #[tokio::test]
    async fn saved_search_dispatch_checks_the_session_before_dispatching() {
        let server = TestServer::start(vec![
            route("GET", "/services/authentication/current-context", 401, "{}"),
            route(
                "POST",
                "/services/saved/searches/nightly/dispatch",
                201,
                r#"{"sid":"1"}"#,
            ),
        ]);

        let error = client_for(&server)
            .run_saved_search("nightly", None, None, None)
            .await
            .unwrap_err();

        assert!(matches!(error, SplunkError::AuthFailed { .. }), "{error:?}");
        assert!(
            !server
                .requests()
                .iter()
                .any(|request| request.starts_with("POST ") && request.ends_with("/dispatch")),
            "dispatch POST must not be sent without a valid session"
        );
    }

    #[tokio::test]
    async fn a_rejected_job_post_is_sent_once_and_never_replayed() {
        let server = TestServer::start(vec![
            route("GET", "/services/authentication/current-context", 200, "{}"),
            route("POST", JOBS, 401, "{}"),
        ]);

        let error = client_for(&server)
            .async_search("index=_internal | stats count", "-5m", "now", 10)
            .await
            .unwrap_err();

        assert!(matches!(error, SplunkError::AuthFailed { .. }), "{error:?}");
        assert_eq!(job_posts(&server), 1);
    }

    #[tokio::test]
    async fn async_search_returns_results_after_the_session_check() {
        let server = TestServer::start(vec![
            route("GET", "/services/authentication/current-context", 200, "{}"),
            route("POST", JOBS, 201, r#"{"sid":"1"}"#),
            route(
                "GET",
                "/services/search/jobs/1/results",
                200,
                r#"{"results":[{"count":"15"}]}"#,
            ),
            route(
                "GET",
                "/services/search/jobs/1",
                200,
                r#"{"entry":[{"content":{"sid":"1","is_done":true,"result_count":1}}]}"#,
            ),
        ]);

        let results = client_for(&server)
            .async_search("index=_internal | stats count", "-5m", "now", 10)
            .await
            .expect("search succeeds");

        assert_eq!(results.results.len(), 1);
        assert_eq!(job_posts(&server), 1);
    }
}

#[cfg(test)]
mod auth_tests {
    use super::{
        classify_error_response, is_bearer_rejection, is_chrome_session_auth, is_login_redirect,
        is_safe_retry, parse_export_results,
    };
    use crate::error::SplunkError;
    use reqwest::StatusCode;

    #[test]
    fn bearer_405_is_classified_separately_and_never_echoes_html() {
        let html = "<!doctype html><html><title>405 Method Not Allowed</title></html>";
        match classify_error_response(StatusCode::METHOD_NOT_ALLOWED, html, false) {
            SplunkError::AuthMethodRejected { status, message } => {
                assert_eq!(status, 405);
                assert!(!message.contains("<html"));
                assert!(message.contains("non-JSON response body"));
            }
            other => panic!("expected AuthMethodRejected, got {other:?}"),
        }
    }

    #[test]
    fn chrome_session_405_stays_a_request_failure() {
        assert!(matches!(
            classify_error_response(StatusCode::METHOD_NOT_ALLOWED, "", true),
            SplunkError::RequestFailed { status: 405, .. }
        ));
    }

    #[test]
    fn only_bearer_rejections_trigger_the_browser_retry() {
        assert!(is_bearer_rejection(&SplunkError::AuthFailed {
            status: 401
        }));
        assert!(is_bearer_rejection(&SplunkError::AuthMethodRejected {
            status: 405,
            message: String::new(),
        }));
        assert!(!is_bearer_rejection(&SplunkError::RequestFailed {
            status: 500,
            message: String::new(),
        }));
        assert!(!is_bearer_rejection(&SplunkError::SessionExpired {
            message: String::new(),
        }));
    }

    #[test]
    fn cookie_profiles_do_not_use_the_browser_retry() {
        let client = super::SplunkClient::new(
            crate::config::ResolvedAuth {
                base_url: "https://splunk.example".into(),
                token: None,
                cookie: Some("name=value".into()),
                form_key: Some("key".into()),
            },
            false,
        )
        .expect("client builds");
        assert!(!client.uses_bearer_token());
    }

    #[test]
    fn recognizes_splunk_login_redirects() {
        assert!(is_login_redirect(
            &reqwest::Url::parse("https://example.test/en-GB/account/login?session_expired=1")
                .unwrap()
        ));
        assert!(is_login_redirect(
            &reqwest::Url::parse("https://example.test/en-GB/account/login").unwrap()
        ));
        assert!(!is_login_redirect(
            &reqwest::Url::parse("https://example.test/en-GB/splunkd/__raw/services/search/jobs")
                .unwrap()
        ));
    }

    #[test]
    fn retries_only_reads_and_oneshot_searches_after_refresh() {
        assert!(is_safe_retry(
            &reqwest::Method::GET,
            "/services/data/indexes"
        ));
        assert!(is_safe_retry(
            &reqwest::Method::POST,
            "/services/search/jobs/export"
        ));
        assert!(!is_safe_retry(
            &reqwest::Method::POST,
            "/services/search/jobs"
        ));
        assert!(!is_safe_retry(
            &reqwest::Method::POST,
            "/services/saved/searches/test/dispatch"
        ));
    }

    #[test]
    fn manual_cookie_auth_does_not_use_chrome_session_error() {
        let chrome_profile: Option<String> = None;
        assert!(!is_chrome_session_auth(&chrome_profile));
        assert!(is_chrome_session_auth(&Some("Default".into())));
    }

    #[test]
    fn rejects_non_json_export_responses_instead_of_reporting_no_results() {
        let error = parse_export_results("<html>login page</html>").unwrap_err();
        assert!(error.to_string().contains("non-JSON export response"));
    }

    #[test]
    fn accepts_empty_export_responses_with_only_splunk_metadata() {
        assert!(parse_export_results("").unwrap().results.is_empty());
        assert!(
            parse_export_results(r#"{"messages":[]}"#)
                .unwrap()
                .results
                .is_empty()
        );
    }

    #[test]
    fn export_stats_returns_only_the_final_row_not_preview_partials() {
        let raw = include_str!("fixtures/export_stats_count.ndjson");
        let results = parse_export_results(raw).unwrap();
        assert_eq!(
            results.results.len(),
            1,
            "preview rows must not be returned"
        );
        assert_eq!(results.results[0]["count"], serde_json::json!("15"));
        assert!(!results.preview);
    }

    #[test]
    fn rejects_export_streams_that_contain_a_splunk_error_message() {
        let error = parse_export_results(r#"{"messages":[{"type":"ERROR","text":"redacted"}]}"#)
            .unwrap_err();
        assert!(error.to_string().contains("reported a search error"));
    }
}
