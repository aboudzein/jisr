//! Canonical normalization from GitHub webhook and REST payloads into [`SignalEvent`].
//!
//! Both webhook deliveries and REST API v3 poll batches route through the exact
//! same normalization helpers so overlapping deliveries always share an identical
//! [`ExternalIdentity`](opensecond_connector_core::ExternalIdentity) (`source`, `account`, `external_id`).

use serde::Deserialize;
use serde_json::{Value, json};

use opensecond_connector_core::{SignalEvent, SignalKind, TenantKey, Timestamp};

use crate::config::{GITHUB_SOURCE, RepoRef};
use crate::error::WebhookError;
use crate::time::parse_iso8601_utc;

/// Delivery source recorded in event metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IngestChannel {
    /// Delivered via inbound GitHub webhook (`X-GitHub-Event`).
    Webhook,
    /// Fetched via GitHub REST API v3 cursor-checkpointed polling.
    Poll,
}

impl IngestChannel {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Webhook => "webhook",
            Self::Poll => "poll",
        }
    }
}

pub(crate) struct NormalizeContext<'a> {
    pub tenant: &'a TenantKey,
    pub channel: IngestChannel,
    pub action: Option<&'a str>,
    pub delivery_id: Option<&'a str>,
    pub received_at_utc: Timestamp,
}

#[derive(Debug, Deserialize)]
pub(crate) struct GitHubUser {
    pub login: String,
}

#[derive(Debug, Deserialize)]
pub(crate) struct GitHubLabel {
    pub name: String,
}

#[derive(Debug, Deserialize)]
pub(crate) struct GitHubRepoPayload {
    pub full_name: String,
}

#[derive(Debug, Deserialize)]
pub(crate) struct GitHubApp {
    #[serde(default)]
    pub slug: Option<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct GitHubPullRef {
    #[serde(default)]
    pub r#ref: Option<String>,
    #[serde(default)]
    pub sha: Option<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct GitHubLinkedPr {
    pub number: u64,
}

#[derive(Debug, Deserialize)]
pub(crate) struct GitHubIssue {
    pub id: u64,
    pub number: u64,
    pub title: String,
    #[serde(default)]
    pub body: Option<String>,
    #[serde(default)]
    pub state: Option<String>,
    #[serde(default)]
    pub html_url: Option<String>,
    #[serde(default)]
    pub user: Option<GitHubUser>,
    #[serde(default)]
    pub labels: Vec<GitHubLabel>,
    #[serde(default)]
    pub created_at: Option<String>,
    #[serde(default)]
    pub updated_at: Option<String>,
    #[serde(default)]
    pub pull_request: Option<Value>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct GitHubIssueComment {
    pub id: u64,
    #[serde(default)]
    pub body: Option<String>,
    #[serde(default)]
    pub html_url: Option<String>,
    #[serde(default)]
    pub issue_url: Option<String>,
    #[serde(default)]
    pub user: Option<GitHubUser>,
    #[serde(default)]
    pub created_at: Option<String>,
    #[serde(default)]
    pub updated_at: Option<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct GitHubPullRequest {
    pub id: u64,
    pub number: u64,
    pub title: String,
    #[serde(default)]
    pub body: Option<String>,
    #[serde(default)]
    pub state: Option<String>,
    #[serde(default)]
    pub draft: Option<bool>,
    #[serde(default)]
    pub merged: Option<bool>,
    #[serde(default)]
    pub merged_at: Option<String>,
    #[serde(default)]
    pub html_url: Option<String>,
    #[serde(default)]
    pub user: Option<GitHubUser>,
    #[serde(default)]
    pub labels: Vec<GitHubLabel>,
    #[serde(default)]
    pub head: Option<GitHubPullRef>,
    #[serde(default)]
    pub base: Option<GitHubPullRef>,
    #[serde(default)]
    pub created_at: Option<String>,
    #[serde(default)]
    pub updated_at: Option<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct GitHubPullReview {
    pub id: u64,
    #[serde(default)]
    pub body: Option<String>,
    #[serde(default)]
    pub state: Option<String>,
    #[serde(default)]
    pub html_url: Option<String>,
    #[serde(default)]
    pub user: Option<GitHubUser>,
    #[serde(default)]
    pub submitted_at: Option<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct GitHubCheckOutput {
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub summary: Option<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct GitHubCheckRun {
    pub id: u64,
    pub name: String,
    pub head_sha: String,
    pub status: String,
    #[serde(default)]
    pub conclusion: Option<String>,
    #[serde(default)]
    pub html_url: Option<String>,
    #[serde(default)]
    pub started_at: Option<String>,
    #[serde(default)]
    pub completed_at: Option<String>,
    #[serde(default)]
    pub output: Option<GitHubCheckOutput>,
    #[serde(default)]
    pub app: Option<GitHubApp>,
    #[serde(default)]
    pub pull_requests: Vec<GitHubLinkedPr>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct GitHubWorkflowRun {
    pub id: u64,
    pub name: String,
    #[serde(default)]
    pub run_number: Option<u64>,
    #[serde(default)]
    pub run_attempt: Option<u64>,
    #[serde(default)]
    pub head_branch: Option<String>,
    #[serde(default)]
    pub head_sha: Option<String>,
    pub status: String,
    #[serde(default)]
    pub conclusion: Option<String>,
    #[serde(default)]
    pub html_url: Option<String>,
    #[serde(default)]
    pub created_at: Option<String>,
    #[serde(default)]
    pub updated_at: Option<String>,
    #[serde(default)]
    pub actor: Option<GitHubUser>,
    #[serde(default)]
    pub pull_requests: Vec<GitHubLinkedPr>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct GitHubNotificationSubject {
    pub title: String,
    #[serde(default)]
    pub url: Option<String>,
    pub r#type: String,
}

#[derive(Debug, Deserialize)]
pub(crate) struct GitHubNotification {
    pub id: String,
    pub unread: bool,
    pub reason: String,
    pub updated_at: String,
    pub subject: GitHubNotificationSubject,
    #[serde(default)]
    pub repository: Option<GitHubRepoPayload>,
}

#[derive(Debug, Deserialize)]
struct IssuesWebhookEnvelope {
    #[serde(default)]
    action: Option<String>,
    issue: GitHubIssue,
    repository: GitHubRepoPayload,
    #[serde(default)]
    sender: Option<GitHubUser>,
}

#[derive(Debug, Deserialize)]
struct IssueCommentWebhookEnvelope {
    #[serde(default)]
    action: Option<String>,
    issue: GitHubIssue,
    comment: GitHubIssueComment,
    repository: GitHubRepoPayload,
    #[serde(default)]
    sender: Option<GitHubUser>,
}

#[derive(Debug, Deserialize)]
struct PullRequestWebhookEnvelope {
    #[serde(default)]
    action: Option<String>,
    pull_request: GitHubPullRequest,
    repository: GitHubRepoPayload,
    #[serde(default)]
    sender: Option<GitHubUser>,
}

#[derive(Debug, Deserialize)]
struct PullRequestReviewWebhookEnvelope {
    #[serde(default)]
    action: Option<String>,
    review: GitHubPullReview,
    pull_request: GitHubLinkedPr,
    repository: GitHubRepoPayload,
    #[serde(default)]
    sender: Option<GitHubUser>,
}

#[derive(Debug, Deserialize)]
struct CheckRunWebhookEnvelope {
    #[serde(default)]
    action: Option<String>,
    check_run: GitHubCheckRun,
    repository: GitHubRepoPayload,
    #[serde(default)]
    sender: Option<GitHubUser>,
}

#[derive(Debug, Deserialize)]
struct WorkflowRunWebhookEnvelope {
    #[serde(default)]
    action: Option<String>,
    workflow_run: GitHubWorkflowRun,
    repository: GitHubRepoPayload,
    #[serde(default)]
    sender: Option<GitHubUser>,
}

pub(crate) fn normalize_webhook_json(
    tenant: &TenantKey,
    event_name: &str,
    payload: &[u8],
    delivery_id: Option<&str>,
    received_at_utc: Timestamp,
) -> Result<Option<SignalEvent>, WebhookError> {
    let make_ctx = |action| NormalizeContext {
        tenant,
        channel: IngestChannel::Webhook,
        action,
        delivery_id,
        received_at_utc,
    };

    let event = match event_name {
        "issues" => {
            let env: IssuesWebhookEnvelope = parse_json(payload, "issues")?;
            let ctx = make_ctx(env.action.as_deref());
            normalize_issue(
                &ctx,
                &env.repository.full_name,
                &env.issue,
                env.sender.as_ref(),
            )?
        }
        "issue_comment" => {
            let env: IssueCommentWebhookEnvelope = parse_json(payload, "issue_comment")?;
            let ctx = make_ctx(env.action.as_deref());
            normalize_issue_comment(
                &ctx,
                &env.repository.full_name,
                env.issue.number,
                Some(&env.issue.title),
                &env.comment,
                env.sender.as_ref(),
            )?
        }
        "pull_request" => {
            let env: PullRequestWebhookEnvelope = parse_json(payload, "pull_request")?;
            let ctx = make_ctx(env.action.as_deref());
            normalize_pull_request(
                &ctx,
                &env.repository.full_name,
                &env.pull_request,
                env.sender.as_ref(),
            )?
        }
        "pull_request_review" => {
            let env: PullRequestReviewWebhookEnvelope = parse_json(payload, "pull_request_review")?;
            let ctx = make_ctx(env.action.as_deref());
            normalize_pull_request_review(
                &ctx,
                &env.repository.full_name,
                env.pull_request.number,
                &env.review,
                env.sender.as_ref(),
            )?
        }
        "check_run" => {
            let env: CheckRunWebhookEnvelope = parse_json(payload, "check_run")?;
            let ctx = make_ctx(env.action.as_deref());
            normalize_check_run(
                &ctx,
                &env.repository.full_name,
                &env.check_run,
                env.sender.as_ref(),
            )?
        }
        "workflow_run" => {
            let env: WorkflowRunWebhookEnvelope = parse_json(payload, "workflow_run")?;
            let ctx = make_ctx(env.action.as_deref());
            normalize_workflow_run(
                &ctx,
                &env.repository.full_name,
                &env.workflow_run,
                env.sender.as_ref(),
            )?
        }
        _ => return Ok(None),
    };

    event.validate()?;
    Ok(Some(event))
}

pub(crate) fn normalize_issue(
    ctx: &NormalizeContext<'_>,
    repo_full_name: &str,
    issue: &GitHubIssue,
    sender_fallback: Option<&GitHubUser>,
) -> Result<SignalEvent, WebhookError> {
    let account = canonical_repo_account(repo_full_name)?;
    let occurred_at = resolve_timestamp(
        issue.updated_at.as_deref(),
        issue.created_at.as_deref(),
        ctx.received_at_utc,
    );
    let prefix = if issue.pull_request.is_some() {
        "pr"
    } else {
        "issue"
    };
    let external_id = format!("{prefix}:{}@{}", issue.number, occurred_at.unix_secs());
    let thread_key = format!("{account}#{}", issue.number);
    let body = format_title_and_body(&issue.title, issue.body.as_deref());

    let mut event = SignalEvent::new(
        ctx.tenant.clone(),
        GITHUB_SOURCE,
        account,
        external_id,
        occurred_at,
        ctx.received_at_utc,
        SignalKind::Task,
        body,
    )
    .with_thread_key(thread_key);

    if let Some(sender) = issue
        .user
        .as_ref()
        .or(sender_fallback)
        .map(|u| u.login.as_str())
    {
        event = event.with_sender_key(sender);
    }

    let event_name = if issue.pull_request.is_some() {
        "pull_request"
    } else {
        "issues"
    };
    event = apply_common_fields(
        event,
        ctx,
        event_name,
        Some(repo_full_name),
        issue.html_url.as_deref(),
        Some(&issue.title),
        issue.state.as_deref(),
    );

    let labels: Vec<&str> = issue.labels.iter().map(|l| l.name.as_str()).collect();
    event = event
        .with_metadata("id", json!(issue.id))
        .with_metadata("number", json!(issue.number))
        .with_metadata("labels", json!(labels));

    Ok(event)
}

pub(crate) fn normalize_issue_comment(
    ctx: &NormalizeContext<'_>,
    repo_full_name: &str,
    issue_number: u64,
    issue_title: Option<&str>,
    comment: &GitHubIssueComment,
    sender_fallback: Option<&GitHubUser>,
) -> Result<SignalEvent, WebhookError> {
    let account = canonical_repo_account(repo_full_name)?;
    let occurred_at = resolve_timestamp(
        comment.updated_at.as_deref(),
        comment.created_at.as_deref(),
        ctx.received_at_utc,
    );
    let external_id = format!("issue_comment:{}@{}", comment.id, occurred_at.unix_secs());
    let thread_key = format!("{account}#{issue_number}");
    let body = comment.body.clone().unwrap_or_default();

    let mut event = SignalEvent::new(
        ctx.tenant.clone(),
        GITHUB_SOURCE,
        account,
        external_id,
        occurred_at,
        ctx.received_at_utc,
        SignalKind::Message,
        body,
    )
    .with_thread_key(thread_key);

    if let Some(sender) = comment
        .user
        .as_ref()
        .or(sender_fallback)
        .map(|u| u.login.as_str())
    {
        event = event.with_sender_key(sender);
    }

    event = apply_common_fields(
        event,
        ctx,
        "issue_comment",
        Some(repo_full_name),
        comment.html_url.as_deref(),
        issue_title,
        None,
    );

    event = event
        .with_metadata("id", json!(comment.id))
        .with_metadata("issue_number", json!(issue_number));

    Ok(event)
}

pub(crate) fn normalize_pull_request(
    ctx: &NormalizeContext<'_>,
    repo_full_name: &str,
    pr: &GitHubPullRequest,
    sender_fallback: Option<&GitHubUser>,
) -> Result<SignalEvent, WebhookError> {
    let account = canonical_repo_account(repo_full_name)?;
    let occurred_at = resolve_timestamp(
        pr.updated_at.as_deref(),
        pr.created_at.as_deref(),
        ctx.received_at_utc,
    );
    let external_id = format!("pr:{}@{}", pr.number, occurred_at.unix_secs());
    let thread_key = format!("{account}#{}", pr.number);
    let body = format_title_and_body(&pr.title, pr.body.as_deref());

    let mut event = SignalEvent::new(
        ctx.tenant.clone(),
        GITHUB_SOURCE,
        account,
        external_id,
        occurred_at,
        ctx.received_at_utc,
        SignalKind::Task,
        body,
    )
    .with_thread_key(thread_key);

    if let Some(sender) = pr
        .user
        .as_ref()
        .or(sender_fallback)
        .map(|u| u.login.as_str())
    {
        event = event.with_sender_key(sender);
    }

    event = apply_common_fields(
        event,
        ctx,
        "pull_request",
        Some(repo_full_name),
        pr.html_url.as_deref(),
        Some(&pr.title),
        pr.state.as_deref(),
    );

    let labels: Vec<&str> = pr.labels.iter().map(|l| l.name.as_str()).collect();
    let merged = pr.merged.unwrap_or_else(|| pr.merged_at.is_some());
    event = event
        .with_metadata("id", json!(pr.id))
        .with_metadata("number", json!(pr.number))
        .with_metadata("labels", json!(labels))
        .with_metadata("draft", json!(pr.draft.unwrap_or(false)))
        .with_metadata("merged", json!(merged));

    if let Some(head_ref) = pr.head.as_ref().and_then(|h| h.r#ref.as_deref()) {
        event = event.with_metadata("head_ref", json!(head_ref));
    }
    if let Some(head_sha) = pr.head.as_ref().and_then(|h| h.sha.as_deref()) {
        event = event.with_metadata("head_sha", json!(head_sha));
    }
    if let Some(base_ref) = pr.base.as_ref().and_then(|b| b.r#ref.as_deref()) {
        event = event.with_metadata("base_ref", json!(base_ref));
    }

    Ok(event)
}

pub(crate) fn normalize_pull_request_review(
    ctx: &NormalizeContext<'_>,
    repo_full_name: &str,
    pr_number: u64,
    review: &GitHubPullReview,
    sender_fallback: Option<&GitHubUser>,
) -> Result<SignalEvent, WebhookError> {
    let account = canonical_repo_account(repo_full_name)?;
    let occurred_at = review
        .submitted_at
        .as_deref()
        .and_then(parse_iso8601_utc)
        .unwrap_or(ctx.received_at_utc);
    let external_id = format!("pr_review:{}@{}", review.id, occurred_at.unix_secs());
    let thread_key = format!("{account}#{pr_number}");
    let review_state = review.state.as_deref().unwrap_or("commented");
    let body = match review.body.as_deref().map(str::trim) {
        Some(text) if !text.is_empty() => format!("[{review_state}] {text}"),
        _ => format!("[{review_state}] Pull request #{pr_number} review"),
    };

    let mut event = SignalEvent::new(
        ctx.tenant.clone(),
        GITHUB_SOURCE,
        account,
        external_id,
        occurred_at,
        ctx.received_at_utc,
        SignalKind::Message,
        body,
    )
    .with_thread_key(thread_key);

    if let Some(sender) = review
        .user
        .as_ref()
        .or(sender_fallback)
        .map(|u| u.login.as_str())
    {
        event = event.with_sender_key(sender);
    }

    event = apply_common_fields(
        event,
        ctx,
        "pull_request_review",
        Some(repo_full_name),
        review.html_url.as_deref(),
        None,
        Some(review_state),
    );

    event = event
        .with_metadata("id", json!(review.id))
        .with_metadata("number", json!(pr_number))
        .with_metadata("review_state", json!(review_state));

    Ok(event)
}

pub(crate) fn normalize_check_run(
    ctx: &NormalizeContext<'_>,
    repo_full_name: &str,
    check_run: &GitHubCheckRun,
    sender_fallback: Option<&GitHubUser>,
) -> Result<SignalEvent, WebhookError> {
    let account = canonical_repo_account(repo_full_name)?;
    let occurred_at = resolve_timestamp(
        check_run.completed_at.as_deref(),
        check_run.started_at.as_deref(),
        ctx.received_at_utc,
    );
    let conclusion_tag = check_run.conclusion.as_deref().unwrap_or("pending");
    let external_id = format!(
        "check_run:{}:{}:{}@{}",
        check_run.id,
        check_run.status,
        conclusion_tag,
        occurred_at.unix_secs()
    );
    let thread_key = check_run.pull_requests.first().map_or_else(
        || format!("{account}@commit:{}", check_run.head_sha),
        |pr| format!("{account}#{}", pr.number),
    );

    let short_sha: String = check_run.head_sha.chars().take(7).collect();
    let mut body = format!(
        "Check `{}` {} ({}) on {}",
        check_run.name, check_run.status, conclusion_tag, short_sha
    );
    if let Some(output) = &check_run.output {
        if let Some(title) = output.title.as_deref().map(str::trim)
            && !title.is_empty()
        {
            body.push_str(": ");
            body.push_str(title);
        }
        if let Some(summary) = output.summary.as_deref().map(str::trim)
            && !summary.is_empty()
        {
            body.push_str("\n\n");
            body.push_str(summary);
        }
    }

    let mut event = SignalEvent::new(
        ctx.tenant.clone(),
        GITHUB_SOURCE,
        account,
        external_id,
        occurred_at,
        ctx.received_at_utc,
        SignalKind::Status,
        body,
    )
    .with_thread_key(thread_key);

    if let Some(sender) = sender_fallback
        .map(|u| u.login.as_str())
        .or_else(|| check_run.app.as_ref().and_then(|a| a.slug.as_deref()))
    {
        event = event.with_sender_key(sender);
    }

    event = apply_common_fields(
        event,
        ctx,
        "check_run",
        Some(repo_full_name),
        check_run.html_url.as_deref(),
        Some(&check_run.name),
        Some(conclusion_tag),
    );

    event = event
        .with_metadata("id", json!(check_run.id))
        .with_metadata("status", json!(check_run.status))
        .with_metadata("conclusion", json!(conclusion_tag))
        .with_metadata("head_sha", json!(check_run.head_sha));

    Ok(event)
}

pub(crate) fn normalize_workflow_run(
    ctx: &NormalizeContext<'_>,
    repo_full_name: &str,
    workflow: &GitHubWorkflowRun,
    sender_fallback: Option<&GitHubUser>,
) -> Result<SignalEvent, WebhookError> {
    let account = canonical_repo_account(repo_full_name)?;
    let occurred_at = resolve_timestamp(
        workflow.updated_at.as_deref(),
        workflow.created_at.as_deref(),
        ctx.received_at_utc,
    );
    let conclusion_tag = workflow.conclusion.as_deref().unwrap_or("pending");
    let external_id = format!(
        "workflow_run:{}:{}:{}@{}",
        workflow.id,
        workflow.status,
        conclusion_tag,
        occurred_at.unix_secs()
    );
    let thread_key = workflow.pull_requests.first().map_or_else(
        || format!("{account}@workflow:{}", workflow.id),
        |pr| format!("{account}#{}", pr.number),
    );
    let branch_note = workflow
        .head_branch
        .as_deref()
        .map_or_else(String::new, |b| format!(" on {b}"));
    let run_label = workflow
        .run_number
        .map_or_else(String::new, |n| format!(" #{n}"));
    let body = format!(
        "Workflow `{}`{} {} ({}){}",
        workflow.name, run_label, workflow.status, conclusion_tag, branch_note
    );

    let mut event = SignalEvent::new(
        ctx.tenant.clone(),
        GITHUB_SOURCE,
        account,
        external_id,
        occurred_at,
        ctx.received_at_utc,
        SignalKind::Status,
        body,
    )
    .with_thread_key(thread_key);

    if let Some(sender) = workflow
        .actor
        .as_ref()
        .or(sender_fallback)
        .map(|u| u.login.as_str())
    {
        event = event.with_sender_key(sender);
    }

    event = apply_common_fields(
        event,
        ctx,
        "workflow_run",
        Some(repo_full_name),
        workflow.html_url.as_deref(),
        Some(&workflow.name),
        Some(conclusion_tag),
    );

    event = event
        .with_metadata("id", json!(workflow.id))
        .with_metadata("status", json!(workflow.status))
        .with_metadata("conclusion", json!(conclusion_tag));
    if let Some(run_number) = workflow.run_number {
        event = event.with_metadata("run_number", json!(run_number));
    }
    if let Some(run_attempt) = workflow.run_attempt {
        event = event.with_metadata("run_attempt", json!(run_attempt));
    }
    if let Some(head_branch) = &workflow.head_branch {
        event = event.with_metadata("head_branch", json!(head_branch));
    }
    if let Some(head_sha) = &workflow.head_sha {
        event = event.with_metadata("head_sha", json!(head_sha));
    }

    Ok(event)
}

pub(crate) fn normalize_notification(
    ctx: &NormalizeContext<'_>,
    notification: &GitHubNotification,
) -> Result<SignalEvent, WebhookError> {
    let repo_full_name = notification
        .repository
        .as_ref()
        .map(|r| r.full_name.as_str());
    let account = match repo_full_name {
        Some(full) => canonical_repo_account(full)?,
        None => GITHUB_SOURCE.to_owned(),
    };
    let occurred_at = parse_iso8601_utc(&notification.updated_at).unwrap_or(ctx.received_at_utc);
    let external_id = format!(
        "notification:{}@{}",
        notification.id,
        occurred_at.unix_secs()
    );
    let thread_key = notification
        .subject
        .url
        .as_deref()
        .and_then(parse_trailing_thread_number)
        .map_or_else(
            || format!("{account}@notification:{}", notification.id),
            |n| format!("{account}#{n}"),
        );

    let kind = match notification.subject.r#type.as_str() {
        "Issue" | "PullRequest" => SignalKind::Task,
        "Discussion" => SignalKind::Message,
        _ => SignalKind::Status,
    };
    let body = format!(
        "[{}] ({}) {}",
        notification.reason, notification.subject.r#type, notification.subject.title
    );

    let mut event = SignalEvent::new(
        ctx.tenant.clone(),
        GITHUB_SOURCE,
        account,
        external_id,
        occurred_at,
        ctx.received_at_utc,
        kind,
        body,
    )
    .with_thread_key(thread_key);

    event = apply_common_fields(
        event,
        ctx,
        "notification",
        repo_full_name,
        notification.subject.url.as_deref(),
        Some(&notification.subject.title),
        Some(if notification.unread {
            "unread"
        } else {
            "read"
        }),
    );

    event = event
        .with_metadata("id", json!(notification.id))
        .with_metadata("reason", json!(notification.reason))
        .with_metadata("unread", json!(notification.unread))
        .with_metadata("subject_type", json!(notification.subject.r#type));

    Ok(event)
}

pub(crate) fn parse_issue_number_from_url(issue_url: &str) -> Option<u64> {
    let trimmed = issue_url.trim_end_matches('/');
    let segment = trimmed.rsplit('/').next()?;
    segment.parse().ok()
}

fn parse_trailing_thread_number(subject_url: &str) -> Option<u64> {
    let trimmed = subject_url.trim_end_matches('/');
    let mut parts = trimmed.rsplit('/');
    let num_str = parts.next()?;
    let resource = parts.next()?;
    if resource == "issues" || resource == "pulls" {
        num_str.parse().ok()
    } else {
        None
    }
}

fn apply_common_fields(
    mut event: SignalEvent,
    ctx: &NormalizeContext<'_>,
    event_name: &str,
    repo_full_name: Option<&str>,
    url: Option<&str>,
    title: Option<&str>,
    state: Option<&str>,
) -> SignalEvent {
    event = event.with_header("github_event", event_name);
    if let Some(repo) = repo_full_name {
        event = event
            .with_header("repository", repo)
            .with_metadata("repository", json!(repo));
    }
    if let Some(url) = url {
        event = event.with_header("url", url);
    }
    if let Some(title) = title {
        event = event.with_header("title", title);
    }
    if let Some(state) = state {
        event = event.with_header("state", state);
    }
    if let Some(action) = ctx.action {
        event = event.with_header("action", action);
    }
    if let Some(delivery) = ctx.delivery_id {
        event = event.with_header("github_delivery", delivery);
    }

    event
        .with_metadata("provider", json!(GITHUB_SOURCE))
        .with_metadata("event", json!(event_name))
        .with_metadata("channel", json!(ctx.channel.as_str()))
}

fn canonical_repo_account(repo_full_name: &str) -> Result<String, WebhookError> {
    RepoRef::parse(repo_full_name)
        .map(|repo| repo.canonical_account())
        .map_err(|err| WebhookError::InvalidPayload(err.to_string()))
}

fn resolve_timestamp(
    primary: Option<&str>,
    fallback: Option<&str>,
    received_at_utc: Timestamp,
) -> Timestamp {
    primary
        .and_then(parse_iso8601_utc)
        .or_else(|| fallback.and_then(parse_iso8601_utc))
        .unwrap_or(received_at_utc)
}

fn format_title_and_body(title: &str, body: Option<&str>) -> String {
    match body.map(str::trim) {
        Some(text) if !text.is_empty() => format!("{title}\n\n{text}"),
        _ => title.to_owned(),
    }
}

fn parse_json<T: serde::de::DeserializeOwned>(
    payload: &[u8],
    event_name: &str,
) -> Result<T, WebhookError> {
    serde_json::from_slice(payload)
        .map_err(|err| WebhookError::InvalidPayload(format!("{event_name}: {err}")))
}
