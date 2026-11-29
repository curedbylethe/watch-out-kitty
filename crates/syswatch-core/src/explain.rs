//! Read-only explanation of why an observed PID did or did not become a finding.
//!
//! An explanation is evidence only; it never authorizes a process action. It
//! carries no argv, paths or environment data. Raw session evidence stays
//! daemon-local: only typed reasons and identities cross the socket.

use serde::{Deserialize, Serialize};

use crate::advisory::{ReportReason, ReportState};
use crate::evaluation::EvaluationOutcome;
use crate::findings::FindingKind;

/// Identity as supplied by the caller. `start_time_secs` is absent when no
/// disambiguation was requested.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExplanationQuery {
    /// Process identifier supplied by the caller.
    pub pid: u32,
    /// Process start time supplied by the caller, when any.
    pub start_time_secs: Option<u64>,
}

/// How the query maps onto identities in the cached scan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Resolution {
    /// One live identity matched the query.
    Resolved {
        /// Matched process identifier.
        pid: u32,
        /// Matched process start time in seconds since the Unix epoch.
        start_time_secs: u64,
    },
    /// Several live identities share the PID; the caller must supply a start time.
    Ambiguous {
        /// Start times of the live identities sharing the PID.
        candidates: Vec<u64>,
    },
    /// A start time was supplied but does not match a live identity with the PID.
    StartTimeMismatch,
    /// No live identity in the cached scan has this PID.
    NotObserved,
}

/// Report-eligibility verdict and every reason recorded for it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportVerdict {
    /// Whether the identity may be reported read-only.
    pub state: ReportState,
    /// Named reasons behind the verdict.
    pub reasons: Vec<ReportReason>,
}

/// One detector's cached decision for the resolved identity.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DetectorEvaluation {
    /// Finding kind this detector emits.
    pub kind: FindingKind,
    /// Decision recorded during the process tick.
    pub outcome: EvaluationOutcome,
}

/// Whether one reported finding for this identity was served, dismissed or
/// withheld by the served view's cap.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Disposition {
    /// The finding was in the served suggestions view.
    Served {
        /// Complete finding reference, `pid-start_time_secs-kind`.
        reference: String,
    },
    /// The finding was reported but dismissed in this daemon.
    Dismissed {
        /// Complete finding reference, `pid-start_time_secs-kind`.
        reference: String,
    },
    /// The finding was reported but fell beyond the served suggestions cap.
    Withheld {
        /// Complete finding reference, `pid-start_time_secs-kind`.
        reference: String,
    },
}

/// Evidence-only answer to one explain request.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Explanation {
    /// Query as received, with no inferred identity.
    pub query: ExplanationQuery,
    /// Resolution against the cached process scan.
    pub resolution: Resolution,
    /// Report verdict with its reasons. `None` when the tick holds no
    /// assessment for the query, as for a query that did not resolve to one
    /// process.
    pub report: Option<ReportVerdict>,
    /// One entry per detector, sorted by finding kind. `None` when the tick
    /// holds no record for the query: it did not resolve, or the identity fell
    /// beyond the stored record bound and was not evaluated.
    pub evaluations: Option<Vec<DetectorEvaluation>>,
    /// One entry per reported finding for the resolved identity, sorted by
    /// finding kind. Empty when no finding was reported.
    pub dispositions: Vec<Disposition>,
}
