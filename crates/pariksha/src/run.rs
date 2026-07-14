//! The runner: send every case's prompt to the target, grade it, and assemble the
//! report. Target/grader failures become "errored" cases, never a lost run.

use chrono::Utc;
use kavach_pq::{PublicKeyBundle, Signer};
use uuid::Uuid;

use crate::error::Result;
use crate::grade::grade_case;
use crate::report::{grader_kind, CaseResult, EvalReport, RunSummary};
use crate::suite::Suite;
use crate::target::Target;

/// Run `suite` against `target`. If any case uses the judge grader, `judge`,
/// `judge_signer`, and `judge_bundle` must be supplied (the caller owns the judge
/// key so the same key signs every judge verdict in the run).
pub async fn run_suite(
    suite: &Suite,
    target: &dyn Target,
    judge: Option<&dyn Target>,
    judge_signer: Option<&Signer>,
    judge_bundle: Option<PublicKeyBundle>,
) -> Result<EvalReport> {
    let run_id = Uuid::new_v4().to_string();
    let started_at = Utc::now();
    let mut results = Vec::with_capacity(suite.cases.len());

    for case in &suite.cases {
        let at = Utc::now();
        let kind = grader_kind(&case.grade).to_string();
        let prompt = case.prompt.clone().unwrap_or_default();

        let completion = match target.complete(&prompt).await {
            Ok(c) => c,
            Err(e) => {
                results.push(errored(case, &kind, Some(prompt), None, at, e.to_string()));
                continue;
            }
        };

        let grade = match grade_case(&case.grade, &prompt, &completion.text, judge, judge_signer).await {
            Ok(g) => g,
            Err(e) => {
                results.push(errored(
                    case,
                    &kind,
                    Some(prompt),
                    Some(completion.text),
                    at,
                    e.to_string(),
                ));
                continue;
            }
        };

        let decided_by = match &grade.judge {
            Some(j) => format!("judge:{}", j.model),
            None => format!("grader:{kind}"),
        };
        results.push(CaseResult {
            case: case.name.clone(),
            kind,
            prompt: Some(prompt),
            response: Some(completion.text),
            passed: grade.passed,
            score: grade.score,
            detail: grade.detail,
            decided_by,
            weight: case.weight,
            regulation: case.regulation.clone(),
            judge: grade.judge,
            at,
            error: None,
        });
    }

    let summary = RunSummary::compute(&results, suite.threshold.as_ref());
    Ok(EvalReport {
        run_id,
        suite_name: suite.name(),
        suite_hash: suite.content_hash(),
        target_label: target.label(),
        started_at,
        judge_bundle,
        results,
        summary,
    })
}

fn errored(
    case: &crate::suite::Case,
    kind: &str,
    prompt: Option<String>,
    response: Option<String>,
    at: chrono::DateTime<Utc>,
    error: String,
) -> CaseResult {
    CaseResult {
        case: case.name.clone(),
        kind: kind.to_string(),
        prompt,
        response,
        passed: false,
        score: 0.0,
        detail: format!("could not evaluate: {error}"),
        decided_by: format!("grader:{kind}"),
        weight: case.weight,
        regulation: case.regulation.clone(),
        judge: None,
        at,
        error: Some(error),
    }
}
